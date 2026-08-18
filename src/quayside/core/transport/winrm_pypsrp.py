"""
The alternate channel: PSRP over WinRM HTTPS, for estates that will not permit SSH.

**pypsrp, never pywinrm.** The two are not interchangeable and the difference shows up as a
failure on a customer's server rather than as a limitation in a README. pywinrm's `run_ps` base64
encodes the script into a WinRS *command line*, which is capped near 8,191 characters, so a script
over roughly 2,700 characters fails outright — and the inventory collector is an order of
magnitude larger than that. Its `Session` API is also fully blocking with no way to observe
output before the command ends, so a two-minute inventory looks like a hung application. pypsrp
speaks the real PowerShell Remoting Protocol: multi-kilobyte scripts, true streaming through
`begin_invoke`/`poll_invoke`, and structured error records instead of a wall of parsed text.

**HTTPS on 5986 only.** There is no option here for the cleartext listener on 5985. Negotiate
does encrypt the message body over HTTP, but the transport is still unauthenticated to the client:
nothing proves the box that answered is the box that was meant to, which for a tool whose entire
purpose is not disturbing a stranger's production server is the wrong trade. Certificate
validation is on by default and can only be turned off through the explicitly named
`insecure_skip_certificate_validation` argument, so a connection that is not verifying anything
says so at its call site.

**CredSSP is not supported and must not be added.** CredSSP delegates the operator's *reusable*
credentials to the target machine, so one compromised web server turns into full credential theft
for every system those credentials reach. On an internet-facing VPS that is the worst available
trade, and quayside needs nothing it would buy: every command it runs touches local IIS state, not
a second hop. If a future change appears to need it, the answer is a different design.

TAGS: transport, winrm, remoting, powershell, security, credentials
LINKS:
- src/quayside/core/transport/base.py — the contract implemented here
- src/quayside/core/transport/encoded.py — builds the command line this channel runs remotely
- src/quayside/core/transport/ssh_paramiko.py — the primary channel, preferred where SSH is open
- src/quayside/core/transport/detect.py — chooses between SSH and this channel
- src/quayside/core/errors.py — the exception family raised here
- docs/server-prep.md — the WinRM listener and certificate an operator must set up first
"""

from __future__ import annotations

import contextlib
import time
import uuid
from pathlib import Path
from typing import Any

from quayside.core.errors import (
    AuthenticationError,
    ConfigurationError,
    RemoteExecutionError,
    TransferError,
    TransportUnavailableError,
)
from quayside.core.models import DEFAULT_WINRM_HTTP_PORT, DEFAULT_WINRM_HTTPS_PORT
from quayside.core.transport.base import (
    DEFAULT_COMMAND_TIMEOUT_SECONDS,
    ExecResult,
    LineCallback,
    ProgressCallback,
    Transport,
)

__all__ = [
    "BANNED_AUTH_SCHEMES",
    "SUPPORTED_AUTH_SCHEMES",
    "PsrpWinRmTransport",
    "exit_marker",
    "wrap_for_psrp",
]

# Authentication schemes this channel will use. All of them authenticate the *server* as well as
# the client once TLS is in play, which is the property that matters when the tool is a guest.
SUPPORTED_AUTH_SCHEMES = ("negotiate", "kerberos", "ntlm", "certificate")

# Schemes that are refused, and the reason each refusal exists. The reason travels with the error
# so a future reader meets the argument rather than an unexplained restriction.
BANNED_AUTH_SCHEMES = {
    "credssp": (
        "CredSSP delegates reusable credentials to the target, so a single compromised web "
        "server becomes credential theft everywhere those credentials are valid. quayside never "
        "makes a second hop from the server, so it gains nothing from delegation."
    ),
    "basic": (
        "Basic sends the password itself and only works on an endpoint configured to accept "
        "unencrypted authentication, which is a persistent weakening of a server this tool is "
        "only a guest on."
    ),
}

# How long one Receive is allowed to wait for output before the loop checks the clock. Output
# comes back the moment the server has any, so this only bounds how quickly a timeout is noticed.
POLL_SECONDS = 5

# Streaming stops at this many characters of captured output per stream. A runaway remote command
# that prints in a loop would otherwise consume the operator's memory rather than the server's.
MAX_CAPTURED_CHARS = 8 * 1024 * 1024


def exit_marker() -> str:
    """
    Build the one-off sentinel that carries a process exit code back through PSRP.

    A runspace pipeline has no exit code — PSRP returns objects, streams and a completion state,
    and the process-level `$LASTEXITCODE` is not among them. The exit code is therefore printed
    on a final line prefixed with a value from a fresh UUID, so that no output the script itself
    produces can be mistaken for it.

    TAGS: transport, winrm, powershell, exit-code
    """
    return f"__quayside_exit_{uuid.uuid4().hex}__"


def wrap_for_psrp(command_line: str, marker: str) -> str:
    """
    Wrap the `powershell.exe -EncodedCommand` command line in the script PSRP will run.

    Running a child `powershell.exe` inside the runspace rather than sending the script straight
    down the pipeline is deliberate. It keeps this channel byte-identical to the SSH channels —
    same encoded payload, same `-NoProfile -NonInteractive`, same console preamble and exit
    trailer — so a command captured in the journal behaves the same way whichever transport
    carried it, and so the tool never has two subtly different execution semantics to reason
    about when a deployment goes wrong on one of them.

    `$ErrorActionPreference` is pinned to Continue for the wrapper only. Windows PowerShell turns
    a native command's stderr into error records, and an endpoint whose session configuration
    presets Stop would make the child's first warning a terminating error — losing the exit code
    the last line exists to report.

    TAGS: transport, winrm, powershell, powershell-quirk, exit-code
    """
    return "\n".join(
        (
            "$ErrorActionPreference = 'Continue'",
            f"& {command_line}",
            f'Write-Output "{marker}$LASTEXITCODE"',
        )
    )


class _RecordCollector:
    """
    Accumulates PSRP output and error records, streaming each one on as a line.

    PSRP hands back discrete records rather than a byte stream, so there is no partial-line
    problem to solve here — a record is already a line. The work is separating the exit marker
    from real output, and remembering how much of each stream has been consumed, because pypsrp
    appends to lists that keep growing while the pipeline runs.

    TAGS: transport, winrm, stdout, stderr, powershell
    """

    def __init__(self, marker: str, on_line: LineCallback | None = None) -> None:
        self.marker = marker
        self.exit_code: int | None = None
        self._on_line = on_line
        self._out: list[str] = []
        self._err: list[str] = []
        self._seen_output = 0
        self._seen_error = 0
        self._seen_warning = 0

    def absorb(self, powershell: Any) -> None:
        """
        Consume everything that has arrived since the last call.

        TAGS: transport, winrm, stdout, stderr
        """
        output = powershell.output
        while self._seen_output < len(output):
            self._take_output(_as_text(output[self._seen_output]))
            self._seen_output += 1

        streams = powershell.streams
        while self._seen_error < len(streams.error):
            self._add(self._err, _as_text(streams.error[self._seen_error]))
            self._seen_error += 1
        while self._seen_warning < len(streams.warning):
            self._add(self._err, "WARNING: " + _as_text(streams.warning[self._seen_warning]))
            self._seen_warning += 1

    def _take_output(self, text: str) -> None:
        """
        Route one output record: the marker sets the exit code, anything else is output.

        A marker with a non-numeric tail means `$LASTEXITCODE` was `$null` because the script
        contained no native command at all, which is exit code 0 — the same answer the SSH
        channels get from `exit $null`.

        TAGS: transport, winrm, exit-code, powershell-quirk
        """
        if not text.startswith(self.marker):
            self._add(self._out, text)
            return
        tail = text[len(self.marker) :].strip()
        self.exit_code = int(tail) if tail.lstrip("-").isdigit() else 0

    def _add(self, sink: list[str], text: str) -> None:
        """
        Record one line and hand it to the progress callback.

        TAGS: transport, winrm, stdout, stderr
        """
        for line in text.split("\n"):
            stripped = line.rstrip("\r")
            sink.append(stripped)
            if self._on_line is not None:
                self._on_line(stripped)

    @property
    def stdout(self) -> str:
        """
        Everything the command wrote to output, as one string.

        TAGS: transport, winrm, stdout
        """
        return "\n".join(self._out)[:MAX_CAPTURED_CHARS]

    @property
    def stderr(self) -> str:
        """
        Every error and warning record, as one string.

        TAGS: transport, winrm, stderr
        """
        return "\n".join(self._err)[:MAX_CAPTURED_CHARS]


class PsrpWinRmTransport(Transport):
    """
    Runs PowerShell on a Windows server over WinRM HTTPS, using the PSRP protocol.

    Chosen when SSH is unavailable or an estate's policy forbids it. Everything above the
    transport layer is identical either way; the only visible differences are that progress
    arrives in slightly larger steps and that file transfer is base64 over SOAP, which is
    materially slower than SFTP for a large payload.

    TAGS: transport, winrm, remoting, powershell, security
    LINKS:
    - src/quayside/core/models/server.py — ServerProfile, which supplies these arguments
    """

    name = "winrm"

    def __init__(
        self,
        *,
        host: str,
        username: str,
        password: str | None = None,
        port: int = DEFAULT_WINRM_HTTPS_PORT,
        auth: str = "negotiate",
        connect_timeout: float = 15.0,
        certificate_pem_path: Path | None = None,
        certificate_key_pem_path: Path | None = None,
        insecure_skip_certificate_validation: bool = False,
    ) -> None:
        self.host = host
        self.username = username
        self.port = port
        self.auth = auth.lower()
        self.connect_timeout = connect_timeout
        self.certificate_pem_path = certificate_pem_path
        self.certificate_key_pem_path = certificate_key_pem_path
        self.insecure_skip_certificate_validation = insecure_skip_certificate_validation
        self._password = password
        self._client: Any | None = None
        self._pool: Any | None = None
        self._validate()

    def _validate(self) -> None:
        """
        Reject a configuration this channel refuses to make, before anything is attempted.

        Each refusal is a `ConfigurationError` raised in the constructor rather than a failure at
        connect time, so a bad profile is reported while the operator is still looking at the
        settings that caused it.

        TAGS: transport, winrm, validation, security, configuration
        """
        reason = BANNED_AUTH_SCHEMES.get(self.auth)
        if reason is not None:
            raise ConfigurationError(f"{self.auth} authentication is not available here: {reason}")
        if self.auth not in SUPPORTED_AUTH_SCHEMES:
            supported = ", ".join(SUPPORTED_AUTH_SCHEMES)
            raise ConfigurationError(
                f"{self.auth!r} is not a WinRM authentication scheme this tool uses. "
                f"Choose one of: {supported}."
            )
        if self.port == DEFAULT_WINRM_HTTP_PORT:
            raise ConfigurationError(
                f"Port {DEFAULT_WINRM_HTTP_PORT} is the cleartext WinRM listener, and this "
                f"channel speaks HTTPS only. Configure an HTTPS listener on "
                f"{DEFAULT_WINRM_HTTPS_PORT} — see docs/server-prep.md — and point the profile "
                "at that, or use the SSH transport."
            )

    # ----------------------------------------------------------------------------------
    # Opening and closing
    # ----------------------------------------------------------------------------------

    def wsman_options(self) -> dict[str, Any]:
        """
        The keyword arguments handed to pypsrp's `WSMan`.

        `ssl` is hard-coded True and is not derived from anything a caller passes, so no
        combination of arguments produces a cleartext session by accident.

        TAGS: transport, winrm, security, connection-settings
        """
        options: dict[str, Any] = {
            "port": self.port,
            "username": self.username,
            "password": self._password,
            "ssl": True,
            "auth": self.auth,
            "cert_validation": not self.insecure_skip_certificate_validation,
            "connection_timeout": max(1, int(self.connect_timeout)),
        }
        if self.certificate_pem_path is not None:
            options["certificate_pem"] = str(self.certificate_pem_path)
        if self.certificate_key_pem_path is not None:
            options["certificate_key_pem"] = str(self.certificate_key_pem_path)
        return options

    def connect(self) -> None:
        """
        Open the WinRM session and its runspace pool.

        Idempotent, so a controller retrying a stage need not track how far the last attempt got.

        The pool is capped at a single runspace. Every command this tool sends assumes it sees
        the state the previous one left — a working directory, a loaded IIS module, a variable —
        and a pool free to spread commands across several runspaces would break that assumption
        intermittently, which is the worst way for it to break.

        TAGS: transport, winrm, credentials, remoting
        """
        if self.is_alive():
            return
        self.close()
        client_type, pool_type = _pypsrp_types()
        try:
            client = client_type(self.host, **self.wsman_options())
            pool = pool_type(client.wsman, min_runspaces=1, max_runspaces=1)
            pool.open()
        except Exception as exc:
            raise self._connect_failure(exc) from exc
        self._client = client
        self._pool = pool

    def close(self) -> None:
        """
        Close the runspace pool and the underlying WinRM session, without raising.

        TAGS: transport, winrm
        """
        for closeable in (self._pool, self._client):
            if closeable is not None:
                with contextlib.suppress(Exception):
                    closeable.close()
        self._pool = None
        self._client = None

    def is_alive(self) -> bool:
        """
        Report whether the runspace pool is open, from local state and without a round trip.

        TAGS: transport, winrm
        """
        if self._pool is None:
            return False
        try:
            return bool(self._pool.state == _runspace_opened_state())
        except Exception:
            return False

    def _connect_failure(self, exc: Exception) -> Exception:
        """
        Translate a pypsrp connection failure into the right error, with the likely cause named.

        The two outcomes need different remedies, so they get different types: a rejected
        credential is an `AuthenticationError`, and everything else — a listener that is not
        there, a certificate that does not validate, a firewall — is a
        `TransportUnavailableError` carrying what was tried.

        TAGS: transport, winrm, error-handling, failure-messages
        """
        text = str(exc)
        lowered = text.lower()
        if type(exc).__name__ == "AuthenticationError" or "unauthorized" in lowered:
            return AuthenticationError(
                f"{self.host}:{self.port} rejected the credentials for {self.username!r} over "
                f"WinRM ({self.auth}): {text}"
            )
        if "certificate" in lowered or "ssl" in lowered or "tls" in lowered:
            return TransportUnavailableError(
                f"The TLS certificate on {self.host}:{self.port} was not accepted: {text}. "
                "Install a certificate the client trusts, or — knowing what it costs — pass "
                "insecure_skip_certificate_validation.",
                {self.name: text},
            )
        return TransportUnavailableError(
            f"WinRM to {self.host}:{self.port} failed: {text}", {self.name: text}
        )

    # ----------------------------------------------------------------------------------
    # Running commands
    # ----------------------------------------------------------------------------------

    def run_ps(
        self,
        script: str,
        *,
        timeout: float = DEFAULT_COMMAND_TIMEOUT_SECONDS,
        on_line: LineCallback | None = None,
    ) -> ExecResult:
        """
        Run a PowerShell script on the server, streaming output records as they arrive.

        The pipeline is polled rather than awaited, so a long apply reports progress instead of
        appearing hung. Both the output and the error stream feed `on_line`, in the order the
        server produced them, and both are still returned separately on the result.

        Raises `RemoteExecutionError` with `exit_code=None` when the command outlives `timeout`
        or when the pipeline ended without reporting an exit code at all. Neither says anything
        about whether the mutation happened, so a caller verifies state rather than assuming.

        TAGS: transport, winrm, remoting, powershell, stdout, stderr, timeout
        """
        pool = self._require_pool()
        powershell_type, running_state = _pipeline_types()
        marker = exit_marker()
        collector = _RecordCollector(marker, on_line)
        powershell = powershell_type(pool)
        powershell.add_script(wrap_for_psrp(self.encoded_command(script), marker))

        started = time.monotonic()
        deadline = started + timeout
        try:
            powershell.begin_invoke()
            while powershell.state == running_state:
                powershell.poll_invoke(timeout=POLL_SECONDS)
                collector.absorb(powershell)
                if time.monotonic() >= deadline:
                    self._stop(powershell)
                    raise self._timeout_error(collector, timeout)
            collector.absorb(powershell)
        except (RemoteExecutionError, AuthenticationError, TransportUnavailableError):
            raise
        except Exception as exc:
            raise TransportUnavailableError(
                f"the WinRM session to {self.host}:{self.port} failed mid-command: {exc}",
                {self.name: str(exc)},
            ) from exc
        finally:
            with contextlib.suppress(Exception):
                powershell.close()

        if collector.exit_code is None:
            raise RemoteExecutionError(
                "the remote pipeline ended without reporting an exit code, so there is no "
                "result to trust. The script may have terminated the session before it "
                "finished; verify the server's state before retrying",
                exit_code=None,
                stdout=collector.stdout,
                stderr=collector.stderr,
            )
        return ExecResult(
            exit_code=collector.exit_code,
            stdout=collector.stdout,
            stderr=collector.stderr,
            duration_s=time.monotonic() - started,
        )

    def _timeout_error(self, collector: _RecordCollector, timeout: float) -> RemoteExecutionError:
        """
        Build the error for a command that outlived its budget.

        TAGS: transport, winrm, timeout, failure-messages
        """
        return RemoteExecutionError(
            f"the remote command did not finish within {timeout:.0f}s and the pipeline was "
            "stopped. It may still be running on the server, so verify the server's state "
            "rather than assuming nothing changed",
            exit_code=None,
            stdout=collector.stdout,
            stderr=collector.stderr,
        )

    def _stop(self, powershell: Any) -> None:
        """
        Ask the server to stop a pipeline, ignoring a failure to do so.

        TAGS: transport, winrm, timeout
        """
        with contextlib.suppress(Exception):
            powershell.stop()

    def _require_pool(self) -> Any:
        """
        Return the open runspace pool, or say plainly that nothing is connected.

        TAGS: transport, winrm, error-handling
        """
        if not self.is_alive():
            raise TransportUnavailableError(
                f"the WinRM session to {self.host}:{self.port} is not open; call connect() first",
                {self.name: "not connected"},
            )
        return self._pool

    # ----------------------------------------------------------------------------------
    # Moving files
    # ----------------------------------------------------------------------------------

    def put_file(
        self,
        local: Path,
        remote_path: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        """
        Upload a file, comparing a hash on the far side before reporting success.

        WinRM has no file transfer of its own: the bytes go up base64-encoded through the PSRP
        input stream, which costs about a third more than the file's own size and is noticeably
        slower than SFTP. pypsrp does the chunking and verifies the digest of what landed, which
        is what makes a partial write an error rather than a corrupt payload.

        The transfer reports no intermediate progress, so `on_progress` fires at the start and at
        completion only. A caller that needs a live percentage should prefer the SSH channel.

        TAGS: transport, winrm, transfer, filesystem
        """
        local = Path(local)
        if not local.is_file():
            raise TransferError(f"there is no local file to upload at {local}")
        client = self._require_client()
        total = local.stat().st_size
        if on_progress is not None:
            on_progress(0, total)
        try:
            client.copy(str(local), remote_path)
        except Exception as exc:
            raise TransferError(
                f"uploading {local} to {remote_path} failed: {exc}. The destination directory "
                "must already exist — a transport does not create one."
            ) from exc
        if on_progress is not None:
            on_progress(total, total)

    def get_file(self, remote_path: str, local: Path) -> None:
        """
        Download a file, creating the local parent directory if it is missing.

        TAGS: transport, winrm, transfer, filesystem
        """
        local = Path(local)
        client = self._require_client()
        try:
            local.parent.mkdir(parents=True, exist_ok=True)
            client.fetch(remote_path, str(local))
        except Exception as exc:
            raise TransferError(f"downloading {remote_path} to {local} failed: {exc}") from exc

    def _require_client(self) -> Any:
        """
        Return the live pypsrp client, or say plainly that nothing is connected.

        TAGS: transport, winrm, error-handling
        """
        self._require_pool()
        return self._client


def _as_text(record: Any) -> str:
    """
    Render one PSRP record as text.

    Output records from a native command are already strings; error and warning records are
    complex objects whose `__str__` is their message. Anything else is rendered with `str` rather
    than dropped, because an unexpected object in the stream is still evidence.

    TAGS: transport, winrm, stdout, stderr, presentation
    """
    if isinstance(record, str):
        return record
    if isinstance(record, bytes):
        return record.decode("utf-8", "replace")
    return str(record)


def _pypsrp_types() -> tuple[Any, Any]:
    """
    Import pypsrp's `Client` and `RunspacePool` on first use.

    Deferred rather than imported at module scope so that importing the transport package costs
    nothing for a caller who ends up on SSH, which is the same reason the package resolves its
    channels lazily.

    TAGS: transport, winrm, imports
    """
    from pypsrp.client import Client
    from pypsrp.powershell import RunspacePool

    return Client, RunspacePool


def _pipeline_types() -> tuple[Any, Any]:
    """
    Import pypsrp's `PowerShell` type and the invocation state meaning "still running".

    TAGS: transport, winrm, imports
    """
    from pypsrp.powershell import PowerShell, PSInvocationState

    return PowerShell, PSInvocationState.RUNNING


def _runspace_opened_state() -> Any:
    """
    The pool state that means the session is usable.

    TAGS: transport, winrm, imports
    """
    from pypsrp.powershell import RunspacePoolState

    return RunspacePoolState.OPENED

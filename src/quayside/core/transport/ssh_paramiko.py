"""
The primary channel: OpenSSH exec channels driven by paramiko, with SFTP for payload upload.

SSH is preferred over WinRM because output streams natively — a ten-minute build reports progress
line by line instead of arriving in one block when the command finally ends — and because the
payload path is a plain file copy rather than a base64 round trip through a SOAP envelope.

Four decisions in this module are load-bearing.

**No PTY, ever.** `Channel.exec_command` allocates none unless `get_pty()` is called first, and
this module never calls it. Windows OpenSSH plus paramiko reports exit status `0` for *every*
command when a PTY is allocated, so a failed mutation reads as a success, the executor moves on,
and the journal records something that did not happen. Nothing about the output looks wrong, which
is why the rule is mechanical rather than a matter of care.

**Host key verification fails closed.** An unknown host is refused with its fingerprint and the
remedy, never accepted silently: paramiko's `AutoAddPolicy` is not used and is not importable from
here. Trust on first use exists, but only when the caller passes `trust_on_first_use=True`, which
is a decision an operator makes about one server rather than a default the tool applies to all of
them. A host key that has *changed* is refused in every mode, because that is the shape a
man-in-the-middle has.

**Keys are referenced by path, and only the configured identity is offered.** The SSH agent and
`~/.ssh` discovery are both off unless a caller turns them on. On a box we share with someone
else's production sites, the identity that made a change has to be the identity the profile names,
not whichever key an agent happened to hold when the operator ran the tool.

**The command line budget is the cmd.exe one.** Windows OpenSSH runs a command through
`cmd.exe` while `DefaultShell` is at its factory value, so the ceiling is 8,191 characters rather
than the 32,767 of `CreateProcess`. Windows truncates an over-long command line instead of
refusing it, so the guard here is what stands between a large script and a silently shortened
version of it running on a production server.

TAGS: transport, ssh, openssh, remoting, transfer, security
LINKS:
- src/quayside/core/transport/base.py — the contract implemented here, including the no-PTY rule
- src/quayside/core/transport/encoded.py — builds every command line this channel carries
- src/quayside/core/transport/ssh_native.py — the fallback channel; it reuses LineAssembler here
- src/quayside/core/transport/detect.py — chooses between this channel and WinRM
- src/quayside/core/errors.py — the exception family raised here
- docs/server-prep.md — the sshd setup and key ACLs these failure messages point an operator at
"""

from __future__ import annotations

import base64
import codecs
import contextlib
import hashlib
import time
from pathlib import Path
from typing import Any

from quayside.core.errors import (
    AuthenticationError,
    RemoteExecutionError,
    TransferError,
    TransportError,
    TransportUnavailableError,
)
from quayside.core.models import DEFAULT_SSH_PORT
from quayside.core.transport.base import (
    DEFAULT_COMMAND_TIMEOUT_SECONDS,
    ExecResult,
    LineCallback,
    ProgressCallback,
    Transport,
)
from quayside.core.transport.encoded import (
    CMD_SHELL_COMMAND_LINE_CHARS,
    STREAM_ENCODING,
    max_script_chars,
)

__all__ = [
    "ADMIN_KEY_ACL_HINT",
    "LineAssembler",
    "ParamikoSshTransport",
    "SFTP_MAX_PACKET_SIZE",
    "SFTP_WINDOW_SIZE",
    "fingerprint_of",
    "known_hosts_line",
]

# How long the read loop sleeps when neither stream has anything waiting. Short enough that a line
# written by the server appears in the operator's log without a perceptible lag, long enough that
# a five-minute command does not spin a core doing nothing.
POLL_INTERVAL_SECONDS = 0.05

# One read from a channel. Larger than any single line, small enough to keep the loop responsive.
RECV_CHUNK_BYTES = 64 * 1024

# paramiko's SFTP defaults — a 2 MiB window and 32 KiB packets — are tuned for a control channel,
# not for moving a Next.js standalone tree. The window is the number of unacknowledged bytes
# allowed in flight, so on a link with any real latency it, not bandwidth, is the limit: at 2 MiB
# and 40 ms round trip the ceiling is roughly 50 MB/s no matter how fast the pipe is. These are
# advertised to the far side at channel open and cost only memory.
SFTP_WINDOW_SIZE = 16 * 1024 * 1024
SFTP_MAX_PACKET_SIZE = 64 * 1024

# Appended to every key-authentication failure. The two causes are indistinguishable from the
# client, and an operator who does not know this will spend an afternoon regenerating a key that
# was never the problem.
ADMIN_KEY_ACL_HINT = (
    "If this account is a member of Administrators, Windows OpenSSH reads the key from "
    "%ProgramData%\\ssh\\administrators_authorized_keys rather than the user's own "
    "authorized_keys, and it ignores that file entirely — silently, with nothing sent to the "
    "client — when the file's ACL grants access to anyone other than SYSTEM and Administrators. "
    "A wrong ACL and a wrong key look identical from here; the server's sshd log is the only "
    "place the difference is visible."
)


def fingerprint_of(key: Any) -> str:
    """
    Render a host key the way OpenSSH does, as `SHA256:` plus unpadded base64.

    The format matters more than it looks: an operator verifies this against what `ssh-keyscan`
    or the server console shows them, and a fingerprint in any other shape cannot be compared
    without a conversion step nobody will take at the moment they are reading an error message.

    TAGS: ssh, security, presentation
    """
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def known_hosts_line(hostname: str, key: Any) -> str:
    """
    Build the single `known_hosts` entry that would trust this key for this host.

    `hostname` arrives already in the form paramiko looks entries up by, which is the bare host
    for port 22 and `[host]:port` for anything else. Reproducing that bracket form by hand is the
    usual reason a hand-added entry appears to be ignored.

    TAGS: ssh, security, openssh
    """
    return f"{hostname} {key.get_name()} {key.get_base64()}\n"


class _RejectUnknownHostPolicy:
    """
    The default host key policy: refuse a host that is not already in `known_hosts`.

    Duck-typed rather than a `paramiko.MissingHostKeyPolicy` subclass so that the fail-closed
    behaviour is defined, and testable, without importing paramiko. `SSHClient` calls
    `missing_host_key` on whatever object it was given and does no type check.

    TAGS: ssh, security, safety
    """

    def __init__(self, known_hosts_path: Path | None = None) -> None:
        self.known_hosts_path = known_hosts_path

    def missing_host_key(self, client: Any, hostname: str, key: Any) -> None:
        """
        Refuse the connection, naming the fingerprint and both ways to proceed.

        TAGS: ssh, security, failure-messages
        """
        location = self.known_hosts_path or Path.home() / ".ssh" / "known_hosts"
        raise AuthenticationError(
            f"The host key for {hostname} is not in {location}, so this server's identity "
            f"cannot be verified. Its key is {key.get_name()} {fingerprint_of(key)}. Verify that "
            "fingerprint out of band, then either add the entry to that file or reconnect once "
            "with trust-on-first-use enabled for this profile. Unknown hosts are refused by "
            "default because accepting one automatically is the same thing as not checking."
        )


class _TrustOnFirstUsePolicy:
    """
    The opt-in host key policy: record an unknown host's key, then continue.

    Only reached when a caller passed `trust_on_first_use=True`. It covers the *unknown* host
    case alone — a key that has changed is a `BadHostKeyException` raised by paramiko before any
    policy is consulted, and stays a hard failure in every mode.

    The entry is appended. Rewriting the operator's `known_hosts` through
    `SSHClient.save_host_keys` would work, but it rewrites every line in the file, discarding
    comments and rewriting hashed entries — a change to a file this tool does not own and was
    not asked to reformat.

    TAGS: ssh, security, openssh
    """

    def __init__(self, known_hosts_path: Path) -> None:
        self.known_hosts_path = Path(known_hosts_path)
        self.accepted: list[str] = []

    def missing_host_key(self, client: Any, hostname: str, key: Any) -> None:
        """
        Accept the key for this session and append it to the known_hosts file.

        A failure to write is not fatal: the connection the operator asked for still proceeds,
        and the only consequence is that the next run asks again.

        TAGS: ssh, security, openssh
        """
        self.accepted.append(fingerprint_of(key))
        with contextlib.suppress(OSError):
            client.get_host_keys().add(hostname, key.get_name(), key)
        try:
            self.known_hosts_path.parent.mkdir(parents=True, exist_ok=True)
            with self.known_hosts_path.open("a", encoding="ascii") as handle:
                handle.write(known_hosts_line(hostname, key))
        except OSError:
            return


class LineAssembler:
    """
    Turns an arriving byte stream into whole lines, and keeps the complete text as well.

    Both halves belong together because both depend on the same incremental decoder. Output
    arrives in whatever sized chunks the network produced, so a multi-byte UTF-8 character is
    routinely split across two reads; decoding each chunk independently would replace both halves
    with question marks. A single incremental decoder carries the partial sequence across the
    boundary and gets the character right.

    Lines are handed to the callback without their terminator, and a trailing carriage return is
    stripped, because everything on the far side of this is Windows and emits CRLF.

    TAGS: transport, stdout, stderr, encoding, ssh
    """

    def __init__(self, on_line: LineCallback | None = None) -> None:
        self._on_line = on_line
        self._decoder = codecs.getincrementaldecoder(STREAM_ENCODING)("replace")
        self._chunks: list[str] = []
        self._pending = ""

    def feed(self, data: bytes) -> None:
        """
        Absorb one chunk of raw output, emitting every complete line it finished.

        TAGS: transport, stdout, encoding
        """
        text = self._decoder.decode(data)
        if not text:
            return
        self._chunks.append(text)
        if self._on_line is None:
            return
        self._pending += text
        while "\n" in self._pending:
            line, _, self._pending = self._pending.partition("\n")
            self._on_line(line.rstrip("\r"))

    def flush(self) -> None:
        """
        Emit whatever is left when the stream ends without a final newline.

        Idempotent, so it is safe in a `finally` that may run after a normal completion. A
        command that dies mid-line still gets that half line reported — it is often the most
        informative thing the run produced.

        TAGS: transport, stdout, encoding
        """
        tail = self._decoder.decode(b"", True)
        if tail:
            self._chunks.append(tail)
            if self._on_line is not None:
                self._pending += tail
        if self._on_line is not None and self._pending:
            self._on_line(self._pending.rstrip("\r"))
        self._pending = ""

    @property
    def text(self) -> str:
        """
        Everything received so far, newlines intact.

        TAGS: transport, stdout
        """
        return "".join(self._chunks)


def _drain(channel: Any, stdout: LineAssembler, stderr: LineAssembler) -> bool:
    """
    Move everything currently buffered on both streams into the assemblers.

    Returns whether anything moved, which is how the caller decides between looping again
    immediately and sleeping.

    TAGS: transport, ssh, stdout, stderr
    """
    moved = False
    while channel.recv_ready():
        data = channel.recv(RECV_CHUNK_BYTES)
        if not data:
            break
        stdout.feed(data)
        moved = True
    while channel.recv_stderr_ready():
        data = channel.recv_stderr(RECV_CHUNK_BYTES)
        if not data:
            break
        stderr.feed(data)
        moved = True
    return moved


def _pump(
    channel: Any,
    stdout: LineAssembler,
    stderr: LineAssembler,
    *,
    timeout: float,
) -> int:
    """
    Read both streams until the command exits, and return its exit status.

    Streaming rather than buffering is the point: a deployment step that takes ten minutes has to
    show what it is doing while it does it, not explain itself afterwards.

    The final drain after `exit_status_ready()` is safe rather than hopeful. paramiko's transport
    thread processes packets in the order the server sent them, so every data packet that preceded
    the exit-status message is already in the channel's buffer by the time that flag flips.

    Raises `RemoteExecutionError` with `exit_code=None` when the command outlives `timeout`,
    carrying everything captured up to that point. A timeout says nothing about whether the
    mutation happened — the command may still be running on the server.

    TAGS: transport, ssh, remoting, timeout, stdout, stderr
    """
    deadline = time.monotonic() + timeout
    while True:
        moved = _drain(channel, stdout, stderr)
        if channel.exit_status_ready():
            while _drain(channel, stdout, stderr):
                pass
            return int(channel.recv_exit_status())
        if time.monotonic() >= deadline:
            stdout.flush()
            stderr.flush()
            raise RemoteExecutionError(
                f"the remote command did not finish within {timeout:.0f}s. It may still be "
                "running on the server, so verify the server's state rather than assuming "
                "nothing changed",
                exit_code=None,
                stdout=stdout.text,
                stderr=stderr.text,
            )
        if not moved:
            time.sleep(POLL_INTERVAL_SECONDS)


class ParamikoSshTransport(Transport):
    """
    Runs PowerShell on a Windows server over SSH, and moves files over SFTP.

    Constructed with everything needed to reach one host, then opened either explicitly or as a
    context manager. Passwords are accepted as a value because they come from the credential
    store at connect time; private keys are accepted only as a path, because a key is far too
    large for the Credential Manager blob limit and belongs in a file with an ACL on it anyway.

    TAGS: transport, ssh, openssh, remoting, powershell, transfer
    LINKS:
    - src/quayside/core/transport/base.py — the contract, and what callers may rely on
    - src/quayside/core/models/server.py — ServerProfile, which supplies these arguments
    """

    name = "ssh"

    def __init__(
        self,
        *,
        host: str,
        username: str,
        port: int = DEFAULT_SSH_PORT,
        password: str | None = None,
        key_path: Path | None = None,
        key_passphrase: str | None = None,
        known_hosts_path: Path | None = None,
        trust_on_first_use: bool = False,
        connect_timeout: float = 15.0,
        command_line_limit: int = CMD_SHELL_COMMAND_LINE_CHARS,
        allow_agent: bool = False,
        look_for_keys: bool = False,
    ) -> None:
        self.host = host
        self.username = username
        self.port = port
        self.key_path = Path(key_path) if key_path is not None else None
        self.known_hosts_path = (
            Path(known_hosts_path)
            if known_hosts_path is not None
            else Path.home() / ".ssh" / "known_hosts"
        )
        self.trust_on_first_use = trust_on_first_use
        self.connect_timeout = connect_timeout
        self.command_line_limit = command_line_limit
        self.allow_agent = allow_agent
        self.look_for_keys = look_for_keys
        self._password = password
        self._key_passphrase = key_passphrase
        self._client: Any | None = None
        self._sftp_client: Any | None = None

    # ----------------------------------------------------------------------------------
    # Opening and closing
    # ----------------------------------------------------------------------------------

    def connect(self) -> None:
        """
        Open the SSH channel, verifying the host key before offering any credential.

        Idempotent: an already-live channel is left alone, so a controller retrying a stage does
        not have to remember how far the previous attempt got.

        TAGS: transport, ssh, credentials, security
        """
        if self.is_alive():
            return
        self.close()
        self._client = self._open_client()

    def close(self) -> None:
        """
        Drop the SFTP session and the SSH channel, in that order, without raising.

        TAGS: transport, ssh
        """
        _quiet_close(self._sftp_client)
        _quiet_close(self._client)
        self._sftp_client = None
        self._client = None

    def is_alive(self) -> bool:
        """
        Report whether the SSH transport underneath the client is still active.

        Answers from paramiko's own state and never probes the network, so it stays cheap enough
        to call before every command.

        TAGS: transport, ssh
        """
        if self._client is None:
            return False
        try:
            transport = self._client.get_transport()
        except Exception:
            return False
        return bool(transport is not None and transport.is_active())

    def host_key_policy(self) -> Any:
        """
        The policy applied when a host is absent from `known_hosts`.

        Refusal is the default and trust-on-first-use is the opt-in, never the other way round:
        a tool that accepts an unfamiliar host automatically is not verifying host keys at all,
        it is only pretending to.

        TAGS: ssh, security, safety
        """
        if self.trust_on_first_use:
            return _TrustOnFirstUsePolicy(self.known_hosts_path)
        return _RejectUnknownHostPolicy(self.known_hosts_path)

    def _open_client(self) -> Any:
        """
        Build a connected `paramiko.SSHClient`, translating every failure into our own errors.

        paramiko is imported here rather than at module scope because it pulls in `cryptography`,
        the heaviest import in the process by a wide margin. The transport package resolves its
        channels lazily for the same reason, and a profile that ends up on WinRM should not pay
        for an SSH stack it never opens.

        TAGS: transport, ssh, credentials, error-handling
        """
        paramiko = _paramiko()
        client = paramiko.SSHClient()
        if self.known_hosts_path.is_file():
            with contextlib.suppress(OSError):
                client.load_host_keys(str(self.known_hosts_path))
        client.set_missing_host_key_policy(self.host_key_policy())

        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self._password,
                key_filename=str(self.key_path) if self.key_path is not None else None,
                passphrase=self._key_passphrase,
                timeout=self.connect_timeout,
                banner_timeout=self.connect_timeout,
                auth_timeout=self.connect_timeout,
                allow_agent=self.allow_agent,
                look_for_keys=self.look_for_keys,
            )
        except AuthenticationError:
            _quiet_close(client)
            raise
        except paramiko.BadHostKeyException as exc:
            _quiet_close(client)
            raise AuthenticationError(self._changed_host_key_message(exc)) from exc
        except paramiko.PasswordRequiredException as exc:
            _quiet_close(client)
            raise AuthenticationError(
                f"The private key {self.key_path} is encrypted and no passphrase was supplied."
            ) from exc
        except paramiko.AuthenticationException as exc:
            _quiet_close(client)
            raise AuthenticationError(self._rejected_credential_message()) from exc
        except (OSError, paramiko.SSHException) as exc:
            _quiet_close(client)
            raise TransportUnavailableError(
                f"SSH to {self.host}:{self.port} failed: {exc}",
                {self.name: str(exc)},
            ) from exc
        return client

    def _changed_host_key_message(self, exc: Any) -> str:
        """
        Explain a host key that no longer matches the one in `known_hosts`.

        Phrased to be read at face value. The benign cause — a rebuilt server — and the hostile
        one are indistinguishable from here, so the message describes both rather than guessing.

        TAGS: ssh, security, failure-messages
        """
        return (
            f"The host key presented by {self.host}:{self.port} does not match the one recorded "
            f"in {self.known_hosts_path}. Expected {fingerprint_of(exc.expected_key)}, got "
            f"{fingerprint_of(exc.key)}. Either the server was rebuilt or reinstalled, or "
            "something is answering in its place. Confirm which out of band and update the "
            "known_hosts entry by hand; this is never accepted automatically."
        )

    def _rejected_credential_message(self) -> str:
        """
        Explain a credential the server reached and refused.

        TAGS: ssh, credentials, failure-messages, openssh
        """
        if self.key_path is not None:
            return (
                f"{self.host}:{self.port} rejected the key at {self.key_path} for user "
                f"{self.username!r}. {ADMIN_KEY_ACL_HINT}"
            )
        return (
            f"{self.host}:{self.port} rejected the password for user {self.username!r}. "
            "Check that the account is permitted to sign in over SSH and is not locked out."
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
        Run a PowerShell script on the server, streaming its output as it arrives.

        The channel is opened with `exec_command` and nothing else. No PTY is requested here or
        anywhere in this module, because Windows OpenSSH reports exit status 0 for every command
        under a PTY and a failed deployment step would read as a success.

        Both streams feed `on_line` in arrival order. Keeping stderr out of the live log would
        hide exactly the lines an operator is watching for, and the two are still separated in
        the returned `ExecResult`.

        TAGS: transport, ssh, remoting, powershell, stdout, stderr, timeout
        """
        self._guard_command_line(script)
        client = self._require_client()
        command = self.encoded_command(script)
        started = time.monotonic()

        try:
            channel = client.get_transport().open_session(timeout=self.connect_timeout)
        except Exception as exc:
            raise TransportUnavailableError(
                f"the SSH channel to {self.host}:{self.port} could not open a session: {exc}",
                {self.name: str(exc)},
            ) from exc

        stdout = LineAssembler(on_line)
        stderr = LineAssembler(on_line)
        try:
            channel.settimeout(POLL_INTERVAL_SECONDS)
            channel.exec_command(command)
            exit_code = _pump(channel, stdout, stderr, timeout=timeout)
        except (OSError, EOFError) as exc:
            raise TransportUnavailableError(
                f"the SSH channel to {self.host}:{self.port} died mid-command: {exc}",
                {self.name: str(exc)},
            ) from exc
        finally:
            stdout.flush()
            stderr.flush()
            _quiet_close(channel)

        return ExecResult(
            exit_code=exit_code,
            stdout=stdout.text,
            stderr=stderr.text,
            duration_s=time.monotonic() - started,
        )

    def _guard_command_line(self, script: str) -> None:
        """
        Refuse a script too large for the command line this channel actually has.

        `Transport.encoded_command` guards the 32,767-character `CreateProcess` ceiling, which is
        the wrong number here: Windows OpenSSH hands the command to `cmd.exe` unless the server's
        `DefaultShell` has been changed, and cmd's limit is 8,191. Checking the tighter budget
        before building the payload turns a truncated script running on a production server into
        an error before anything is sent.

        TAGS: transport, ssh, command-line, validation, safety
        """
        budget = max_script_chars(limit=self.command_line_limit)
        if len(script) <= budget:
            return
        raise TransportError(
            f"This script is {len(script)} characters, and only {budget} fit on a command line "
            f"through this channel (limit {self.command_line_limit}). Windows OpenSSH runs the "
            "command through cmd.exe while DefaultShell is at its factory value, and Windows "
            "truncates an over-long command line rather than refusing it. Upload the script with "
            "put_file() and invoke it with -File."
        )

    def _require_client(self) -> Any:
        """
        Return the live client, or say plainly that nothing is connected.

        TAGS: transport, ssh, error-handling
        """
        if not self.is_alive():
            raise TransportUnavailableError(
                f"the SSH channel to {self.host}:{self.port} is not open; call connect() first",
                {self.name: "not connected"},
            )
        return self._client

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
        Upload a file over SFTP, confirming its size on the far side before reporting success.

        `confirm=True` makes paramiko stat the uploaded file and compare lengths, which is what
        turns a truncated transfer into a `TransferError` rather than a payload that extracts
        into a half-populated release directory.

        A partial file is deliberately left where it landed. Deleting it would be a filesystem
        mutation no plan step described and no journal entry recorded, which is the one thing
        this tool refuses to do on a server it shares.

        TAGS: transport, ssh, transfer, filesystem
        """
        local = Path(local)
        if not local.is_file():
            raise TransferError(f"there is no local file to upload at {local}")
        total = local.stat().st_size
        sftp = self._require_sftp()
        try:
            sftp.put(str(local), remote_path, callback=on_progress, confirm=True)
        except Exception as exc:
            raise TransferError(
                f"uploading {local} to {remote_path} failed: {exc}. The destination directory "
                "must already exist — a transport does not create one."
            ) from exc
        if on_progress is not None:
            # paramiko reports nothing for a zero-byte file, and its last callback can land a
            # chunk short of the total. Callers render a percentage from this, so completion is
            # stated explicitly rather than inferred from the call that happens to come last.
            on_progress(total, total)

    def get_file(self, remote_path: str, local: Path) -> None:
        """
        Download a file over SFTP, creating the local parent directory if it is missing.

        The asymmetry with `put_file` is the point: the local side is ours to arrange, the remote
        side is someone else's.

        TAGS: transport, ssh, transfer, filesystem
        """
        local = Path(local)
        sftp = self._require_sftp()
        try:
            local.parent.mkdir(parents=True, exist_ok=True)
            sftp.get(remote_path, str(local))
        except Exception as exc:
            raise TransferError(f"downloading {remote_path} to {local} failed: {exc}") from exc

    def _require_sftp(self) -> Any:
        """
        Open the SFTP session on first use, with a window large enough to be worth using.

        The session is opened directly from the transport rather than through
        `SSHClient.open_sftp()`, which is the only way to set the channel window and packet
        sizes: `open_sftp()` takes paramiko's control-channel defaults, and at those values a
        release payload transfers several times slower than the link allows.

        TAGS: transport, ssh, transfer, performance
        """
        if self._sftp_client is not None:
            return self._sftp_client
        client = self._require_client()
        paramiko = _paramiko()
        try:
            self._sftp_client = paramiko.SFTPClient.from_transport(
                client.get_transport(),
                window_size=SFTP_WINDOW_SIZE,
                max_packet_size=SFTP_MAX_PACKET_SIZE,
            )
        except Exception as exc:
            raise TransferError(
                f"the SFTP subsystem on {self.host}:{self.port} could not be opened: {exc}. "
                "sshd must have an sftp-server subsystem configured for file transfer to work."
            ) from exc
        return self._sftp_client


def _paramiko() -> Any:
    """
    Import paramiko on first use.

    Deferred rather than imported at module scope for weight: paramiko drags in `cryptography`,
    which dominates this process's import cost. Nothing else about the module needs it, so a
    caller that constructs a transport and never connects never pays.

    paramiko 4 removed `DSSKey`, which is what broke `fabric` and `pysftp`. Neither is a
    dependency here and neither may become one; a convenience wrapper belongs on top of paramiko
    directly.

    TAGS: transport, ssh, imports
    """
    import paramiko

    return paramiko


def _quiet_close(closeable: Any) -> None:
    """
    Close something, ignoring any failure.

    `Transport.close` runs from `__exit__` while an exception may already be propagating, and a
    failure to tidy up must never replace the error that explains what actually went wrong.

    TAGS: transport, error-handling
    """
    if closeable is None:
        return
    with contextlib.suppress(Exception):
        closeable.close()

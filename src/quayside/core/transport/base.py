"""
The one contract every remote channel implements: run PowerShell, move a file, close.

Everything above this layer — the inventory runner, every preflight check, every executor step —
is written against `Transport` and against nothing else. That is what lets the same engine run
against a real server over SSH, against WinRM in an estate that will not permit SSH, and against
the simulated server the test suite uses, with no branch anywhere in the calling code.

Three constraints below are absolute, and each one cost real time to find:

**Windows PowerShell 5.1 only — `powershell.exe`, never `pwsh`.** Under PowerShell 7 the
`WebAdministration` and `IISAdministration` modules load through the `WinPSCompatSession` shim
and return deserialized objects with a broken `IIS:` drive. There is no error and no warning;
properties are present, methods are missing, and the site data is quietly wrong. A deployment
tool that reasons from quietly wrong data about someone else's production server is the exact
failure this project exists to avoid.

**Never request a PTY.** Windows OpenSSH plus paramiko reports exit status 0 for *every* command
when a PTY is allocated. A failed mutation therefore looks like a success, the executor moves to
the next step, and the journal records a lie. This is the single most dangerous footgun in the
transport layer, and it is invisible in testing because the output still looks right.

**The command shape is fixed** — `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy
Bypass -EncodedCommand <base64 of UTF-16LE>`, with a UTF-8 console preamble and a trailing
`exit $LASTEXITCODE`. `encoded.py` builds it and every implementation must use that builder, so
the bytes that execute are identical whichever channel carried them. Because `-EncodedCommand`
rides on the command line, payloads are bounded near 32 KB; anything larger is uploaded with
`put_file` and invoked with `-File`.

TAGS: transport, remoting, powershell, powershell-quirk, openssh, transfer, timeout
LINKS:
- src/quayside/core/transport/encoded.py — builds the payload every implementation sends
- src/quayside/core/errors.py — the exception family this contract raises
- src/quayside/core/transport/README.md — how the implementations differ and when each is used
- docs/architecture.md — section 4, where this abstraction sits in the engine
- docs/server-prep.md — the server-side prerequisites a transport assumes are already true
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import ClassVar, NamedTuple, final

from quayside.core.errors import RemoteExecutionError
from quayside.core.transport.encoded import build_encoded_command

__all__ = [
    "DEFAULT_COMMAND_TIMEOUT_SECONDS",
    "ExecResult",
    "LineCallback",
    "ProgressCallback",
    "Transport",
]

# Progress leaves core through plain callables and nothing else. A controller passes
# `signals.progress.emit` here; core never learns that Qt exists. See CODING_RULES.md rule 4.
LineCallback = Callable[[str], None]

# (bytes_transferred, total_bytes). Total is known before an upload starts because the local file
# is measured first, so a caller can render a real percentage rather than a spinner.
ProgressCallback = Callable[[int, int], None]

# Five minutes. Long enough for appcmd on a busy box, short enough that a wedged command is
# noticed within one coffee. The inventory collector is slower than this and passes its own.
DEFAULT_COMMAND_TIMEOUT_SECONDS = 300.0


class ExecResult(NamedTuple):
    """
    What one remote command produced: its exit code, both streams, and how long it took.

    A non-zero exit code is *data*, not an exception. A preflight probe that returns 1 has done
    its job — `appcmd list config -section:system.webServer/proxy` exits non-zero with "Unknown
    config section" on every server where ARR is not installed, and that is the answer, not a
    crash. Callers that genuinely cannot continue on failure say so explicitly with
    `raise_for_status()`.

    Both streams are kept separate and both are kept. A PowerShell failure is usually explained
    on stderr while the partial output that shows how far it got sits on stdout, and an error
    report with only one of them is missing the half that matters.

    TAGS: transport, remoting, result, value-object, stdout, stderr
    """

    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0

    @property
    def ok(self) -> bool:
        """
        True when the command exited zero.

        TAGS: transport, result
        """
        return self.exit_code == 0

    @property
    def failed(self) -> bool:
        """
        True when the command exited non-zero.

        TAGS: transport, result
        """
        return self.exit_code != 0

    def raise_for_status(self, context: str = "") -> ExecResult:
        """
        Return this result unchanged, or raise `RemoteExecutionError` if the command failed.

        Returning `self` makes the check chainable — `result = t.run_ps(s).raise_for_status()` —
        so asserting on success costs one call and never a temporary variable that a later edit
        can drift away from.

        `context` is prepended to the message and should name the operation in the words the
        operator would use ("create the application pool"), not the command text, which is
        already carried on the exception.

        TAGS: transport, remoting, error-handling, failure-messages
        """
        if self.ok:
            return self
        subject = context or "the remote command"
        raise RemoteExecutionError(
            f"{subject} failed",
            exit_code=self.exit_code,
            stdout=self.stdout,
            stderr=self.stderr,
        )


class Transport(ABC):
    """
    A live connection to one Windows server, able to run PowerShell and move files.

    Implementations are constructed with whatever they need to reach a host, then used either
    explicitly (`connect()` … `close()`) or as a context manager, which is the preferred form
    because it closes the channel even when a step raises halfway through a deployment.

    An implementation is responsible for three guarantees the callers above it rely on and cannot
    check for themselves: every script goes out through `encoded.py`, no channel ever allocates a
    PTY, and the interpreter on the far side is Windows PowerShell 5.1. Breaking any of the three
    produces wrong results rather than errors.

    TAGS: transport, remoting, powershell, ssh, winrm
    LINKS:
    - src/quayside/core/transport/encoded.py — the command builder every implementation uses
    """

    # Short, stable identifier for this channel: "ssh", "winrm", "simulated". It appears in
    # journal entries and error messages, so it must match the value a ServerProfile records for
    # the same channel — an operator comparing the two should not have to translate.
    name: ClassVar[str] = "transport"

    @abstractmethod
    def connect(self) -> None:
        """
        Open the channel, authenticating as configured.

        Must be idempotent: calling it on an already-open transport is a no-op, because a
        controller that retries a stage should not have to track whether the previous attempt got
        as far as connecting.

        Raises `AuthenticationError` when the host answered and rejected the credentials, and
        `TransportUnavailableError` when it could not be reached at all. The distinction matters
        to the operator because the remedies share nothing — and on Windows OpenSSH a key
        rejected because `administrators_authorized_keys` has loose ACLs looks exactly like a
        wrong key, with the real reason recorded only in the server's own sshd log.

        TAGS: transport, remoting, credentials, ssh, winrm
        """
        ...

    @abstractmethod
    def close(self) -> None:
        """
        Release the channel and every resource behind it.

        Must be safe to call more than once, and must not raise. It runs from `__exit__` while an
        exception is already propagating, and a failure to tidy up must never replace the error
        that explains what actually went wrong.

        TAGS: transport, remoting
        """
        ...

    @abstractmethod
    def is_alive(self) -> bool:
        """
        Report whether the channel is currently usable.

        Cheap and non-raising: it answers from local state, or with at most a probe the caller
        would not notice. A transport that has never connected, or whose socket has since died,
        answers False rather than raising, because callers use this to decide whether to
        reconnect and a raise would defeat the question.

        This is not a health check for the server. It says the channel is open, nothing more.

        TAGS: transport, remoting
        """
        ...

    @abstractmethod
    def run_ps(
        self,
        script: str,
        *,
        timeout: float = DEFAULT_COMMAND_TIMEOUT_SECONDS,
        on_line: LineCallback | None = None,
    ) -> ExecResult:
        """
        Run a PowerShell script on the server and return everything it produced.

        The script is wrapped and encoded by `encoded.build_encoded_command`, never sent raw and
        never sent to `pwsh`. `on_line` receives complete output lines as they arrive, without
        their trailing newline, which is how a long-running apply reports progress; it is called
        on whichever thread the transport is running on, so a controller adapts it into a Qt
        signal rather than touching a widget from inside it.

        **A non-zero exit code is returned, not raised.** This method raises only when it could
        not obtain an answer at all:

        - the command outlived `timeout` — raises `RemoteExecutionError` with `exit_code=None`
          and whatever output was captured. A timeout says nothing about whether the mutation
          happened; the command may still be running on the server, so a caller must verify state
          rather than assume the step did nothing.
        - the channel died mid-command — raises `TransportUnavailableError`.

        Scripts larger than the command-line budget raise `TransportError` from the builder
        instead of being truncated. Upload them with `put_file` and invoke them with `-File`.

        TAGS: transport, remoting, powershell, timeout, stdout, stderr
        LINKS:
        - src/quayside/core/transport/encoded.py — the wrapping and the size guard described here
        """
        ...

    @abstractmethod
    def put_file(
        self,
        local: Path,
        remote_path: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        """
        Copy a local file to `remote_path` on the server, overwriting whatever is there.

        `remote_path` is a Windows path as a string, not a `Path`: the client may be running
        anywhere, and a `PurePosixPath` would quietly rewrite the separators of a path that has
        to survive verbatim into a `web.config`.

        The destination directory must already exist. A transport that created missing parents
        would be performing a filesystem mutation that no plan step described, no journal entry
        recorded, and no ownership check approved — which is precisely the class of unrecorded
        change this tool refuses to make on a server it shares with strangers.

        Raises `TransferError` on any failure, including a partial write. A partially written
        payload must never be reported as success; the executor's rollback depends on knowing
        the file is either fully there or not there.

        TAGS: transport, transfer, filesystem, windows
        """
        ...

    @abstractmethod
    def get_file(self, remote_path: str, local: Path) -> None:
        """
        Copy a file from the server to `local`, overwriting whatever is there.

        The local side is ours, so missing parent directories are created here — the asymmetry
        with `put_file` is deliberate and is the whole difference between our disk and theirs.

        Used for evidence rather than for deployment: an HttpPlatformHandler stdout log after a
        site failed to start, or the `web.config` a rollback needs to restore. Raises
        `TransferError` if the remote file is missing or unreadable.

        TAGS: transport, transfer, filesystem
        """
        ...

    @final
    def encoded_command(self, script: str) -> str:
        """
        Render the exact command line this transport should execute for `script`.

        Marked final, and the only sanctioned route to a command line, so no implementation can
        drift into building its own payload with a different encoding, a missing preamble, or no
        size guard. If a channel needs a different shape, the change belongs in `encoded.py`
        where every transport inherits it at once.

        TAGS: transport, powershell, command, command-line
        """
        return build_encoded_command(script)

    def __enter__(self) -> Transport:
        self.connect()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

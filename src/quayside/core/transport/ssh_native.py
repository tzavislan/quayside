"""
The fallback channel: Windows' own `ssh.exe` and `scp.exe`, driven as subprocesses.

paramiko is the primary SSH channel and this one exists for two situations it cannot cover. The
first is throughput: for a single large archive, `scp.exe` is markedly faster than paramiko's
SFTP, because it is a C client with none of the per-packet Python overhead. The second is
environment — an estate whose keys live in a smart card, an agent, or a `~/.ssh/config` stanza
with a `ProxyJump` will authenticate through the system client when paramiko cannot be told how.

Three consequences of shelling out are worth knowing before you use this channel.

**It is key-only.** `BatchMode=yes` is always set, so `ssh.exe` never prompts. That is not a
convenience setting: a password prompt needs a terminal, a terminal means a PTY, and Windows
OpenSSH under a PTY reports exit status `0` for every command — the single most dangerous failure
mode in this layer. Password authentication therefore belongs on the paramiko channel, which
needs no terminal to supply one.

**There is no persistent connection.** Windows OpenSSH has no `ControlMaster` multiplexing, so
every command and every file copy opens its own TCP connection and its own authentication. Here,
`connect()` proves the credentials work and `close()` is bookkeeping.

**Remote paths may not contain spaces or double quotes.** OpenSSH 9 changed `scp` to move bytes
over the SFTP protocol rather than through a remote shell, and the two disagree about whether the
remote path is shell-expanded. Quoting for one mangles the filename under the other, and guessing
wrong writes a stranger's server somewhere nobody looked. Such a path is refused here and belongs
on the paramiko channel, whose SFTP path never touches a shell.

TAGS: transport, ssh, openssh, native-command, remoting, transfer
LINKS:
- src/quayside/core/transport/base.py — the contract implemented here, including the no-PTY rule
- src/quayside/core/transport/ssh_paramiko.py — the primary channel; LineAssembler comes from it
- src/quayside/core/transport/encoded.py — builds every command line this channel carries
- src/quayside/core/errors.py — the exception family raised here
- docs/server-prep.md — the sshd configuration these failure messages point an operator at
"""

from __future__ import annotations

import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any, NoReturn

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
from quayside.core.transport.encoded import CMD_SHELL_COMMAND_LINE_CHARS, max_script_chars
from quayside.core.transport.ssh_paramiko import ADMIN_KEY_ACL_HINT, LineAssembler

__all__ = [
    "DEFAULT_TRANSFER_TIMEOUT_SECONDS",
    "NativeSshTransport",
    "SSH_LEVEL_EXIT_CODE",
    "classify_ssh_failure",
]

# `ssh` reserves 255 for its own failures. A remote command that genuinely exits 255 is
# indistinguishable by exit code alone, which is why the classification below also insists on an
# ssh-shaped diagnostic and an empty stdout before it treats the run as a channel failure.
SSH_LEVEL_EXIT_CODE = 255

# A release payload is hundreds of megabytes over whatever link the customer has. An hour is
# absurd for a command and merely generous for a copy, which is why transfers have their own.
DEFAULT_TRANSFER_TIMEOUT_SECONDS = 3600.0

# How long the output loop waits on the queue before checking the clock again.
POLL_INTERVAL_SECONDS = 0.05

RECV_CHUNK_BYTES = 64 * 1024

_STDOUT = "stdout"
_STDERR = "stderr"

# Text `ssh` itself writes when the failure is the channel rather than the remote command.
_CHANNEL_MARKERS = (
    "permission denied",
    "host key verification failed",
    "connection refused",
    "connection timed out",
    "connection closed by",
    "connection reset by",
    "no route to host",
    "network is unreachable",
    "could not resolve hostname",
    "kex_exchange_identification",
    "operation timed out",
    "too many authentication failures",
    "no supported authentication methods",
)

# The subset of the above that means the host answered and refused us, rather than never
# answering at all. The remedies share nothing, so the two are separate exception types.
_AUTH_MARKERS = (
    "permission denied",
    "host key verification failed",
    "too many authentication failures",
    "no supported authentication methods",
)

# Windows only. Without it every remote command flashes a console window in front of an operator
# who is looking at a GUI, several times per deployment.
_NO_WINDOW_FLAG = 0x08000000


def classify_ssh_failure(stderr: str) -> str | None:
    """
    Decide whether `ssh` failed at the channel level, and if so which kind of failure it was.

    Returns `"auth"` when the host answered and refused the credentials or the host key,
    `"unavailable"` when it could not be reached at all, and `None` when nothing on stderr looks
    like an ssh diagnostic — in which case the exit code belongs to the remote command and must
    be reported as data rather than raised.

    TAGS: transport, ssh, error-handling, detection
    """
    lowered = stderr.lower()
    if any(marker in lowered for marker in _AUTH_MARKERS):
        return "auth"
    if any(marker in lowered for marker in _CHANNEL_MARKERS):
        return "unavailable"
    return None


class NativeSshTransport(Transport):
    """
    Runs PowerShell on a Windows server by invoking the system `ssh` client.

    Shares the `"ssh"` channel identifier with the paramiko transport on purpose: a
    `ServerProfile` names the channel, not the client library, and an operator comparing a
    journal entry to a profile should not have to know which implementation ran.

    TAGS: transport, ssh, openssh, native-command, remoting
    LINKS:
    - src/quayside/core/transport/ssh_paramiko.py — the primary channel and the default choice
    """

    name = "ssh"

    def __init__(
        self,
        *,
        host: str,
        username: str,
        port: int = DEFAULT_SSH_PORT,
        key_path: Path | None = None,
        known_hosts_path: Path | None = None,
        trust_on_first_use: bool = False,
        connect_timeout: float = 15.0,
        transfer_timeout: float = DEFAULT_TRANSFER_TIMEOUT_SECONDS,
        command_line_limit: int = CMD_SHELL_COMMAND_LINE_CHARS,
        ssh_executable: str | None = None,
        scp_executable: str | None = None,
    ) -> None:
        self.host = host
        self.username = username
        self.port = port
        self.key_path = Path(key_path) if key_path is not None else None
        self.known_hosts_path = Path(known_hosts_path) if known_hosts_path is not None else None
        self.trust_on_first_use = trust_on_first_use
        self.connect_timeout = connect_timeout
        self.transfer_timeout = transfer_timeout
        self.command_line_limit = command_line_limit
        self.ssh_executable = ssh_executable
        self.scp_executable = scp_executable
        self._connected = False

    # ----------------------------------------------------------------------------------
    # The command lines
    # ----------------------------------------------------------------------------------

    def _resolve(self, configured: str | None, program: str) -> str:
        """
        Find the absolute path of `ssh` or `scp`, or explain that it is not installed.

        Resolved rather than invoked by bare name for the same reason `web.config` pins an
        absolute Node path: a bare name resolves through `PATH`, so the binary that runs changes
        whenever anything else on the machine changes `PATH`.

        TAGS: transport, ssh, path, windows
        """
        if configured:
            return configured
        found = shutil.which(program)
        if found is None:
            raise TransportUnavailableError(
                f"{program} is not on PATH. The native SSH channel needs the Windows OpenSSH "
                "client, which is an optional feature on Windows 10 and later; the paramiko "
                "channel needs nothing installed.",
                {self.name: f"{program} not found"},
            )
        return found

    def _common_options(self) -> list[str]:
        """
        The `-o` switches shared by `ssh` and `scp` on this channel.

        `BatchMode=yes` is the important one and is not negotiable: it turns every prompt into an
        immediate failure. A prompt would need a terminal, a terminal means a PTY, and Windows
        OpenSSH under a PTY reports exit status 0 for everything.

        `StrictHostKeyChecking` is `yes` unless trust-on-first-use was asked for, in which case it
        is `accept-new` — which still refuses a key that has *changed*, the case that matters.

        TAGS: transport, ssh, openssh, security
        """
        strictness = "accept-new" if self.trust_on_first_use else "yes"
        options = [
            "-o",
            "BatchMode=yes",
            "-o",
            f"StrictHostKeyChecking={strictness}",
            "-o",
            f"ConnectTimeout={max(1, int(self.connect_timeout))}",
        ]
        if self.known_hosts_path is not None:
            options += ["-o", f"UserKnownHostsFile={self.known_hosts_path}"]
        if self.key_path is not None:
            # IdentitiesOnly stops the agent from substituting some other key it happens to hold.
            # The identity that changes a shared server must be the one the profile names.
            options += ["-i", str(self.key_path), "-o", "IdentitiesOnly=yes"]
        return options

    def ssh_args(self, command: str) -> list[str]:
        """
        The full `ssh` argument vector for one remote command.

        `-T` is the no-PTY rule made explicit. `ssh` allocates no terminal for a command
        invocation anyway, but stating it means a later edit that adds `-t` reads as the change
        it is rather than as a detail nobody weighed.

        TAGS: transport, ssh, openssh, command-line
        """
        return [
            self._resolve(self.ssh_executable, "ssh"),
            "-T",
            "-p",
            str(self.port),
            *self._common_options(),
            f"{self.username}@{self.host}",
            command,
        ]

    def scp_args(self, source: str, destination: str) -> list[str]:
        """
        The full `scp` argument vector for one file copy.

        TAGS: transport, ssh, transfer, command-line
        """
        return [
            self._resolve(self.scp_executable, "scp"),
            "-q",
            "-B",
            "-P",
            str(self.port),
            *self._common_options(),
            source,
            destination,
        ]

    def _remote_spec(self, remote_path: str) -> str:
        """
        Render the `user@host:path` operand `scp` expects.

        TAGS: transport, ssh, transfer
        """
        return f"{self.username}@{self.host}:{remote_path}"

    # ----------------------------------------------------------------------------------
    # Opening and closing
    # ----------------------------------------------------------------------------------

    def connect(self) -> None:
        """
        Prove the host is reachable and the key is accepted, by running an empty script.

        There is no channel to keep open, so this is the only place authentication is checked
        before real work starts. An empty script still carries the console preamble and the exit
        trailer, so the probe exercises the same envelope every later command uses.

        TAGS: transport, ssh, credentials
        """
        if self._connected:
            return
        result = self._invoke(
            self.ssh_args(self.encoded_command("")),
            timeout=self.connect_timeout + 15.0,
            what=f"connecting to {self.host}:{self.port}",
        )
        if result.returncode != 0:
            self._raise_channel_failure(result.stderr.decode("utf-8", "replace"))
        self._connected = True

    def close(self) -> None:
        """
        Mark the channel closed. Nothing is held open, so nothing is released.

        TAGS: transport, ssh
        """
        self._connected = False

    def is_alive(self) -> bool:
        """
        Report whether `connect()` has succeeded and `close()` has not been called since.

        This channel holds no socket between commands — Windows OpenSSH has no `ControlMaster`
        multiplexing — so the honest answer is about our own state, not about the network.

        TAGS: transport, ssh
        """
        return self._connected

    def _raise_channel_failure(self, stderr: str) -> None:
        """
        Turn an `ssh` diagnostic into the right exception, with the remedy attached.

        TAGS: transport, ssh, error-handling, failure-messages
        """
        detail = stderr.strip() or "ssh exited without explaining why"
        kind = classify_ssh_failure(stderr)
        if kind == "auth":
            hint = ADMIN_KEY_ACL_HINT if self.key_path is not None else ""
            raise AuthenticationError(
                f"{self.host}:{self.port} refused the connection for user {self.username!r}: "
                f"{detail}. {hint}".strip()
            )
        raise TransportUnavailableError(
            f"SSH to {self.host}:{self.port} failed: {detail}", {self.name: detail}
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
        Run a PowerShell script on the server, streaming both output streams as they arrive.

        Output is read by two threads because the pipes must be drained concurrently — a remote
        command that fills the stderr pipe while nothing reads it blocks forever — but `on_line`
        is called from *this* thread, off a queue. That keeps the contract's promise that the
        callback runs on whichever thread called `run_ps`, which is what lets a controller adapt
        it into a Qt signal without a thread-affinity bug.

        TAGS: transport, ssh, remoting, powershell, stdout, stderr, timeout
        """
        self._guard_command_line(script)
        started = time.monotonic()
        args = self.ssh_args(self.encoded_command(script))
        stdout = LineAssembler(on_line)
        stderr = LineAssembler(on_line)

        process = self._spawn(args, what=f"running a command on {self.host}:{self.port}")
        try:
            exit_code = self._collect(process, stdout, stderr, timeout=timeout)
        finally:
            stdout.flush()
            stderr.flush()

        result = ExecResult(
            exit_code=exit_code,
            stdout=stdout.text,
            stderr=stderr.text,
            duration_s=time.monotonic() - started,
        )
        # Only when ssh's own reserved code came back with an ssh-shaped diagnostic and no
        # output at all is this a channel failure rather than a remote command that exited 255.
        if (
            exit_code == SSH_LEVEL_EXIT_CODE
            and not result.stdout.strip()
            and classify_ssh_failure(result.stderr) is not None
        ):
            self._raise_channel_failure(result.stderr)
        return result

    def _collect(
        self,
        process: subprocess.Popen[bytes],
        stdout: LineAssembler,
        stderr: LineAssembler,
        *,
        timeout: float,
    ) -> int:
        """
        Drain both pipes until the process exits, and return its exit code.

        Raises `RemoteExecutionError` with `exit_code=None` when the command outlives `timeout`,
        after killing the local `ssh` process. Killing the client says nothing about the server:
        the remote command may well still be running, so a caller must verify state rather than
        assume the step did nothing.

        TAGS: transport, ssh, timeout, stdout, stderr
        """
        chunks: queue.Queue[tuple[str, bytes | None]] = queue.Queue()
        readers = [
            _start_reader(process.stdout, _STDOUT, chunks),
            _start_reader(process.stderr, _STDERR, chunks),
        ]
        deadline = time.monotonic() + timeout
        open_streams = len(readers)

        while open_streams:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._abandon(process, stdout, stderr, timeout)
            try:
                tag, data = chunks.get(timeout=min(POLL_INTERVAL_SECONDS, max(remaining, 0.01)))
            except queue.Empty:
                continue
            if data is None:
                open_streams -= 1
            elif tag == _STDOUT:
                stdout.feed(data)
            else:
                stderr.feed(data)

        try:
            return int(process.wait(timeout=max(deadline - time.monotonic(), 1.0)))
        except subprocess.TimeoutExpired:
            self._abandon(process, stdout, stderr, timeout)

    def _abandon(
        self,
        process: subprocess.Popen[bytes],
        stdout: LineAssembler,
        stderr: LineAssembler,
        timeout: float,
    ) -> NoReturn:
        """
        Kill a command that outlived its budget and report everything it managed to produce.

        TAGS: transport, ssh, timeout, error-handling
        """
        process.kill()
        stdout.flush()
        stderr.flush()
        raise RemoteExecutionError(
            f"the remote command did not finish within {timeout:.0f}s and the local ssh client "
            "was killed. The command may still be running on the server, so verify the server's "
            "state rather than assuming nothing changed",
            exit_code=None,
            stdout=stdout.text,
            stderr=stderr.text,
        )

    def _guard_command_line(self, script: str) -> None:
        """
        Refuse a script too large for the command line this channel actually has.

        Windows OpenSSH hands the command to `cmd.exe` while the server's `DefaultShell` is at
        its factory value, so the ceiling is 8,191 characters rather than the 32,767 of
        `CreateProcess`. Windows truncates an over-long command line instead of refusing it, and
        a truncated payload is still valid PowerShell — a prefix of the script that was approved.

        TAGS: transport, ssh, command-line, validation, safety
        """
        budget = max_script_chars(limit=self.command_line_limit)
        if len(script) <= budget:
            return
        raise TransportError(
            f"This script is {len(script)} characters, and only {budget} fit on a command line "
            f"through this channel (limit {self.command_line_limit}). Upload it with put_file() "
            "and invoke it with -File instead."
        )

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
        Copy a file up with `scp`, then confirm its length on the server before returning.

        `scp -q` reports no intermediate progress, so `on_progress` fires once at the start and
        once at completion. A caller that needs a live percentage should use the paramiko
        channel, whose SFTP path reports every chunk.

        The size check is not decoration. `scp` can leave a short file behind when a link drops,
        and a payload that extracts from a truncated archive fails much later, somewhere that
        does not name the transfer as the cause.

        TAGS: transport, ssh, transfer, filesystem, verification
        """
        local = Path(local)
        if not local.is_file():
            raise TransferError(f"there is no local file to upload at {local}")
        self._guard_remote_path(remote_path)
        total = local.stat().st_size
        if on_progress is not None:
            on_progress(0, total)
        self._transfer(
            self.scp_args(str(local), self._remote_spec(remote_path)),
            f"uploading {local} to {remote_path}",
        )
        self._verify_remote_size(remote_path, total)
        if on_progress is not None:
            on_progress(total, total)

    def get_file(self, remote_path: str, local: Path) -> None:
        """
        Copy a file down with `scp`, creating the local parent directory first.

        TAGS: transport, ssh, transfer, filesystem
        """
        local = Path(local)
        self._guard_remote_path(remote_path)
        local.parent.mkdir(parents=True, exist_ok=True)
        self._transfer(
            self.scp_args(self._remote_spec(remote_path), str(local)),
            f"downloading {remote_path} to {local}",
        )
        if not local.is_file():
            raise TransferError(
                f"scp reported success but {local} is not there. The remote file {remote_path} "
                "is most likely missing or unreadable by this account."
            )

    def _guard_remote_path(self, remote_path: str) -> None:
        """
        Refuse a remote path this channel cannot carry unambiguously.

        OpenSSH 9 switched `scp` from a remote shell to the SFTP protocol, and the two disagree
        about whether the remote path is shell-expanded. A quoted path arrives with literal
        quotes in its name under one and correctly unquoted under the other, and an unquoted path
        with a space becomes two operands under one and a valid filename under the other. Which
        one is running depends on the client and server versions, so the tool refuses the input
        rather than writing a file somewhere nobody will look for it.

        TAGS: transport, ssh, transfer, validation, safety
        """
        if " " not in remote_path and '"' not in remote_path:
            return
        raise TransferError(
            f"The native SSH channel cannot transfer to {remote_path!r}: a remote path "
            "containing a space or a double quote is quoted differently by the two scp wire "
            "protocols, and getting it wrong writes the file under the wrong name. Use the "
            "paramiko channel, whose SFTP transfers never pass through a shell."
        )

    def _transfer(self, args: list[str], what: str) -> None:
        """
        Run one `scp` invocation and turn any failure into a `TransferError`.

        TAGS: transport, ssh, transfer, error-handling
        """
        result = self._invoke(args, timeout=self.transfer_timeout, what=what)
        if result.returncode == 0:
            return
        detail = result.stderr.decode("utf-8", "replace").strip() or "scp gave no explanation"
        raise TransferError(f"{what} failed: {detail}")

    def _verify_remote_size(self, remote_path: str, expected: int) -> None:
        """
        Confirm the uploaded file exists on the server and is exactly the length it should be.

        The path is embedded in a single-quoted PowerShell string with any apostrophe doubled,
        which is PowerShell's own escape; single quotes suppress every other form of expansion,
        so nothing in a filename can become code.

        TAGS: transport, ssh, transfer, verification, powershell
        """
        quoted = remote_path.replace("'", "''")
        script = "\n".join(
            (
                f"$expected = {expected}",
                f"$item = Get-Item -LiteralPath '{quoted}' -ErrorAction SilentlyContinue",
                "if ($null -eq $item) { Write-Output 'missing'; exit 1 }",
                'if ($item.Length -ne $expected) { Write-Output "size $($item.Length)"; exit 1 }',
            )
        )
        result = self.run_ps(script, timeout=self.connect_timeout + 60.0)
        if result.ok:
            return
        raise TransferError(
            f"{remote_path} was uploaded but does not match the local file "
            f"({expected} bytes expected): {result.stdout.strip() or result.stderr.strip()}. "
            "The partial file is left in place; nothing here deletes a file on the server that "
            "no plan step described."
        )

    # ----------------------------------------------------------------------------------
    # Subprocess plumbing
    # ----------------------------------------------------------------------------------

    def _spawn(self, args: list[str], *, what: str) -> subprocess.Popen[bytes]:
        """
        Start a child process with both pipes captured and stdin closed.

        stdin comes from the null device so that any prompt which slips past `BatchMode` reads
        end-of-file and fails immediately instead of hanging a deployment on an invisible cursor.

        TAGS: transport, ssh, native-command, windows
        """
        try:
            return subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                **_platform_options(),
            )
        except OSError as exc:
            raise TransportUnavailableError(
                f"{what} failed to start: {exc}", {self.name: str(exc)}
            ) from exc

    def _invoke(
        self, args: list[str], *, timeout: float, what: str
    ) -> subprocess.CompletedProcess[bytes]:
        """
        Run a child process to completion and return it, without interpreting the exit code.

        Used for the connect probe and for `scp`, neither of which streams anything a caller
        would want line by line.

        TAGS: transport, ssh, native-command
        """
        try:
            return subprocess.run(
                args,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
                **_platform_options(),
            )
        except subprocess.TimeoutExpired as exc:
            raise TransportUnavailableError(
                f"{what} did not finish within {timeout:.0f}s", {self.name: "timed out"}
            ) from exc
        except OSError as exc:
            raise TransportUnavailableError(
                f"{what} failed to start: {exc}", {self.name: str(exc)}
            ) from exc


def _platform_options() -> dict[str, Any]:
    """
    Extra `subprocess` arguments that only apply on Windows.

    TAGS: windows, native-command
    """
    if sys.platform == "win32":
        return {"creationflags": _NO_WINDOW_FLAG}
    return {}


def _start_reader(
    stream: IO[bytes] | None,
    tag: str,
    chunks: queue.Queue[tuple[str, bytes | None]],
) -> threading.Thread:
    """
    Start a daemon thread that pushes one pipe's bytes onto the shared queue.

    A `None` payload marks end of stream, so the consumer knows how many pipes are still open
    without polling either of them. The pipes are opened unbuffered, so one read returns whatever
    has arrived rather than waiting for a full buffer — which is the difference between output
    appearing line by line and appearing in 64 KB steps.

    TAGS: transport, native-command, stdout, stderr
    """

    def pump() -> None:
        """
        Copy one pipe onto the queue until it closes, then post the end-of-stream marker.

        A closed or already-collected pipe raises rather than returning empty, and either way
        the stream is over; the marker still has to be posted or the consumer waits forever.

        TAGS: transport, native-command, stdout, stderr
        """
        try:
            while stream is not None:
                data = stream.read(RECV_CHUNK_BYTES)
                if not data:
                    break
                chunks.put((tag, data))
        except (OSError, ValueError):
            pass
        finally:
            chunks.put((tag, None))

    thread = threading.Thread(target=pump, name=f"quayside-ssh-{tag}", daemon=True)
    thread.start()
    return thread

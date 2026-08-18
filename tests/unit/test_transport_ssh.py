"""
The two SSH channels: the no-PTY rule, fail-closed host keys, streaming, and exit codes.

Nothing here reaches a server. The paramiko channel is exercised through fake channel objects,
and the native channel through a real subprocess running this interpreter, which gives genuine
pipes, genuine buffering and a genuine exit code without needing an ssh client or a host.

TAGS: unit-tests, transport, ssh, openssh, security
LINKS:
- src/quayside/core/transport/ssh_paramiko.py — the primary channel under test
- src/quayside/core/transport/ssh_native.py — the fallback channel under test
- src/quayside/core/transport/base.py — the contract both implementations answer to
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from quayside.core.errors import (
    AuthenticationError,
    RemoteExecutionError,
    TransferError,
    TransportError,
    TransportUnavailableError,
)
from quayside.core.transport import ssh_native, ssh_paramiko
from quayside.core.transport.encoded import decode_encoded_command
from quayside.core.transport.ssh_native import NativeSshTransport, classify_ssh_failure
from quayside.core.transport.ssh_paramiko import (
    LineAssembler,
    ParamikoSshTransport,
    _RejectUnknownHostPolicy,
    _TrustOnFirstUsePolicy,
    fingerprint_of,
)

# ---------------------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------------------


class FakeChannel:
    """A paramiko exec channel that hands back scripted output, and screams if asked for a PTY."""

    def __init__(
        self,
        *,
        out: tuple[bytes, ...] = (),
        err: tuple[bytes, ...] = (),
        exit_code: int = 0,
        never_finishes: bool = False,
    ) -> None:
        self.out = list(out)
        self.err = list(err)
        self.exit_code = exit_code
        self.never_finishes = never_finishes
        self.command: str | None = None
        self.pty_requested = False
        self.closed = False
        self.exit_status_reads = 0
        self.timeout: float | None = None

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def exec_command(self, command: str) -> None:
        self.command = command

    def get_pty(self, *args: object, **kwargs: object) -> None:
        self.pty_requested = True
        raise AssertionError("a PTY must never be requested: it makes every command exit 0")

    def invoke_shell(self, *args: object, **kwargs: object) -> None:
        raise AssertionError("an interactive shell must never be requested")

    def recv_ready(self) -> bool:
        return bool(self.out)

    def recv(self, size: int) -> bytes:
        return self.out.pop(0)

    def recv_stderr_ready(self) -> bool:
        return bool(self.err)

    def recv_stderr(self, size: int) -> bytes:
        return self.err.pop(0)

    def exit_status_ready(self) -> bool:
        return not self.never_finishes and not self.out and not self.err

    def recv_exit_status(self) -> int:
        self.exit_status_reads += 1
        return self.exit_code

    def close(self) -> None:
        self.closed = True


class FakeSshTransportLayer:
    def __init__(self, channel: FakeChannel) -> None:
        self.channel = channel
        self.active = True
        self.session_timeout: float | None = None

    def is_active(self) -> bool:
        return self.active

    def open_session(self, timeout: float | None = None) -> FakeChannel:
        self.session_timeout = timeout
        return self.channel


class FakeClient:
    def __init__(self, channel: FakeChannel) -> None:
        self.layer = FakeSshTransportLayer(channel)
        self.closed = False

    def get_transport(self) -> FakeSshTransportLayer:
        return self.layer

    def close(self) -> None:
        self.closed = True


class FakeSftp:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.puts: list[tuple[str, str, bool]] = []
        self.gets: list[tuple[str, str]] = []
        self.closed = False

    def put(self, local: str, remote: str, callback=None, confirm: bool = True) -> None:
        if self.fail:
            raise OSError("size mismatch in put!  1 != 2")
        self.puts.append((local, remote, confirm))
        if callback is not None:
            callback(1, 2)

    def get(self, remote: str, local: str) -> None:
        if self.fail:
            raise OSError("No such file")
        self.gets.append((remote, local))
        Path(local).write_text("fetched", encoding="utf-8")

    def close(self) -> None:
        self.closed = True


class StubSsh(ParamikoSshTransport):
    """The paramiko transport with its client and SFTP session replaced by fakes."""

    def __init__(self, channel: FakeChannel, *, sftp: FakeSftp | None = None, **kwargs) -> None:
        kwargs.setdefault("host", "server.example")
        kwargs.setdefault("username", "deploy")
        super().__init__(**kwargs)
        self.channel = channel
        self.client = FakeClient(channel)
        self.sftp = sftp or FakeSftp()

    def _open_client(self):
        return self.client

    def _require_sftp(self):
        self._require_client()
        return self.sftp


class FakeHostKey:
    def __init__(self, name: str = "ssh-ed25519", blob: bytes = b"host-key-bytes") -> None:
        self._name = name
        self._blob = blob

    def get_name(self) -> str:
        return self._name

    def asbytes(self) -> bytes:
        return self._blob

    def get_base64(self) -> str:
        return "QUFBQQ=="


def connected(channel: FakeChannel, **kwargs) -> StubSsh:
    transport = StubSsh(channel, **kwargs)
    transport.connect()
    return transport


def module_symbols(module) -> set[str]:
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.Name):
            names.add(node.id)
    return names


# ---------------------------------------------------------------------------------------
# The rule that matters most: no PTY, anywhere, ever
# ---------------------------------------------------------------------------------------


def test_no_ssh_module_contains_code_that_could_request_a_pty() -> None:
    # Windows OpenSSH reports exit status 0 for every command under a PTY, so a failed deployment
    # step would read as a success. A source-level assertion, because the damage from a future
    # edit adding one is silent and the test that would catch it behaviourally may not exist yet.
    for module in (ssh_paramiko, ssh_native):
        symbols = module_symbols(module)
        assert "get_pty" not in symbols, f"{module.__name__} requests a PTY"
        assert "invoke_shell" not in symbols, f"{module.__name__} opens an interactive shell"


def test_running_a_command_never_touches_get_pty() -> None:
    channel = FakeChannel(out=(b"ok\n",))
    transport = connected(channel)

    transport.run_ps("Get-Website")

    assert channel.pty_requested is False


def test_the_native_channel_disables_pty_allocation_explicitly() -> None:
    transport = NativeSshTransport(
        host="server.example", username="deploy", ssh_executable="ssh.exe"
    )

    args = transport.ssh_args("powershell.exe -EncodedCommand AAA=")

    assert "-T" in args
    assert "-t" not in args


# ---------------------------------------------------------------------------------------
# Host key verification fails closed
# ---------------------------------------------------------------------------------------


def test_an_unknown_host_is_refused_by_default(tmp_path: Path) -> None:
    known_hosts = tmp_path / "known_hosts"
    policy = _RejectUnknownHostPolicy(known_hosts)
    key = FakeHostKey()

    with pytest.raises(AuthenticationError) as caught:
        policy.missing_host_key(None, "server.example", key)

    message = str(caught.value)
    assert fingerprint_of(key) in message
    assert str(known_hosts) in message


def test_the_default_policy_is_refusal_and_trust_is_opt_in(tmp_path: Path) -> None:
    known_hosts = tmp_path / "known_hosts"

    default = ParamikoSshTransport(
        host="server.example", username="deploy", known_hosts_path=known_hosts
    )
    opted_in = ParamikoSshTransport(
        host="server.example",
        username="deploy",
        known_hosts_path=known_hosts,
        trust_on_first_use=True,
    )

    assert isinstance(default.host_key_policy(), _RejectUnknownHostPolicy)
    assert isinstance(opted_in.host_key_policy(), _TrustOnFirstUsePolicy)


def test_paramiko_autoaddpolicy_is_never_referenced() -> None:
    # The one-line shortcut that turns host key verification into theatre.
    assert "AutoAddPolicy" not in module_symbols(ssh_paramiko)


def test_trust_on_first_use_appends_rather_than_rewriting_known_hosts(tmp_path: Path) -> None:
    known_hosts = tmp_path / ".ssh" / "known_hosts"
    known_hosts.parent.mkdir(parents=True)
    known_hosts.write_text("other.example ssh-rsa AAAA\n", encoding="ascii")
    policy = _TrustOnFirstUsePolicy(known_hosts)

    policy.missing_host_key(_FakeKeyStoreClient(), "[server.example]:2222", FakeHostKey())

    lines = known_hosts.read_text(encoding="ascii").splitlines()
    assert lines[0] == "other.example ssh-rsa AAAA"
    assert lines[1] == "[server.example]:2222 ssh-ed25519 QUFBQQ=="
    assert policy.accepted == [fingerprint_of(FakeHostKey())]


class _FakeKeyStoreClient:
    def get_host_keys(self):
        return _FakeKeyStore()


class _FakeKeyStore:
    def add(self, hostname: str, keytype: str, key: object) -> None:
        return None


def test_native_ssh_fails_closed_on_host_keys_and_opens_up_only_when_asked() -> None:
    strict = NativeSshTransport(host="h", username="u", ssh_executable="ssh.exe")
    lenient = NativeSshTransport(
        host="h", username="u", ssh_executable="ssh.exe", trust_on_first_use=True
    )

    assert "StrictHostKeyChecking=yes" in strict.ssh_args("cmd")
    # accept-new still refuses a key that changed, which is the case that matters.
    assert "StrictHostKeyChecking=accept-new" in lenient.ssh_args("cmd")


# ---------------------------------------------------------------------------------------
# Streaming, exit codes, and timeouts — paramiko
# ---------------------------------------------------------------------------------------


def test_output_streams_line_by_line_before_the_command_finishes() -> None:
    channel = FakeChannel(out=(b"first\r\nsec", b"ond\r\n"))
    transport = connected(channel)
    seen: list[tuple[str, int]] = []

    def record(line: str) -> None:
        seen.append((line, channel.exit_status_reads))

    result = transport.run_ps("Deploy", on_line=record)

    # Every line arrived before the exit status was ever read: nothing was buffered to the end.
    assert seen == [("first", 0), ("second", 0)]
    assert result.stdout == "first\r\nsecond\r\n"


def test_both_streams_reach_the_progress_callback_and_stay_separate() -> None:
    channel = FakeChannel(out=(b"working\n",), err=(b"a warning\n",), exit_code=0)
    transport = connected(channel)
    seen: list[str] = []

    result = transport.run_ps("Deploy", on_line=seen.append)

    assert sorted(seen) == ["a warning", "working"]
    assert result.stdout == "working\n"
    assert result.stderr == "a warning\n"


def test_a_final_line_without_a_newline_is_still_reported() -> None:
    channel = FakeChannel(out=(b"no trailing newline",))
    transport = connected(channel)
    seen: list[str] = []

    transport.run_ps("Deploy", on_line=seen.append)

    assert seen == ["no trailing newline"]


def test_a_non_zero_exit_code_comes_back_as_data() -> None:
    # `appcmd list config -section:system.webServer/proxy` exits non-zero wherever ARR is absent.
    channel = FakeChannel(out=(b"Unknown config section\n",), exit_code=1)
    transport = connected(channel)

    result = transport.run_ps("appcmd list config -section:system.webServer/proxy")

    assert result.exit_code == 1
    assert result.failed


def test_a_command_that_outlives_its_timeout_raises_with_the_partial_output() -> None:
    channel = FakeChannel(out=(b"started\n",), never_finishes=True)
    transport = connected(channel)

    with pytest.raises(RemoteExecutionError) as caught:
        transport.run_ps("Start-Website", timeout=0.2)

    error = caught.value
    assert error.exit_code is None
    assert "started" in error.stdout
    assert "still be running" in str(error)


def test_the_script_goes_out_as_an_encoded_command() -> None:
    channel = FakeChannel()
    transport = connected(channel)

    transport.run_ps("Get-Website")

    assert channel.command is not None
    assert channel.command.startswith("powershell.exe -NoProfile -NonInteractive")
    assert "Get-Website" not in channel.command
    assert "Get-Website" in decode_encoded_command(channel.command)


def test_the_channel_is_closed_after_every_command() -> None:
    channel = FakeChannel()
    transport = connected(channel)

    transport.run_ps("Get-Website")

    assert channel.closed


def test_a_script_too_large_for_cmd_exe_is_refused_before_it_is_sent() -> None:
    # Windows OpenSSH runs the command through cmd.exe, whose limit is 8,191 — not the 32,767 of
    # CreateProcess. Windows truncates rather than refusing, so the guard has to be ours.
    channel = FakeChannel()
    transport = connected(channel)

    with pytest.raises(TransportError) as caught:
        transport.run_ps("Write-Output 'x'\n" * 400)

    assert "put_file" in str(caught.value)
    assert channel.command is None


def test_running_before_connecting_says_so() -> None:
    transport = StubSsh(FakeChannel())

    with pytest.raises(TransportUnavailableError):
        transport.run_ps("Get-Website")


def test_connect_is_idempotent_and_close_is_safe_twice() -> None:
    transport = StubSsh(FakeChannel())

    transport.connect()
    first = transport.client
    transport.connect()

    assert transport.client is first
    assert transport.is_alive()
    transport.close()
    transport.close()
    assert not transport.is_alive()


# ---------------------------------------------------------------------------------------
# File transfer — paramiko
# ---------------------------------------------------------------------------------------


def test_upload_confirms_the_far_side_and_reports_completion(tmp_path: Path) -> None:
    payload = tmp_path / "release.tar"
    payload.write_bytes(b"x" * 64)
    sftp = FakeSftp()
    transport = connected(FakeChannel(), sftp=sftp)
    progress: list[tuple[int, int]] = []

    transport.put_file(
        payload,
        r"C:\inetpub\site\release.tar",
        on_progress=lambda sent, total: progress.append((sent, total)),
    )

    assert sftp.puts == [(str(payload), r"C:\inetpub\site\release.tar", True)]
    assert progress[-1] == (64, 64)


def test_upload_of_a_missing_local_file_is_a_transfer_error(tmp_path: Path) -> None:
    transport = connected(FakeChannel())

    with pytest.raises(TransferError):
        transport.put_file(tmp_path / "not-there.tar", r"C:\inetpub\site\release.tar")


def test_a_failed_upload_never_reports_success(tmp_path: Path) -> None:
    payload = tmp_path / "release.tar"
    payload.write_bytes(b"x")
    transport = connected(FakeChannel(), sftp=FakeSftp(fail=True))

    with pytest.raises(TransferError) as caught:
        transport.put_file(payload, r"C:\inetpub\site\release.tar")

    assert "size mismatch" in str(caught.value)


def test_download_creates_the_local_parent_directory(tmp_path: Path) -> None:
    target = tmp_path / "evidence" / "stdout.log"
    transport = connected(FakeChannel())

    transport.get_file(r"C:\inetpub\site\logs\stdout.log", target)

    assert target.read_text(encoding="utf-8") == "fetched"


# ---------------------------------------------------------------------------------------
# LineAssembler
# ---------------------------------------------------------------------------------------


def test_a_multibyte_character_split_across_two_reads_survives() -> None:
    seen: list[str] = []
    assembler = LineAssembler(seen.append)

    assembler.feed(b"caf\xc3")
    assembler.feed(b"\xa9\n")

    assert seen == ["café"]


def test_flush_is_idempotent() -> None:
    seen: list[str] = []
    assembler = LineAssembler(seen.append)

    assembler.feed(b"tail")
    assembler.flush()
    assembler.flush()

    assert seen == ["tail"]


def test_the_assembler_keeps_the_whole_text_without_a_callback() -> None:
    assembler = LineAssembler()

    assembler.feed(b"one\ntwo\n")
    assembler.flush()

    assert assembler.text == "one\ntwo\n"


# ---------------------------------------------------------------------------------------
# The native channel, against a real subprocess
# ---------------------------------------------------------------------------------------


class LocalNativeSsh(NativeSshTransport):
    """The native channel with `ssh` replaced by this interpreter running a scripted program."""

    def __init__(self, program: str, **kwargs) -> None:
        kwargs.setdefault("host", "server.example")
        kwargs.setdefault("username", "deploy")
        super().__init__(**kwargs)
        self.program = program

    def ssh_args(self, command: str) -> list[str]:
        self.last_command = command
        return [sys.executable, "-c", self.program]


STREAMING_PROGRAM = (
    "import sys\n"
    "sys.stdout.write('first\\n'); sys.stdout.flush()\n"
    "sys.stderr.write('warned\\n'); sys.stderr.flush()\n"
    "sys.stdout.write('second\\n'); sys.stdout.flush()\n"
    "sys.exit(3)\n"
)


def test_the_native_channel_streams_both_pipes_and_returns_the_exit_code() -> None:
    transport = LocalNativeSsh(STREAMING_PROGRAM)
    seen: list[str] = []

    result = transport.run_ps("Get-Website", on_line=seen.append)

    assert result.exit_code == 3
    assert result.stdout.splitlines() == ["first", "second"]
    assert result.stderr.splitlines() == ["warned"]
    assert sorted(seen) == ["first", "second", "warned"]


def test_the_native_channel_kills_a_command_that_outlives_its_timeout() -> None:
    transport = LocalNativeSsh("import time\ntime.sleep(30)\n")

    with pytest.raises(RemoteExecutionError) as caught:
        transport.run_ps("Start-Website", timeout=0.5)

    assert caught.value.exit_code is None
    assert "still be running" in str(caught.value)


def test_an_ssh_level_refusal_becomes_an_authentication_error() -> None:
    program = (
        "import sys\n"
        "sys.stderr.write('deploy@host: Permission denied (publickey).\\n')\n"
        "sys.exit(255)\n"
    )
    transport = LocalNativeSsh(program, key_path=Path("C:/keys/id_ed25519"))

    with pytest.raises(AuthenticationError) as caught:
        transport.run_ps("Get-Website")

    # The ACL trap is named, because a wrong ACL and a wrong key are indistinguishable here.
    assert "administrators_authorized_keys" in str(caught.value)


def test_a_remote_command_that_genuinely_exits_255_is_still_data() -> None:
    program = "import sys\nsys.stdout.write('done\\n')\nsys.exit(255)\n"
    transport = LocalNativeSsh(program)

    result = transport.run_ps("Get-Website")

    assert result.exit_code == 255


@pytest.mark.parametrize(
    ("stderr", "expected"),
    [
        ("Permission denied (publickey).", "auth"),
        ("Host key verification failed.", "auth"),
        ("ssh: connect to host x port 22: Connection refused", "unavailable"),
        ("ssh: connect to host x port 22: Connection timed out", "unavailable"),
        ("", None),
        ("Get-Website : The term is not recognized", None),
    ],
)
def test_ssh_diagnostics_are_classified(stderr: str, expected: str | None) -> None:
    assert classify_ssh_failure(stderr) == expected


# ---------------------------------------------------------------------------------------
# The native channel's argument vectors
# ---------------------------------------------------------------------------------------


def test_batch_mode_is_always_set_so_nothing_can_prompt() -> None:
    # A prompt needs a terminal, a terminal means a PTY, and a PTY makes every command exit 0.
    transport = NativeSshTransport(host="h", username="u", ssh_executable="ssh.exe")

    assert "BatchMode=yes" in transport.ssh_args("cmd")


def test_a_key_is_offered_by_path_and_nothing_else_is() -> None:
    transport = NativeSshTransport(
        host="h",
        username="u",
        key_path=Path("C:/keys/id_ed25519"),
        ssh_executable="ssh.exe",
    )

    args = transport.ssh_args("cmd")

    assert "-i" in args
    assert "C:\\keys\\id_ed25519" in args or "C:/keys/id_ed25519" in args
    assert "IdentitiesOnly=yes" in args


def test_the_command_is_the_last_argument_and_the_target_precedes_it() -> None:
    transport = NativeSshTransport(
        host="server.example", username="deploy", port=2222, ssh_executable="ssh.exe"
    )

    args = transport.ssh_args("powershell.exe -EncodedCommand AAA=")

    assert args[-1] == "powershell.exe -EncodedCommand AAA="
    assert args[-2] == "deploy@server.example"
    assert "2222" in args


def test_a_remote_path_that_scp_would_quote_ambiguously_is_refused(tmp_path: Path) -> None:
    payload = tmp_path / "release.tar"
    payload.write_bytes(b"x")
    transport = NativeSshTransport(host="h", username="u", ssh_executable="ssh.exe")

    with pytest.raises(TransferError) as caught:
        transport.put_file(payload, r"C:\Program Files\site\release.tar")

    assert "paramiko" in str(caught.value)


def test_scp_arguments_carry_the_same_safety_options() -> None:
    transport = NativeSshTransport(
        host="h", username="u", port=2222, ssh_executable="ssh.exe", scp_executable="scp.exe"
    )

    args = transport.scp_args("local.tar", "u@h:C:\\site\\release.tar")

    assert "BatchMode=yes" in args
    assert "StrictHostKeyChecking=yes" in args
    assert "-P" in args and "2222" in args


# ---------------------------------------------------------------------------------------
# The real libraries, when they happen to be installed
# ---------------------------------------------------------------------------------------


def test_the_paramiko_seam_returns_the_real_module() -> None:
    pytest.importorskip("paramiko", reason="the SSH extra is not installed")

    module = ssh_paramiko._paramiko()

    assert hasattr(module, "SSHClient")
    assert hasattr(module, "SFTPClient")


def test_the_sftp_window_is_tuned_above_paramikos_defaults() -> None:
    # paramiko's control-channel defaults make a large payload several times slower than the link.
    assert ssh_paramiko.SFTP_WINDOW_SIZE > 2 * 1024 * 1024
    assert ssh_paramiko.SFTP_MAX_PACKET_SIZE > 32 * 1024

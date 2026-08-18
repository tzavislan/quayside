"""
The Transport contract: what an implementation must provide, and what callers may rely on.

TAGS: unit-tests, transport, remoting, powershell
LINKS:
- src/quayside/core/transport/base.py — the module under test
- src/quayside/core/transport/README.md — the checklist a new implementation follows
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

from quayside.core.errors import RemoteExecutionError, TransportError
from quayside.core.transport import ExecResult, Transport
from quayside.core.transport.base import DEFAULT_COMMAND_TIMEOUT_SECONDS


class RecordingTransport(Transport):
    """A complete implementation that records what it was asked to do."""

    name = "recording"

    def __init__(self, *, exit_code: int = 0, lines: tuple[str, ...] = ()) -> None:
        self.exit_code = exit_code
        self.lines = lines
        self.connected = False
        self.close_calls = 0
        self.scripts: list[str] = []
        self.commands: list[str] = []
        self.uploads: list[tuple[Path, str]] = []
        self.downloads: list[tuple[str, Path]] = []

    def connect(self) -> None:
        self.connected = True

    def close(self) -> None:
        self.close_calls += 1
        self.connected = False

    def is_alive(self) -> bool:
        return self.connected

    def run_ps(self, script, *, timeout=DEFAULT_COMMAND_TIMEOUT_SECONDS, on_line=None):
        self.scripts.append(script)
        self.commands.append(self.encoded_command(script))
        for line in self.lines:
            if on_line is not None:
                on_line(line)
        return ExecResult(
            exit_code=self.exit_code,
            stdout="\n".join(self.lines),
            stderr="" if self.exit_code == 0 else "it went wrong",
            duration_s=0.5,
        )

    def put_file(self, local, remote_path, *, on_progress=None):
        self.uploads.append((local, remote_path))
        if on_progress is not None:
            on_progress(10, 10)

    def get_file(self, remote_path, local):
        self.downloads.append((remote_path, local))


class MissingGetFile(Transport):
    """Every method except get_file, which is exactly what must be rejected."""

    name = "incomplete"

    def connect(self) -> None:
        return None

    def close(self) -> None:
        return None

    def is_alive(self) -> bool:
        return False

    def run_ps(self, script, *, timeout=DEFAULT_COMMAND_TIMEOUT_SECONDS, on_line=None):
        return ExecResult(exit_code=0)

    def put_file(self, local, remote_path, *, on_progress=None):
        return None


# ---------------------------------------------------------------------------------------
# The abstract contract
# ---------------------------------------------------------------------------------------


def test_the_contract_itself_cannot_be_instantiated() -> None:
    with pytest.raises(TypeError):
        Transport()  # type: ignore[abstract]


def test_a_subclass_missing_a_method_is_rejected_at_construction() -> None:
    with pytest.raises(TypeError) as caught:
        MissingGetFile()  # type: ignore[abstract]

    assert "get_file" in str(caught.value)


def test_a_complete_subclass_constructs() -> None:
    transport = RecordingTransport()

    assert isinstance(transport, Transport)
    assert transport.name == "recording"


def test_every_contract_method_is_abstract() -> None:
    expected = {"connect", "close", "is_alive", "run_ps", "put_file", "get_file"}

    assert Transport.__abstractmethods__ == expected


def test_run_ps_keeps_its_agreed_signature() -> None:
    # Implementations are written against this signature and callers depend on the keywords, so
    # a rename here would break both halves silently until runtime.
    parameters = inspect.signature(Transport.run_ps).parameters

    assert list(parameters) == ["self", "script", "timeout", "on_line"]
    assert parameters["timeout"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["timeout"].default == DEFAULT_COMMAND_TIMEOUT_SECONDS
    assert parameters["on_line"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["on_line"].default is None


def test_put_file_keeps_its_agreed_signature() -> None:
    parameters = inspect.signature(Transport.put_file).parameters

    assert list(parameters) == ["self", "local", "remote_path", "on_progress"]
    assert parameters["on_progress"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["on_progress"].default is None


# ---------------------------------------------------------------------------------------
# Using a transport
# ---------------------------------------------------------------------------------------


def test_the_context_manager_connects_on_entry_and_closes_on_exit() -> None:
    transport = RecordingTransport()

    with transport as entered:
        assert entered is transport
        assert transport.connected
        assert transport.is_alive()

    assert not transport.connected
    assert transport.close_calls == 1


def test_the_channel_closes_even_when_the_body_raises() -> None:
    # A deployment step that raises halfway through must not also leak the channel.
    transport = RecordingTransport()

    with pytest.raises(RuntimeError), transport:
        raise RuntimeError("a step failed")

    assert transport.close_calls == 1
    assert not transport.connected


def test_scripts_go_out_as_encoded_commands() -> None:
    transport = RecordingTransport()

    transport.run_ps("Get-Website")

    command = transport.commands[0]
    assert command.startswith("powershell.exe -NoProfile -NonInteractive")
    assert "-EncodedCommand " in command
    assert "Get-Website" not in command


def test_the_command_builder_is_final_and_guards_size() -> None:
    transport = RecordingTransport()

    with pytest.raises(TransportError):
        transport.encoded_command("#" * 100_000)


def test_progress_arrives_through_an_injected_callback() -> None:
    # The same plain callable a controller adapts into a Qt signal. Core never learns Qt exists.
    seen: list[str] = []
    transport = RecordingTransport(lines=("copying", "extracting"))

    transport.run_ps("Expand-Release", on_line=seen.append)

    assert seen == ["copying", "extracting"]


def test_file_transfer_reports_progress_and_records_its_arguments() -> None:
    progress: list[tuple[int, int]] = []
    transport = RecordingTransport()

    transport.put_file(
        Path("release.tar"),
        r"C:\inetpub\quayside\release.tar",
        on_progress=lambda sent, total: progress.append((sent, total)),
    )
    transport.get_file(r"C:\inetpub\quayside\stdout.log", Path("stdout.log"))

    assert transport.uploads == [(Path("release.tar"), r"C:\inetpub\quayside\release.tar")]
    assert transport.downloads == [(r"C:\inetpub\quayside\stdout.log", Path("stdout.log"))]
    assert progress == [(10, 10)]


# ---------------------------------------------------------------------------------------
# ExecResult
# ---------------------------------------------------------------------------------------


def test_exec_result_defaults_to_a_silent_success() -> None:
    result = ExecResult(exit_code=0)

    assert result.ok
    assert not result.failed
    assert (result.stdout, result.stderr, result.duration_s) == ("", "", 0.0)


def test_exec_result_is_an_immutable_tuple() -> None:
    result = ExecResult(1, "out", "err", 2.5)

    exit_code, stdout, stderr, duration = result
    assert (exit_code, stdout, stderr, duration) == (1, "out", "err", 2.5)
    with pytest.raises(AttributeError):
        result.exit_code = 0  # type: ignore[misc]


def test_a_non_zero_exit_code_is_data_not_an_exception() -> None:
    # `appcmd list config -section:system.webServer/proxy` exits non-zero on every server where
    # ARR is not installed. That is the finding, not a crash, so run_ps must return it.
    transport = RecordingTransport(exit_code=1)

    result = transport.run_ps("appcmd list config -section:system.webServer/proxy")

    assert result.failed
    assert result.exit_code == 1


def test_raise_for_status_returns_the_result_when_the_command_succeeded() -> None:
    result = ExecResult(0, "ok")

    assert result.raise_for_status("read the site list") is result


def test_raise_for_status_carries_the_exit_code_and_both_streams() -> None:
    result = ExecResult(9, "partial output", "the real explanation", 1.0)

    with pytest.raises(RemoteExecutionError) as caught:
        result.raise_for_status("create the application pool")

    error = caught.value
    assert error.exit_code == 9
    assert error.stdout == "partial output"
    assert error.stderr == "the real explanation"
    assert "create the application pool" in str(error)
    assert "9" in str(error)

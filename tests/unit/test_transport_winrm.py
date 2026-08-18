"""
The PSRP over WinRM channel: HTTPS-only, no CredSSP, streaming records, real exit codes.

pypsrp is never contacted here. The runspace pool and pipeline are replaced by fakes that produce
the same record streams a server would, which is enough to check everything the tool depends on:
that the exit code survives a protocol which has no concept of one, that output streams while the
pipeline runs, and that the configuration this channel refuses stays refused.

TAGS: unit-tests, transport, winrm, powershell, security
LINKS:
- src/quayside/core/transport/winrm_pypsrp.py — the channel under test
- src/quayside/core/transport/base.py — the contract it answers to
"""

from __future__ import annotations

from pathlib import Path

import pytest

from quayside.core.errors import (
    ConfigurationError,
    RemoteExecutionError,
    TransferError,
    TransportUnavailableError,
)
from quayside.core.models import DEFAULT_WINRM_HTTP_PORT, DEFAULT_WINRM_HTTPS_PORT
from quayside.core.transport import winrm_pypsrp
from quayside.core.transport.encoded import decode_encoded_command
from quayside.core.transport.winrm_pypsrp import (
    BANNED_AUTH_SCHEMES,
    PsrpWinRmTransport,
    exit_marker,
    wrap_for_psrp,
)

# ---------------------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------------------


class FakeStreams:
    def __init__(self) -> None:
        self.error: list[object] = []
        self.warning: list[object] = []
        self.verbose: list[object] = []
        self.debug: list[object] = []
        self.information: list[object] = []
        self.progress: list[object] = []


class FakePipeline:
    """A PSRP pipeline that plays a scripted sequence of steps, one per poll."""

    def __init__(self, pool: object) -> None:
        self.pool = pool
        self.output: list[object] = []
        self.streams = FakeStreams()
        self.state = "NOT_STARTED"
        self.script: str | None = None
        self.plan: list = []
        self.polls = 0
        self.closed = False
        self.stopped = False

    def add_script(self, script: str) -> FakePipeline:
        self.script = script
        return self

    def begin_invoke(self, *args: object, **kwargs: object) -> None:
        self.state = "RUNNING"

    def poll_invoke(self, timeout: int | None = None) -> None:
        self.polls += 1
        if self.plan:
            self.plan.pop(0)(self)

    def stop(self) -> None:
        self.stopped = True
        self.state = "STOPPED"

    def close(self) -> None:
        self.closed = True

    @property
    def marker(self) -> str:
        assert self.script is not None
        return self.script.split('Write-Output "')[1].split("$LASTEXITCODE")[0]


class FakePool:
    def __init__(self) -> None:
        self.state = "OPENED"
        self.closed = False
        self.opened = False

    def open(self) -> None:
        self.opened = True

    def close(self) -> None:
        self.closed = True


class FakeClient:
    def __init__(self) -> None:
        self.wsman = object()
        self.copies: list[tuple[str, str]] = []
        self.fetches: list[tuple[str, str]] = []
        self.closed = False
        self.fail = False

    def copy(self, src: str, dest: str) -> str:
        if self.fail:
            raise RuntimeError("hash mismatch after transfer")
        self.copies.append((src, dest))
        return dest

    def fetch(self, src: str, dest: str) -> None:
        if self.fail:
            raise RuntimeError("the remote file does not exist")
        self.fetches.append((src, dest))
        Path(dest).write_text("fetched", encoding="utf-8")

    def close(self) -> None:
        self.closed = True


def emit(*records: str):
    def step(pipeline: FakePipeline) -> None:
        pipeline.output.extend(records)

    return step


def emit_error(*records: str):
    def step(pipeline: FakePipeline) -> None:
        pipeline.streams.error.extend(records)

    return step


def finish(exit_code: int):
    def step(pipeline: FakePipeline) -> None:
        pipeline.output.append(f"{pipeline.marker}{exit_code}")
        pipeline.state = "COMPLETED"

    return step


def finish_without_marker():
    def step(pipeline: FakePipeline) -> None:
        pipeline.state = "COMPLETED"

    return step


def pipeline_factory(*steps):
    created: list[FakePipeline] = []

    def factory(pool: object) -> FakePipeline:
        pipeline = FakePipeline(pool)
        pipeline.plan = list(steps)
        created.append(pipeline)
        return pipeline

    factory.created = created  # type: ignore[attr-defined]
    return factory


def connected(monkeypatch: pytest.MonkeyPatch, factory=None, **kwargs) -> PsrpWinRmTransport:
    kwargs.setdefault("host", "server.example")
    kwargs.setdefault("username", "deploy")
    kwargs.setdefault("password", "s3cret")
    transport = PsrpWinRmTransport(**kwargs)
    transport._pool = FakePool()
    transport._client = FakeClient()
    monkeypatch.setattr(winrm_pypsrp, "_runspace_opened_state", lambda: "OPENED")
    if factory is not None:
        monkeypatch.setattr(winrm_pypsrp, "_pipeline_types", lambda: (factory, "RUNNING"))
    return transport


# ---------------------------------------------------------------------------------------
# What this channel refuses
# ---------------------------------------------------------------------------------------


def test_credssp_is_refused_and_the_refusal_explains_itself() -> None:
    with pytest.raises(ConfigurationError) as caught:
        PsrpWinRmTransport(host="h", username="u", password="p", auth="credssp")

    message = str(caught.value)
    assert "delegates reusable credentials" in message
    assert "credssp" in BANNED_AUTH_SCHEMES


def test_basic_authentication_is_refused() -> None:
    with pytest.raises(ConfigurationError):
        PsrpWinRmTransport(host="h", username="u", password="p", auth="basic")


def test_an_unknown_scheme_is_refused_rather_than_passed_through() -> None:
    with pytest.raises(ConfigurationError) as caught:
        PsrpWinRmTransport(host="h", username="u", password="p", auth="magic")

    assert "negotiate" in str(caught.value)


def test_the_cleartext_winrm_port_is_refused() -> None:
    with pytest.raises(ConfigurationError) as caught:
        PsrpWinRmTransport(
            host="h", username="u", password="p", port=DEFAULT_WINRM_HTTP_PORT
        )

    assert str(DEFAULT_WINRM_HTTPS_PORT) in str(caught.value)


def test_tls_is_on_and_certificate_validation_is_the_default() -> None:
    transport = PsrpWinRmTransport(host="h", username="u", password="p")

    options = transport.wsman_options()

    assert transport.port == DEFAULT_WINRM_HTTPS_PORT
    assert options["ssl"] is True
    assert options["cert_validation"] is True


def test_skipping_certificate_validation_takes_an_explicitly_named_argument() -> None:
    transport = PsrpWinRmTransport(
        host="h", username="u", password="p", insecure_skip_certificate_validation=True
    )

    options = transport.wsman_options()

    assert options["cert_validation"] is False
    # Still TLS: the opt-in relaxes verification, it does not fall back to the cleartext port.
    assert options["ssl"] is True


# ---------------------------------------------------------------------------------------
# The wrapper that carries an exit code back
# ---------------------------------------------------------------------------------------


def test_every_marker_is_unique() -> None:
    assert exit_marker() != exit_marker()


def test_the_wrapper_runs_the_encoded_command_and_reports_the_exit_code() -> None:
    script = wrap_for_psrp("powershell.exe -NoProfile -EncodedCommand AAA=", "MARKER")

    lines = script.splitlines()
    assert lines[0] == "$ErrorActionPreference = 'Continue'"
    assert lines[1] == "& powershell.exe -NoProfile -EncodedCommand AAA="
    assert lines[2] == 'Write-Output "MARKER$LASTEXITCODE"'


def test_the_script_reaches_the_server_as_the_same_encoded_payload_ssh_would_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = pipeline_factory(finish(0))
    transport = connected(monkeypatch, factory)

    transport.run_ps("Get-Website")

    sent = factory.created[0].script
    assert "-EncodedCommand" in sent
    assert "Get-Website" not in sent
    command_line = sent.splitlines()[1][2:]
    assert "Get-Website" in decode_encoded_command(command_line)


# ---------------------------------------------------------------------------------------
# Streaming, exit codes and failures
# ---------------------------------------------------------------------------------------


def test_output_records_stream_as_they_arrive(monkeypatch: pytest.MonkeyPatch) -> None:
    factory = pipeline_factory(emit("first"), emit("second"), finish(0))
    transport = connected(monkeypatch, factory)
    seen: list[str] = []

    result = transport.run_ps("Deploy", on_line=seen.append)

    assert seen == ["first", "second"]
    assert result.stdout == "first\nsecond"
    assert result.exit_code == 0


def test_the_exit_marker_never_appears_in_the_output(monkeypatch: pytest.MonkeyPatch) -> None:
    factory = pipeline_factory(emit("real output"), finish(7))
    transport = connected(monkeypatch, factory)
    seen: list[str] = []

    result = transport.run_ps("Deploy", on_line=seen.append)

    assert result.exit_code == 7
    assert result.stdout == "real output"
    assert seen == ["real output"]


def test_a_non_zero_exit_code_is_data_not_an_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    factory = pipeline_factory(emit("Unknown config section"), finish(1))
    transport = connected(monkeypatch, factory)

    result = transport.run_ps("appcmd list config -section:system.webServer/proxy")

    assert result.failed
    assert result.exit_code == 1


def test_a_null_lastexitcode_reads_as_success(monkeypatch: pytest.MonkeyPatch) -> None:
    # A script made only of cmdlets never sets $LASTEXITCODE, so the marker carries nothing.
    def finish_with_null(pipeline: FakePipeline) -> None:
        pipeline.output.append(pipeline.marker)
        pipeline.state = "COMPLETED"

    transport = connected(monkeypatch, pipeline_factory(finish_with_null))

    assert transport.run_ps("Get-Website").exit_code == 0


def test_error_records_are_kept_separate_and_still_streamed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = pipeline_factory(emit("working"), emit_error("it went wrong"), finish(1))
    transport = connected(monkeypatch, factory)
    seen: list[str] = []

    result = transport.run_ps("Deploy", on_line=seen.append)

    assert result.stdout == "working"
    assert result.stderr == "it went wrong"
    assert seen == ["working", "it went wrong"]


def test_a_pipeline_that_never_finishes_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    factory = pipeline_factory(emit("started"))
    transport = connected(monkeypatch, factory)

    with pytest.raises(RemoteExecutionError) as caught:
        transport.run_ps("Start-Website", timeout=0.1)

    assert caught.value.exit_code is None
    assert "started" in caught.value.stdout
    assert factory.created[0].stopped


def test_a_pipeline_that_ends_without_an_exit_code_is_not_reported_as_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = pipeline_factory(emit("half a job"), finish_without_marker())
    transport = connected(monkeypatch, factory)

    with pytest.raises(RemoteExecutionError) as caught:
        transport.run_ps("Deploy")

    assert caught.value.exit_code is None
    assert "verify the server's state" in str(caught.value)


def test_the_pipeline_is_always_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    factory = pipeline_factory(finish(0))
    transport = connected(monkeypatch, factory)

    transport.run_ps("Get-Website")

    assert factory.created[0].closed


def test_running_before_connecting_says_so() -> None:
    transport = PsrpWinRmTransport(host="h", username="u", password="p")

    with pytest.raises(TransportUnavailableError):
        transport.run_ps("Get-Website")


# ---------------------------------------------------------------------------------------
# Opening and closing
# ---------------------------------------------------------------------------------------


def test_connect_opens_one_runspace_and_close_releases_everything(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    def client_type(host: str, **kwargs: object) -> FakeClient:
        seen["host"] = host
        seen["kwargs"] = kwargs
        return FakeClient()

    def pool_type(wsman: object, min_runspaces: int = 1, max_runspaces: int = 1) -> FakePool:
        seen["max_runspaces"] = max_runspaces
        return FakePool()

    monkeypatch.setattr(winrm_pypsrp, "_pypsrp_types", lambda: (client_type, pool_type))
    monkeypatch.setattr(winrm_pypsrp, "_runspace_opened_state", lambda: "OPENED")
    transport = PsrpWinRmTransport(host="server.example", username="deploy", password="p")

    transport.connect()
    pool = transport._pool
    client = transport._client
    transport.connect()

    assert transport._pool is pool
    assert seen["host"] == "server.example"
    assert seen["max_runspaces"] == 1
    assert pool.opened

    transport.close()
    transport.close()
    assert pool.closed and client.closed
    assert not transport.is_alive()


def test_a_rejected_credential_is_an_authentication_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def client_type(host: str, **kwargs: object):
        raise RuntimeError("Received a 401 Unauthorized response from the server")

    monkeypatch.setattr(winrm_pypsrp, "_pypsrp_types", lambda: (client_type, FakePool))
    transport = PsrpWinRmTransport(host="h", username="u", password="p")

    with pytest.raises(Exception) as caught:
        transport.connect()

    assert type(caught.value).__name__ == "AuthenticationError"


def test_a_certificate_failure_names_the_opt_in_without_taking_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def client_type(host: str, **kwargs: object):
        raise RuntimeError("certificate verify failed: self signed certificate")

    monkeypatch.setattr(winrm_pypsrp, "_pypsrp_types", lambda: (client_type, FakePool))
    transport = PsrpWinRmTransport(host="h", username="u", password="p")

    with pytest.raises(TransportUnavailableError) as caught:
        transport.connect()

    assert "insecure_skip_certificate_validation" in str(caught.value)
    assert transport.wsman_options()["cert_validation"] is True


# ---------------------------------------------------------------------------------------
# File transfer
# ---------------------------------------------------------------------------------------


def test_upload_reports_start_and_completion(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    payload = tmp_path / "release.tar"
    payload.write_bytes(b"x" * 32)
    transport = connected(monkeypatch)
    progress: list[tuple[int, int]] = []

    transport.put_file(
        payload,
        r"C:\inetpub\site\release.tar",
        on_progress=lambda sent, total: progress.append((sent, total)),
    )

    assert transport._client.copies == [(str(payload), r"C:\inetpub\site\release.tar")]
    assert progress == [(0, 32), (32, 32)]


def test_a_failed_upload_is_never_reported_as_success(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    payload = tmp_path / "release.tar"
    payload.write_bytes(b"x")
    transport = connected(monkeypatch)
    transport._client.fail = True

    with pytest.raises(TransferError) as caught:
        transport.put_file(payload, r"C:\inetpub\site\release.tar")

    assert "hash mismatch" in str(caught.value)


def test_upload_of_a_missing_local_file_is_a_transfer_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    transport = connected(monkeypatch)

    with pytest.raises(TransferError):
        transport.put_file(tmp_path / "gone.tar", r"C:\inetpub\site\release.tar")


def test_download_creates_the_local_parent_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    transport = connected(monkeypatch)
    target = tmp_path / "evidence" / "stdout.log"

    transport.get_file(r"C:\inetpub\site\logs\stdout.log", target)

    assert target.read_text(encoding="utf-8") == "fetched"


# ---------------------------------------------------------------------------------------
# The real library, when it happens to be installed
# ---------------------------------------------------------------------------------------


def test_the_pypsrp_seam_returns_the_real_types() -> None:
    pytest.importorskip("pypsrp", reason="the WinRM extra is not installed")

    client_type, pool_type = winrm_pypsrp._pypsrp_types()
    powershell_type, running = winrm_pypsrp._pipeline_types()

    assert client_type.__name__ == "Client"
    assert pool_type.__name__ == "RunspacePool"
    assert powershell_type.__name__ == "PowerShell"
    assert running is not None

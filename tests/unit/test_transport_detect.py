"""
Choosing a channel: the probe order, the fall-through rules, and what the failure message says.

These tests run with fakes and no optional dependency, because detection order is the part a
reader of an error message depends on most and it must be verifiable on any machine.

TAGS: unit-tests, transport, detection, ssh, winrm
LINKS:
- src/quayside/core/transport/detect.py — the module under test
- src/quayside/core/models/server.py — ServerProfile and TransportKind, the input to the choice
"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from quayside.core.errors import AuthenticationError, TransportUnavailableError
from quayside.core.models import (
    DEFAULT_SSH_PORT,
    DEFAULT_WINRM_HTTPS_PORT,
    ConnectionSettings,
    ServerProfile,
    TransportKind,
)
from quayside.core.transport.base import ExecResult, Transport
from quayside.core.transport.detect import (
    DEFAULT_FACTORIES,
    TransportCredentials,
    build_ssh_transport,
    build_winrm_transport,
    detect_transport,
    tcp_probe,
    winrm_probe_port,
)

# ---------------------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------------------


class FakeTransport(Transport):
    """A complete Transport that opens, or fails to, on command."""

    def __init__(self, label: str, failure: Exception | None = None) -> None:
        self.name = label
        self.failure = failure
        self.connects = 0
        self.closes = 0
        self.alive = False

    def connect(self) -> None:
        self.connects += 1
        if self.failure is not None:
            raise self.failure
        self.alive = True

    def close(self) -> None:
        self.closes += 1
        self.alive = False

    def is_alive(self) -> bool:
        return self.alive

    def run_ps(self, script, *, timeout=300.0, on_line=None):
        return ExecResult(exit_code=0)

    def put_file(self, local, remote_path, *, on_progress=None):
        return None

    def get_file(self, remote_path, local):
        return None


def profile(**kwargs) -> ServerProfile:
    kwargs.setdefault("id", "prod-1")
    kwargs.setdefault("display_name", "Production")
    kwargs.setdefault("host", "server.example")
    kwargs.setdefault("username", "deploy")
    return ServerProfile(**kwargs)


def probe_returning(answers: dict[int, str | None]):
    calls: list[tuple[str, int, float]] = []

    def probe(host: str, port: int, timeout: float) -> str | None:
        calls.append((host, port, timeout))
        return answers.get(port)

    probe.calls = calls  # type: ignore[attr-defined]
    return probe


def factories_for(**by_kind: FakeTransport):
    def make(transport: FakeTransport):
        def factory(prof: ServerProfile, creds: TransportCredentials) -> FakeTransport:
            return transport

        return factory

    return {
        TransportKind.SSH: make(by_kind["ssh"]),
        TransportKind.WINRM: make(by_kind["winrm"]),
    }


# ---------------------------------------------------------------------------------------
# The order
# ---------------------------------------------------------------------------------------


def test_auto_probes_ssh_first_then_winrm() -> None:
    probe = probe_returning({DEFAULT_SSH_PORT: "refused", DEFAULT_WINRM_HTTPS_PORT: None})
    ssh, winrm = FakeTransport("ssh"), FakeTransport("winrm")

    opened = detect_transport(
        profile(), probe=probe, factories=factories_for(ssh=ssh, winrm=winrm)
    )

    assert [call[1] for call in probe.calls] == [DEFAULT_SSH_PORT, DEFAULT_WINRM_HTTPS_PORT]
    assert opened is winrm
    assert winrm.is_alive()
    assert ssh.connects == 0


def test_the_first_channel_that_answers_wins_and_nothing_else_is_probed() -> None:
    probe = probe_returning({DEFAULT_SSH_PORT: None})
    ssh, winrm = FakeTransport("ssh"), FakeTransport("winrm")

    opened = detect_transport(
        profile(), probe=probe, factories=factories_for(ssh=ssh, winrm=winrm)
    )

    assert opened is ssh
    assert [call[1] for call in probe.calls] == [DEFAULT_SSH_PORT]


def test_a_profile_that_names_its_channel_is_taken_at_its_word() -> None:
    probe = probe_returning({DEFAULT_WINRM_HTTPS_PORT: None})
    ssh, winrm = FakeTransport("ssh"), FakeTransport("winrm")

    opened = detect_transport(
        profile(transport=TransportKind.WINRM),
        probe=probe,
        factories=factories_for(ssh=ssh, winrm=winrm),
    )

    assert opened is winrm
    assert [call[1] for call in probe.calls] == [DEFAULT_WINRM_HTTPS_PORT]


def test_the_probe_is_given_the_profiles_connect_timeout() -> None:
    probe = probe_returning({DEFAULT_SSH_PORT: None})
    settings = ConnectionSettings(connect_timeout_seconds=4.0)

    detect_transport(
        profile(connection=settings),
        probe=probe,
        factories=factories_for(ssh=FakeTransport("ssh"), winrm=FakeTransport("winrm")),
    )

    assert probe.calls[0] == ("server.example", DEFAULT_SSH_PORT, 4.0)


# ---------------------------------------------------------------------------------------
# What happens when a channel fails
# ---------------------------------------------------------------------------------------


def test_nothing_reachable_reports_every_attempt_in_one_sentence() -> None:
    probe = probe_returning({DEFAULT_SSH_PORT: "refused", DEFAULT_WINRM_HTTPS_PORT: "timed out"})

    with pytest.raises(TransportUnavailableError) as caught:
        detect_transport(
            profile(),
            probe=probe,
            factories=factories_for(ssh=FakeTransport("ssh"), winrm=FakeTransport("winrm")),
        )

    error = caught.value
    assert error.attempts == {"ssh": "refused on 22", "winrm": "timed out on 5986"}
    assert "SSH refused on 22, WinRM timed out on 5986" in str(error)


def test_a_rejected_credential_stops_the_search_instead_of_trying_the_other_channel() -> None:
    # Falling through would connect as a different identity than the operator configured, to a
    # server the tool does not own. That is a different action, not a fallback.
    probe = probe_returning({DEFAULT_SSH_PORT: None, DEFAULT_WINRM_HTTPS_PORT: None})
    ssh = FakeTransport("ssh", failure=AuthenticationError("the key was rejected"))
    winrm = FakeTransport("winrm")

    with pytest.raises(AuthenticationError):
        detect_transport(
            profile(), probe=probe, factories=factories_for(ssh=ssh, winrm=winrm)
        )

    assert winrm.connects == 0
    assert ssh.closes == 1


def test_an_unreachable_channel_is_recorded_and_the_next_one_is_tried() -> None:
    probe = probe_returning({DEFAULT_SSH_PORT: None, DEFAULT_WINRM_HTTPS_PORT: None})
    ssh = FakeTransport("ssh", failure=TransportUnavailableError("sshd closed the connection"))
    winrm = FakeTransport("winrm")

    opened = detect_transport(
        profile(), probe=probe, factories=factories_for(ssh=ssh, winrm=winrm)
    )

    assert opened is winrm
    assert ssh.closes == 1


def test_a_channel_that_fails_to_open_everywhere_carries_both_reasons() -> None:
    probe = probe_returning({DEFAULT_SSH_PORT: None, DEFAULT_WINRM_HTTPS_PORT: None})
    ssh = FakeTransport("ssh", failure=TransportUnavailableError("no sftp subsystem"))
    winrm = FakeTransport("winrm", failure=TransportUnavailableError("listener not configured"))

    with pytest.raises(TransportUnavailableError) as caught:
        detect_transport(
            profile(), probe=probe, factories=factories_for(ssh=ssh, winrm=winrm)
        )

    assert set(caught.value.attempts) == {"ssh", "winrm"}
    assert "no sftp subsystem" in str(caught.value)


def test_a_channel_with_no_registered_implementation_is_reported_not_ignored() -> None:
    probe = probe_returning({DEFAULT_SSH_PORT: None, DEFAULT_WINRM_HTTPS_PORT: None})

    with pytest.raises(TransportUnavailableError) as caught:
        detect_transport(profile(), probe=probe, factories={})

    assert set(caught.value.attempts) == {"ssh", "winrm"}


# ---------------------------------------------------------------------------------------
# Ports and factories
# ---------------------------------------------------------------------------------------


def test_a_profile_still_on_the_cleartext_default_is_probed_on_the_https_port() -> None:
    # 5985 is the model's default because it is WinRM's; this tool speaks HTTPS only.
    assert winrm_probe_port(profile()) == DEFAULT_WINRM_HTTPS_PORT


def test_a_profile_that_names_a_winrm_port_is_taken_at_its_word() -> None:
    assert winrm_probe_port(profile(winrm_port=15986)) == 15986


def test_the_ssh_factory_passes_the_key_by_path_and_the_secret_by_value() -> None:
    key = Path("C:/keys/id_ed25519")
    credentials = TransportCredentials(
        password="s3cret", ssh_key_passphrase="pass", trust_on_first_use=True
    )

    transport = build_ssh_transport(
        profile(ssh_key_path=key, ssh_port=2222), credentials
    )

    assert transport.host == "server.example"
    assert transport.port == 2222
    assert transport.key_path == key
    assert transport.trust_on_first_use is True


def test_the_winrm_factory_targets_https_and_leaves_validation_on() -> None:
    transport = build_winrm_transport(profile(), TransportCredentials(password="s3cret"))

    assert transport.port == DEFAULT_WINRM_HTTPS_PORT
    assert transport.insecure_skip_certificate_validation is False


def test_both_concrete_channels_have_a_default_factory() -> None:
    assert set(DEFAULT_FACTORIES) == {TransportKind.SSH, TransportKind.WINRM}


def test_credentials_keep_their_secrets_out_of_the_repr() -> None:
    # Exception messages and logs end up in bug reports.
    text = repr(TransportCredentials(password="s3cret", ssh_key_passphrase="another"))

    assert "s3cret" not in text
    assert "another" not in text


# ---------------------------------------------------------------------------------------
# The probe itself
# ---------------------------------------------------------------------------------------


def test_the_probe_succeeds_against_something_that_is_listening() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        assert tcp_probe("127.0.0.1", port, 5.0) is None
    finally:
        listener.close()


def test_the_probe_reports_a_reason_when_nothing_is_listening() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()

    reason = tcp_probe("127.0.0.1", port, 2.0)

    assert reason is not None
    assert reason == reason.lower()


def test_an_unresolvable_name_is_reported_as_such() -> None:
    reason = tcp_probe("no-such-host.invalid", 22, 2.0)

    assert reason is not None

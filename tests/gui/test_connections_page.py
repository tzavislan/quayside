"""
The connections page: saved targets, the credential boundary, and the five verdicts.

Every test here runs offscreen against the modelled nine-site estate, with the profile file in a
`tmp_path` and the credential backend a dictionary. Neither the developer's own `profiles.json`
nor their real Windows Credential Manager is touched by anything in this module — a widget test
that changed either would be a test that changes the machine it runs on.

No test opens a modal. The password dialog and the file picker are the only two on the page, and
both are exercised through the method behind them rather than through the button.

TAGS: gui-tests, pyside6, offscreen, credentials, server-profile, connectivity, screenshots
LINKS:
- src/quayside/ui/pages/connections_page.py — the page under test
- src/quayside/controllers/connection_controller.py — the controller every action goes through
- src/quayside/core/config/profiles.py — the profile file, redirected into tmp_path here
- src/quayside/core/credentials/store.py — the credential store, backed by a dict here
- src/quayside/ui/widgets/server_form.py — ServerForm, the fields this page lays out; the WinRM
  port checks below are against that shared widget, so the in-flow dialog inherits them
- src/quayside/core/transport/detect.py — winrm_probe_port, the substitution the WinRM port field
  has to stay honest about
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QSpinBox

from quayside.controllers.app_controller import AppController, AppOptions
from quayside.controllers.connection_controller import (
    CHECK_AUTHENTICATED,
    CHECK_ELEVATED,
    CHECK_POWERSHELL,
    CHECK_REACHABLE,
    CHECK_TAR,
    ConnectionController,
    ProbeReport,
    capability_results,
    console_command,
    parse_probe_output,
)
from quayside.core.config import ProfileStore
from quayside.core.credentials import CredentialStore
from quayside.core.errors import AuthenticationError, ConfigurationError, TransportUnavailableError
from quayside.core.models import (
    DEFAULT_WINRM_HTTP_PORT,
    DEFAULT_WINRM_HTTPS_PORT,
    ServerProfile,
    Severity,
    TransportKind,
)
from quayside.core.transport.detect import winrm_probe_port
from quayside.ui.main_window import MainWindow
from quayside.ui.pages.connections_page import ConnectionsPage
from quayside.ui.theme import apply_theme

pytestmark = pytest.mark.gui

# The offscreen platform builds its font database from QT_QPA_FONTDIR and from nothing else. On
# Windows that variable is unset, the database comes up with zero families, and every glyph in a
# screenshot renders as an empty box — the layout is reviewable but not a word of it is.
#
# Set at module scope rather than in a fixture, because Qt builds the font database once during
# the first QApplication construction and every module is imported before any test runs. It is
# repeated here rather than shared with tests/gui/test_shell.py deliberately: a module whose
# artifact is only legible when some other module happened to be collected first is a trap.
# `setdefault` leaves an explicit value alone.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

EXPECTED_CHECKS = (
    CHECK_REACHABLE,
    CHECK_AUTHENTICATED,
    CHECK_ELEVATED,
    CHECK_POWERSHELL,
    CHECK_TAR,
)

FAKE_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END-----"

# What the capability probe looks like coming back from a healthy Windows Server 2019 box.
HEALTHY_PROBE = "\n".join(
    (
        "quayside.psVersion=5.1.17763.5830",
        "quayside.psEdition=Desktop",
        "quayside.elevated=True",
        r"quayside.identity=EXAMPLE\deploy",
        r"quayside.tar=C:\Windows\system32\tar.exe",
    )
)


class FakeKeyring:
    """
    A credential backend that is a dictionary.

    TAGS: gui-tests, credentials, test-infrastructure
    """

    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], str] = {}

    def get_password(self, service_name: str, username: str) -> str | None:
        """
        Return the stored value, or None.

        TAGS: gui-tests, credentials
        """
        return self.entries.get((service_name, username))

    def set_password(self, service_name: str, username: str, password: str) -> None:
        """
        Store a value.

        TAGS: gui-tests, credentials
        """
        self.entries[(service_name, username)] = password

    def delete_password(self, service_name: str, username: str) -> None:
        """
        Remove a value, raising `KeyError` when there is none.

        TAGS: gui-tests, credentials
        """
        del self.entries[(service_name, username)]


@pytest.fixture
def app_controller(qtbot: object) -> Iterator[AppController]:
    """
    A session controller in simulated mode, so no server and no credentials are needed.

    TAGS: gui-tests, fixtures, scenario
    """
    del qtbot  # requested so a QApplication exists before any QObject is built
    built = AppController(AppOptions(simulated=True, log_interval_ms=10))
    yield built
    built.shutdown()


@pytest.fixture
def launched() -> list[Sequence[str]]:
    """
    Every console command the page asked to launch, instead of launching any.

    TAGS: gui-tests, fixtures, process
    """
    return []


@pytest.fixture
def connection(
    app_controller: AppController, tmp_path: Path, launched: list[Sequence[str]]
) -> ConnectionController:
    """
    A connection controller over a temporary profile file and a dictionary credential store.

    TAGS: gui-tests, fixtures, credentials, server-profile
    """

    def record(command: Sequence[str]) -> Any:
        launched.append(list(command))
        return None

    return ConnectionController(
        app_controller,
        store=ProfileStore(tmp_path / "profiles.json"),
        credentials=CredentialStore(FakeKeyring()),
        launcher=record,
    )


@pytest.fixture
def page(
    qtbot: object, app_controller: AppController, connection: ConnectionController
) -> ConnectionsPage:
    """
    The connections page, registered with qtbot so it is torn down with the test.

    TAGS: gui-tests, fixtures
    """
    built = ConnectionsPage(app_controller, connection)
    qtbot.addWidget(built)
    return built


def saved_profile() -> ServerProfile:
    """
    A realistic saved target that authenticates with a stored password over SSH.

    TAGS: gui-tests, fixtures, server-profile
    """
    return ServerProfile(
        id="web-01",
        display_name="web-01 (production)",
        host="web-01.example.com",
        username="deploy",
        transport=TransportKind.SSH,
    )


# --------------------------------------------------------------------------------------
# The page in the shell
# --------------------------------------------------------------------------------------


def test_the_shell_resolves_the_connections_page(app_controller: AppController,
                                                 qtbot: object) -> None:
    """
    The first nav row builds this page rather than a placeholder.

    TAGS: gui-tests, navigation, layout
    """
    window = MainWindow(app_controller)
    qtbot.addWidget(window)
    assert isinstance(window.page("connections"), ConnectionsPage)


def test_the_modelled_estate_is_offered_as_a_target(page: ConnectionsPage) -> None:
    """
    A simulated session opens with the modelled estate selected and no server configured.

    It is a real `ServerProfile` rather than a placeholder row, so selecting it drives the same
    code path a real target does.

    TAGS: gui-tests, scenario, server-profile
    """
    assert page.profile_list.count() == 1
    assert page.current_profile is not None
    assert page.current_profile.id == "simulated"
    assert page.button("console").isEnabled() is False


# --------------------------------------------------------------------------------------
# Connecting
# --------------------------------------------------------------------------------------


def test_testing_a_connection_reports_five_verdicts_and_leaves_the_channel_open(
    page: ConnectionsPage, app_controller: AppController, qtbot: object
) -> None:
    """
    One action opens the channel and answers all five questions about it.

    Reachability and authentication pass against the modelled estate. The three capability
    questions come back as warnings that say why they could not be answered, which is the honest
    result: the simulator models IIS, HTTP.sys and the filesystem, not the interpreter.

    TAGS: gui-tests, connectivity, transport, safety-check
    """
    with qtbot.waitSignal(page.connection.probe_finished, timeout=5000) as blocker:
        page.button("test").click()

    report = blocker.args[0]
    assert isinstance(report, ProbeReport)
    assert [result.name for result in report.results] == list(EXPECTED_CHECKS)
    assert report.connected is True
    assert app_controller.is_connected is True

    verdicts = {result.name: result.severity for result in report.results}
    assert verdicts[CHECK_REACHABLE] is Severity.PASS
    assert verdicts[CHECK_AUTHENTICATED] is Severity.PASS
    assert verdicts[CHECK_ELEVATED] is Severity.WARN

    assert len(page.result_rows) == 5
    assert page.result_rows[0].startswith("Pass - Reachable")
    assert "simulator has no handler" in page.result_rows[2]
    assert "Connected over simulated" in page.notice


def test_disconnecting_closes_the_channel(page: ConnectionsPage, app_controller: AppController,
                                          qtbot: object) -> None:
    """
    The Disconnect button releases the session's transport.

    TAGS: gui-tests, transport
    """
    with qtbot.waitSignal(page.connection.probe_finished, timeout=5000):
        page.button("test").click()
    assert app_controller.is_connected is True

    # `probe_finished` rides on the worker's `finished`; the busy flag is cleared by its
    # `completed`, which is delivered on the next turn of the loop. Clicking a still-disabled
    # button is silently a no-op, so wait for the button rather than for a sleep.
    qtbot.waitUntil(page.button("disconnect").isEnabled, timeout=5000)
    page.button("disconnect").click()
    assert app_controller.is_connected is False
    assert page.notice == "Disconnected."


def test_a_rejected_credential_names_the_administrators_authorized_keys_acl(
    connection: ConnectionController, app_controller: AppController
) -> None:
    """
    A key rejected by sshd is indistinguishable from a wrong key, so the report says so.

    sshd ignores `administrators_authorized_keys` entirely when anyone besides Administrators and
    SYSTEM has rights to it, and records the reason only in its own log. People lose afternoons to
    this, so the failure result carries the `icacls` command that fixes it.

    TAGS: gui-tests, credentials, ssh, openssh, failure-messages
    """
    profile = ServerProfile(
        id="web-01",
        display_name="web-01",
        host="web-01.example.com",
        username="deploy",
        ssh_key_path=Path(r"C:\Users\me\.ssh\id_ed25519"),
    )

    def reject(*args: object, **kwargs: object) -> None:
        raise AuthenticationError("web-01.example.com rejected the key for deploy.")

    app_controller.open_transport = reject  # type: ignore[method-assign]
    report = connection._probe(profile, None)

    assert report.connected is False
    results = {result.name: result for result in report.results}
    assert results[CHECK_REACHABLE].severity is Severity.PASS
    assert results[CHECK_AUTHENTICATED].severity is Severity.FAIL
    assert "administrators_authorized_keys" in results[CHECK_AUTHENTICATED].remediation
    assert "icacls" in results[CHECK_AUTHENTICATED].remediation


def test_an_unreachable_target_carries_every_channel_that_was_tried(
    connection: ConnectionController, app_controller: AppController
) -> None:
    """
    The report reads "SSH refused on 22, WinRM timed out on 5986", not whichever failed last.

    TAGS: gui-tests, connectivity, transport, evidence
    """
    profile = saved_profile()
    attempts = {"ssh": "refused on 22", "winrm": "timed out on 5986"}

    def unreachable(*args: object, **kwargs: object) -> None:
        raise TransportUnavailableError("No usable transport for web-01.example.com.", attempts)

    app_controller.open_transport = unreachable  # type: ignore[method-assign]
    report = connection._probe(profile, None)

    assert report.connected is False
    reachable = report.results[0]
    assert reachable.severity is Severity.FAIL
    assert {row.label: row.detail for row in reachable.evidence} == attempts
    assert report.results[1].name == CHECK_AUTHENTICATED
    assert report.results[1].severity is Severity.WARN


def test_a_healthy_server_passes_all_three_capability_checks() -> None:
    """
    The capability probe's output becomes three passes when the server is set up correctly.

    TAGS: gui-tests, elevation, powershell, tar, safety-check
    """
    results = capability_results(parse_probe_output(HEALTHY_PROBE))

    assert [result.name for result in results] == [CHECK_ELEVATED, CHECK_POWERSHELL, CHECK_TAR]
    assert all(result.severity is Severity.PASS for result in results)


def test_powershell_seven_fails_rather_than_warns() -> None:
    """
    A `pwsh` endpoint is a failure, because the wrongness it produces is silent.

    Under PowerShell 7 the IIS modules load through the WinPSCompatSession shim and return
    deserialized objects with a broken `IIS:` drive. Properties are present, methods are missing,
    and the site data this tool then reasons from is quietly wrong.

    TAGS: gui-tests, powershell, powershell-quirk, safety-check
    """
    facts = parse_probe_output("quayside.psVersion=7.4.2\nquayside.psEdition=Core")
    powershell = capability_results(facts)[1]

    assert powershell.severity is Severity.FAIL
    assert "WinPSCompatSession" in powershell.remediation


def test_an_unelevated_session_fails_because_the_collector_would_look_empty() -> None:
    """
    Without an administrator token the collector reports a server with no sites and no ports.

    That is indistinguishable from an empty machine, and every conflict check would pass — which
    is the worst available failure mode on a box hosting nine other businesses.

    TAGS: gui-tests, elevation, safety-check, safety
    """
    facts = parse_probe_output("quayside.elevated=False\nquayside.psVersion=5.1.17763.1")
    elevation = capability_results(facts)[0]

    assert elevation.severity is Severity.FAIL
    assert "no sites" in elevation.remediation


def test_output_the_interpreter_printed_on_its_own_account_is_not_read_as_an_answer() -> None:
    """
    Only prefixed lines are parsed, so a profile banner cannot contribute a fact.

    TAGS: gui-tests, parsing, powershell, defensive
    """
    facts = parse_probe_output(
        "Loading personal profile...\nelevated=True\nquayside.elevated=False\n"
    )
    assert facts == {"elevated": "False"}


# --------------------------------------------------------------------------------------
# Saving targets
# --------------------------------------------------------------------------------------


def test_saving_the_form_writes_a_profile_and_lists_it(
    page: ConnectionsPage, tmp_path: Path
) -> None:
    """
    A filled-in form becomes a row in the list and an entry in the profile file.

    TAGS: gui-tests, server-profile, configuration
    """
    page.show_profile(saved_profile())
    page.button("save").click()

    assert (tmp_path / "profiles.json").is_file()
    assert page.connection.store.get("web-01") is not None
    titles = [page.profile_list.item(row).text() for row in range(page.profile_list.count())]
    assert "web-01 (production)" in titles


def test_a_target_can_be_created_from_an_empty_form(page: ConnectionsPage) -> None:
    """
    New, type, save — and the id comes from the display name rather than from a placeholder.

    A draft is a form with no `ServerProfile` behind it, because the model refuses one with an
    empty host and a value object that can exist in an invalid state is one every consumer has to
    re-check.

    TAGS: gui-tests, server-profile, configuration, naming
    """
    page.button("new").click()
    assert page.current_profile is None

    page.findChild(QLineEdit, "displayNameField").setText("web-09 (staging)")
    page.findChild(QLineEdit, "hostField").setText("web-09.example.com")
    page.findChild(QLineEdit, "usernameField").setText("deploy")
    page.button("save").click()

    saved = page.connection.store.get("web-09-staging")
    assert saved is not None
    assert saved.host == "web-09.example.com"
    assert page.current_profile is not None
    assert page.current_profile.id == "web-09-staging"


def test_a_malformed_field_is_reported_in_the_notice_rather_than_raised(
    page: ConnectionsPage,
) -> None:
    """
    An empty host is refused by the model, and the page shows why instead of crashing a slot.

    TAGS: gui-tests, server-profile, validation, error-handling
    """
    page.button("new").click()
    assert page.current_profile is None

    page.button("save").click()
    assert "host" in page.notice.lower()
    assert page.connection.store.load() == ()


def test_removing_a_target_leaves_its_credential_alone(page: ConnectionsPage) -> None:
    """
    Deleting a profile does not delete the secret; forgetting one is its own action.

    A secret cannot be recovered, and a profile removed by a mis-click should not take the
    credential with it.

    TAGS: gui-tests, server-profile, credentials, security
    """
    profile = saved_profile()
    page.show_profile(profile)
    page.button("save").click()
    assert page.store_secret("hunter2") is True

    page.show_profile(profile)
    page.button("remove").click()

    assert page.connection.store.get("web-01") is None
    assert page.connection.credentials.has_password_for(profile) is True


# --------------------------------------------------------------------------------------
# The WinRM port, which is not the port it says
# --------------------------------------------------------------------------------------
#
# `winrm_probe_port` reads a stored 5985 as "not configured" and probes 5986; the form has to say
# so without changing what is stored, or the sentinel and the display drift apart. Every check
# here is against `ServerForm`, which the setup dialog shares, so a regression cannot reach only
# one of the two screens.


def winrm_field(page: ConnectionsPage) -> QSpinBox:
    """
    The WinRM port spin box on the page's form.

    TAGS: gui-tests, server-profile, lookup
    """
    field = page.findChild(QSpinBox, "winrmPortField")
    assert field is not None
    return field


def winrm_hint(page: ConnectionsPage) -> str:
    """
    The line under the WinRM port field, which names the port that will be probed.

    TAGS: gui-tests, server-profile, presentation
    """
    label = page.findChild(QLabel, "winrmPortHint")
    assert label is not None
    return label.text()


def test_an_unconfigured_winrm_port_reads_as_automatic_rather_than_as_5985(
    page: ConnectionsPage,
) -> None:
    """
    A new form shows "Automatic (HTTPS 5986)", and nowhere offers 5985 as the port in use.

    The bare 5985 this replaces was read by an operator as "my session runs over cleartext HTTP",
    which is the exact opposite of what happens: the tool has no cleartext WinRM path at all.

    TAGS: gui-tests, server-profile, winrm, transport, presentation, ux
    """
    page.button("new").click()

    field = winrm_field(page)
    assert field.value() == 0
    assert field.text() == f"Automatic (HTTPS {DEFAULT_WINRM_HTTPS_PORT})"
    assert str(DEFAULT_WINRM_HTTP_PORT) not in field.text()

    hint = winrm_hint(page)
    assert str(DEFAULT_WINRM_HTTPS_PORT) in hint
    assert "cleartext" in hint


def test_a_saved_profile_carrying_the_sentinel_also_reads_as_automatic(
    page: ConnectionsPage,
) -> None:
    """
    A profile stored at 5985 is displayed as automatic, because that is what 5985 means.

    Reached through `show_profile` rather than through `new`, because a profile written before
    this change — or by any code path that took the model default — arrives that way.

    TAGS: gui-tests, server-profile, winrm, presentation
    """
    page.show_profile(saved_profile())

    assert saved_profile().winrm_port == DEFAULT_WINRM_HTTP_PORT
    assert winrm_field(page).value() == 0
    assert winrm_field(page).text() == f"Automatic (HTTPS {DEFAULT_WINRM_HTTPS_PORT})"


def test_a_form_left_at_automatic_saves_the_sentinel_untouched(page: ConnectionsPage) -> None:
    """
    The stored value for an untouched form is still 5985, and it is still probed on 5986.

    This is the whole reason automatic is not saved as 5986: writing the HTTPS port here would
    turn every profile nobody edited into an explicit choice, and `winrm_probe_port` would no
    longer be able to tell "not configured" from "the operator asked for this port".

    TAGS: gui-tests, server-profile, winrm, transport, defaults, configuration
    """
    page.button("new").click()
    page.findChild(QLineEdit, "displayNameField").setText("web-09 (staging)")
    page.findChild(QLineEdit, "hostField").setText("web-09.example.com")
    page.findChild(QLineEdit, "usernameField").setText("deploy")
    page.button("save").click()

    saved = page.connection.store.get("web-09-staging")
    assert saved is not None
    assert saved.winrm_port == DEFAULT_WINRM_HTTP_PORT
    assert winrm_probe_port(saved) == DEFAULT_WINRM_HTTPS_PORT


def test_an_explicit_https_port_is_saved_as_typed_and_says_it_matches_automatic(
    page: ConnectionsPage,
) -> None:
    """
    5986 entered by hand is stored as 5986, shown as 5986, and named as automatic's own port.

    An operator being explicit gets identical behaviour to leaving the field alone, and used to
    get no indication of that anywhere. The form now says it.

    TAGS: gui-tests, server-profile, winrm, transport, presentation, ux
    """
    page.show_profile(saved_profile())
    winrm_field(page).setValue(DEFAULT_WINRM_HTTPS_PORT)
    page.button("save").click()

    saved = page.connection.store.get("web-01")
    assert saved is not None
    assert saved.winrm_port == DEFAULT_WINRM_HTTPS_PORT
    assert winrm_probe_port(saved) == DEFAULT_WINRM_HTTPS_PORT

    page.show_profile(saved)
    assert winrm_field(page).value() == DEFAULT_WINRM_HTTPS_PORT
    assert winrm_field(page).text() == str(DEFAULT_WINRM_HTTPS_PORT)
    assert "Automatic" in winrm_hint(page)


def test_an_explicit_non_default_port_survives_the_round_trip_and_is_named(
    page: ConnectionsPage,
) -> None:
    """
    A listener on an unusual port is stored, redisplayed, and probed exactly as entered.

    TAGS: gui-tests, server-profile, winrm, transport, presentation
    """
    page.show_profile(saved_profile())
    winrm_field(page).setValue(15986)
    page.button("save").click()

    saved = page.connection.store.get("web-01")
    assert saved is not None
    assert saved.winrm_port == 15986
    assert winrm_probe_port(saved) == 15986

    page.show_profile(saved)
    assert winrm_field(page).text() == "15986"
    assert "15986" in winrm_hint(page)


def test_typing_the_cleartext_port_says_it_will_not_be_used(page: ConnectionsPage) -> None:
    """
    5985 typed deliberately is reported for what it is: a port this tool will not connect on.

    The value is still stored, because it is the sentinel and refusing it here would be a second
    validator disagreeing with the model. What changes is that the operator is told the probe
    goes to 5986 regardless.

    TAGS: gui-tests, server-profile, winrm, transport, presentation, ux
    """
    page.show_profile(saved_profile())
    winrm_field(page).setValue(DEFAULT_WINRM_HTTP_PORT)

    hint = winrm_hint(page)
    assert "cleartext" in hint
    assert str(DEFAULT_WINRM_HTTPS_PORT) in hint
    assert page.form_profile().winrm_port == DEFAULT_WINRM_HTTP_PORT


# --------------------------------------------------------------------------------------
# The credential boundary
# --------------------------------------------------------------------------------------


def test_a_stored_secret_is_reported_and_can_be_forgotten(page: ConnectionsPage) -> None:
    """
    Storing and forgetting a password both go through Credential Manager, never the form.

    TAGS: gui-tests, credentials, keyring
    """
    profile = saved_profile()
    page.show_profile(profile)
    page.button("save").click()

    assert page.store_secret("correct horse battery staple") is True
    assert page.connection.credentials.password_for(profile) == "correct horse battery staple"

    page.show_profile(profile)
    page.button("forget").click()
    assert page.connection.credentials.has_password_for(profile) is False


def test_a_pasted_private_key_is_refused_and_says_where_a_key_belongs(
    page: ConnectionsPage,
) -> None:
    """
    Key material in the secret field is rejected before the backend can answer "bad data".

    TAGS: gui-tests, credentials, keyring, security, secrets
    """
    profile = saved_profile()
    page.show_profile(profile)
    page.button("save").click()

    assert page.store_secret(FAKE_KEY) is False
    assert "1280" in page.notice
    assert page.connection.credentials.has_password_for(profile) is False


def test_no_widget_on_the_page_ever_holds_the_secret(page: ConnectionsPage) -> None:
    """
    After storing a password, the secret appears in no text this page renders.

    The dialog is transient and its value goes straight to the credential store. A secret that
    reached a field would survive in the widget, in a screenshot, and in an accessibility dump.

    TAGS: gui-tests, credentials, security, secrets
    """
    secret = "s3cret-that-must-not-be-rendered"
    profile = saved_profile()
    page.show_profile(profile)
    page.button("save").click()
    assert page.store_secret(secret) is True

    rendered = "\n".join(
        [page.notice, page.connection.app.status, *page.result_rows]
        + [page.profile_list.item(row).text() for row in range(page.profile_list.count())]
    )
    assert secret not in rendered


def test_a_target_that_uses_no_stored_credential_is_never_looked_up(page: ConnectionsPage) -> None:
    """
    The modelled estate authenticates against nothing, so its credential is not queried at all.

    That is what keeps a screenshot or a widget test from reaching into the machine's real
    Credential Manager.

    TAGS: gui-tests, credentials, scenario, security
    """
    assert page.current_profile is not None
    assert page.current_profile.use_stored_credential is False
    assert page.button("store").isEnabled() is False
    assert page.store_secret("anything") is False


# --------------------------------------------------------------------------------------
# The interactive console
# --------------------------------------------------------------------------------------


def test_the_console_command_opens_a_real_prompt_over_ssh() -> None:
    """
    `ssh -t ... powershell.exe -NoLogo`, with the key by path and a non-default port carried.

    The `-t` is a PTY, which the transport layer bans. That ban exists because Windows OpenSSH
    plus paramiko reports exit status 0 for every command under a PTY, so a failed mutation reads
    as a success. Nothing reads an exit code here: this is a human at a prompt, and without a PTY
    they get no prompt at all.

    TAGS: gui-tests, ssh, command-line, openssh
    """
    profile = ServerProfile(
        id="web-01",
        display_name="web-01",
        host="web-01.example.com",
        username="deploy",
        ssh_port=2222,
        ssh_key_path=Path(r"C:\Users\me\.ssh\id_ed25519"),
        transport=TransportKind.SSH,
    )
    command = console_command(profile)

    assert command[0] == "ssh"
    assert "-i" in command and r"C:\Users\me\.ssh\id_ed25519" in command
    assert command[command.index("-p") + 1] == "2222"
    assert command[-3:] == ["deploy@web-01.example.com", "powershell.exe", "-NoLogo"]


def test_windows_terminal_is_preferred_and_stops_claiming_the_targets_switches() -> None:
    """
    With `wt.exe` present the command becomes a new tab, separated by `--`.

    Without the separator, Windows Terminal parses `ssh -i` as one of its own options and the tab
    opens on an error message instead of a server.

    TAGS: gui-tests, command-line, process, windows
    """
    command = console_command(saved_profile(), r"C:\wt.exe")

    assert command[:2] == [r"C:\wt.exe", "new-tab"]
    assert command[command.index("--") + 1] == "ssh"


def test_a_winrm_target_prompts_for_its_credential_in_the_new_console() -> None:
    """
    The WinRM form ends in `(Get-Credential)` and uses the HTTPS port.

    A password on a command line is readable in the process table by every other tenant on the
    machine that launched it, so it is prompted for in the console instead.

    TAGS: gui-tests, winrm, command-line, security
    """
    profile = ServerProfile(
        id="web-02",
        display_name="web-02",
        host="web-02.example.com",
        username="deploy",
        transport=TransportKind.WINRM,
    )
    command = console_command(profile)

    assert command[0] == "powershell.exe"
    script = command[-1]
    assert "Enter-PSSession" in script
    assert "-UseSSL -Port 5986" in script
    assert "Get-Credential" in script
    assert not any("assword" in part for part in command)


def test_opening_a_console_is_refused_against_the_modelled_estate(
    page: ConnectionsPage, launched: list[Sequence[str]]
) -> None:
    """
    The simulated estate has no address, so an ssh to it would hang until DNS gave up.

    TAGS: gui-tests, scenario, process, defensive
    """
    assert page.current_profile is not None
    with pytest.raises(ConfigurationError):
        page.connection.open_console(page.current_profile)
    assert launched == []


def test_opening_a_console_launches_exactly_one_command(
    page: ConnectionsPage, launched: list[Sequence[str]], tmp_path: Path
) -> None:
    """
    A live profile launches its console command through the injected launcher, once.

    TAGS: gui-tests, process, command-line
    """
    live = AppController(AppOptions(simulated=False, log_interval_ms=10))
    controller = ConnectionController(
        live,
        store=ProfileStore(tmp_path / "live.json"),
        credentials=CredentialStore(FakeKeyring()),
        launcher=lambda command: launched.append(list(command)),
    )
    controller.open_console(saved_profile())

    assert len(launched) == 1
    assert "ssh" in launched[0]
    live.shutdown()


# --------------------------------------------------------------------------------------
# Interaction state
# --------------------------------------------------------------------------------------


def test_actions_are_disabled_while_an_attempt_is_in_flight(page: ConnectionsPage) -> None:
    """
    Every button greys out during a connection attempt and comes back afterwards.

    Coming back goes through the same availability rule as construction, so the console button
    stays disabled in simulated mode rather than being switched on by an unrelated event.

    TAGS: gui-tests, execution, ux
    """
    page.connection.busy_changed.emit(True)
    assert all(not page.button(key).isEnabled() for key in ("test", "save", "console", "store"))

    page.connection.busy_changed.emit(False)
    assert page.button("test").isEnabled() is True
    assert page.button("console").isEnabled() is False


def test_the_host_key_decision_is_per_attempt_and_never_saved(page: ConnectionsPage) -> None:
    """
    Trusting an unknown host key reaches the controller and never reaches the profile.

    Persisted on a profile it would silently apply to every future connection, including the one
    where the host key changed because something else answered on that address.

    TAGS: gui-tests, ssh, security
    """
    assert page.connection.trust_on_first_use is False

    page.connection.set_trust_on_first_use(True)
    assert page.connection.trust_on_first_use is True

    page.show_profile(saved_profile())
    page.button("save").click()
    saved = page.connection.store.get("web-01")
    assert saved is not None
    assert not hasattr(saved, "trust_on_first_use")


def test_the_page_renders_offscreen(
    page: ConnectionsPage, qapp: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture the page after an attempt so a human can review it without running the application.

    TAGS: gui-tests, screenshots, artifacts, visual-review
    """
    style = qapp.style().objectName()
    palette = qapp.palette()
    sheet = qapp.styleSheet()
    apply_theme(qapp)
    try:
        with qtbot.waitSignal(page.connection.probe_finished, timeout=5000):
            page.button("test").click()

        page.resize(980, 620)
        page.show()
        qtbot.waitExposed(page)

        captured = qtbot.screenshot(page)
        destination = artifacts_dir / "connections" / "connections_page.png"
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(captured, destination)
        assert destination.stat().st_size > 0
    finally:
        qapp.setStyle(style)
        qapp.setPalette(palette)
        qapp.setStyleSheet(sheet)

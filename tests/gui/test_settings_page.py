"""
The settings page: what an operator may change, what they may not, and what is never displayed.

Every test runs offscreen with the preferences file in a `tmp_path`, the profile list in another,
and the credential backend a dictionary. Nothing here touches the developer's own `profiles.json`
or their real Windows Credential Manager — a widget test that changed either would be a test that
changes the machine it runs on.

The assertion that matters most is the negative one: the banned-operations list has no editable
control anywhere near it. That list is the tool's promise about what it will not do to a server
hosting nine other businesses, and a settings page is exactly where somebody would look for the
switch that turns one off. There is none, and this proves it rather than trusting the layout.

TAGS: gui-tests, pyside6, offscreen, configuration, credentials, banned-operation, screenshots
LINKS:
- src/quayside/ui/pages/settings_page.py — the page under test
- src/quayside/core/safety/banned.py — explain_rules, the source of the read-only list
- src/quayside/core/config/profiles.py — the profile store, redirected into tmp_path here
- src/quayside/core/credentials/store.py — the credential store, backed by a dict here
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QGroupBox,
    QLineEdit,
    QPushButton,
    QSpinBox,
)

from quayside.controllers.app_controller import AppController, AppOptions
from quayside.core.config import ProfileStore
from quayside.core.credentials import CredentialStore
from quayside.core.models import DEFAULT_RELEASES_TO_RETAIN, ConnectionSettings, ServerProfile
from quayside.core.safety import explain_rules
from quayside.ui.pages.settings_page import InterfaceSettings, SettingsPage
from quayside.ui.theme import apply_theme

pytestmark = pytest.mark.gui

# Same reason as every other module in this suite: the offscreen platform builds its font database
# from QT_QPA_FONTDIR alone, and with none set every glyph in a screenshot is an empty box.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

TICKET = "settings-page"

SECRET = "correct-horse-battery-staple"

# The bans an operator is most likely to go looking for a switch for.
EXPECTED_RULES = (
    "server-restart",
    "web-service-control",
    "apphost-direct-write",
    "non-sni-binding",
    "global-node-switch",
    "foreign-object-mutation",
    "bare-node-interpreter",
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
def controller(qtbot: object) -> Iterator[AppController]:
    """
    A session controller in simulated mode; this page contacts no server at all.

    TAGS: gui-tests, fixtures, scenario
    """
    del qtbot  # requested so a QApplication exists before any QObject is constructed
    built = AppController(AppOptions(simulated=True, log_interval_ms=10))
    yield built
    built.shutdown()


@pytest.fixture
def profiles(tmp_path: Path) -> ProfileStore:
    """
    A profile store holding two saved targets, in a temporary file.

    TAGS: gui-tests, fixtures, server-profile
    """
    store = ProfileStore(tmp_path / "profiles.json")
    store.save([
        ServerProfile(id="web-01", display_name="web-01", host="10.0.0.10", username="deploy"),
        ServerProfile(id="web-02", display_name="web-02", host="10.0.0.11", username="deploy"),
    ])
    return store


@pytest.fixture
def keyring() -> FakeKeyring:
    """
    The dictionary standing in for Windows Credential Manager.

    TAGS: gui-tests, fixtures, credentials
    """
    return FakeKeyring()


@pytest.fixture
def page(
    qtbot: object,
    controller: AppController,
    tmp_path: Path,
    profiles: ProfileStore,
    keyring: FakeKeyring,
) -> SettingsPage:
    """
    The page over a temporary preferences file, a temporary profile list and a fake keyring.

    TAGS: gui-tests, fixtures
    """
    built = SettingsPage(
        controller,
        settings_path=tmp_path / "interface.ini",
        profiles=profiles,
        credentials=CredentialStore(backend=keyring),
    )
    qtbot.addWidget(built)
    return built


@pytest.fixture
def themed(qapp: QApplication) -> Iterator[QApplication]:
    """
    Apply the dark theme to the shared application and put it back afterwards.

    TAGS: gui-tests, fixtures, design
    """
    style = qapp.style().objectName()
    palette = qapp.palette()
    sheet = qapp.styleSheet()
    font = qapp.font()
    apply_theme(qapp)
    yield qapp
    qapp.setStyle(style)
    qapp.setPalette(palette)
    qapp.setStyleSheet(sheet)
    qapp.setFont(font)


def _group(page: SettingsPage, title: str) -> QGroupBox:
    """
    One group box by title, or fail the test naming the ones that are there.

    TAGS: gui-tests, lookup
    """
    for box in page.findChildren(QGroupBox):
        if box.title() == title:
            return box
    pytest.fail(f"no group titled {title!r}; saw "
                f"{[box.title() for box in page.findChildren(QGroupBox)]}")


# --------------------------------------------------------------------------------------
# The refusal list
# --------------------------------------------------------------------------------------


def test_every_refusal_the_engine_declares_is_listed(page: SettingsPage) -> None:
    """
    The list is rendered from `explain_rules()`, so it cannot drift from what the code refuses.

    TAGS: gui-tests, banned-operation, safety, documentation
    """
    rules = tuple(explain_rules())
    assert page.banned_table.table.rowCount() == len(rules)

    identifiers = page.banned_table.column_texts("What it would do")
    for rule_id in EXPECTED_RULES:
        assert rule_id in identifiers, identifiers

    summaries = page.banned_table.column_texts("Refused")
    assert any("iisreset" in text for text in summaries), summaries
    assert any("nvm use" in text for text in summaries), summaries


def test_the_refusal_list_has_no_editable_control_anywhere_near_it(page: SettingsPage) -> None:
    """
    No switch, no checkbox, no field: the bans are documentation, not configuration.

    An override on any of these would affect every site on a machine hosting other people's
    businesses, which is why the engine exposes none — and why this page must not appear to.

    TAGS: gui-tests, banned-operation, safety, read-only, ux
    """
    box = _group(page, "Operations this tool refuses")
    assert box.findChildren(QCheckBox) == []
    assert box.findChildren(QComboBox) == []
    assert box.findChildren(QLineEdit) == []
    assert box.findChildren(QSpinBox) == []
    assert box.findChildren(QPushButton) == []

    table = page.banned_table.table
    for row in range(table.rowCount()):
        for column in range(table.columnCount()):
            item = table.item(row, column)
            assert item is not None
            assert not item.flags() & Qt.ItemFlag.ItemIsEditable

    assert "no setting on this page" in page.banned_table.note_text


def test_each_refusal_explains_the_blast_radius_rather_than_the_pattern(
    page: SettingsPage,
) -> None:
    """
    The reason column says what would break, which is what makes a refusal respected.

    TAGS: gui-tests, banned-operation, failure-messages, ux
    """
    reasons = page.banned_table.column_texts("Why it is refused")
    assert all(len(text) > 40 for text in reasons), reasons
    assert any("every site" in text for text in reasons), reasons


# --------------------------------------------------------------------------------------
# The editable half
# --------------------------------------------------------------------------------------


def test_the_form_starts_from_the_engines_own_defaults(page: SettingsPage) -> None:
    """
    Nothing saved yet means the engine's defaults, not numbers invented by the interface.

    TAGS: gui-tests, configuration, defaults
    """
    values = page.values()
    assert values.releases_to_retain == DEFAULT_RELEASES_TO_RETAIN
    assert values.connect_timeout_seconds == ConnectionSettings().connect_timeout_seconds
    assert values.command_timeout_seconds == ConnectionSettings().command_timeout_seconds
    assert values.staleness_minutes == 15
    assert values.theme == "Dark"


def test_saving_and_reopening_remembers_the_values(
    qtbot: object, controller: AppController, page: SettingsPage, tmp_path: Path,
    profiles: ProfileStore, keyring: FakeKeyring,
) -> None:
    """
    A change survives the page being rebuilt, which is the whole point of remembering it.

    TAGS: gui-tests, configuration, filesystem
    """
    page.apply_settings(InterfaceSettings(releases_to_retain=9, node_version="22.20.0",
                                          staleness_minutes=45))
    with qtbot.waitSignal(page.settings_saved, timeout=2000):
        page.save_button.click()
    assert page.path.is_file()

    reopened = SettingsPage(
        controller,
        settings_path=tmp_path / "interface.ini",
        profiles=profiles,
        credentials=CredentialStore(backend=keyring),
    )
    qtbot.addWidget(reopened)
    assert reopened.values().releases_to_retain == 9
    assert reopened.values().node_version == "22.20.0"
    assert reopened.values().staleness_minutes == 45


def test_restoring_defaults_does_not_write_them(page: SettingsPage) -> None:
    """
    Restore fills the form; Save is still a separate decision.

    TAGS: gui-tests, configuration, ux
    """
    page.apply_settings(InterfaceSettings(releases_to_retain=11))
    page.save()
    assert page.load().releases_to_retain == 11

    page.restore_defaults()
    assert page.values().releases_to_retain == DEFAULT_RELEASES_TO_RETAIN
    assert page.load().releases_to_retain == 11, "restoring must not have written anything"


def test_the_timeouts_are_validated_by_the_engines_own_type(page: SettingsPage) -> None:
    """
    The trio is handed to `ConnectionSettings`, which is where the rules about them live.

    TAGS: gui-tests, connection-settings, validation
    """
    page.apply_settings(InterfaceSettings(connect_timeout_seconds=20, command_timeout_seconds=900,
                                          retry_attempts=3))
    connection = page.values().connection
    assert connection.connect_timeout_seconds == 20
    assert connection.command_timeout_seconds == 900
    assert connection.total_attempts == 4


def test_an_unreadable_preferences_file_falls_back_instead_of_refusing_to_open(
    qtbot: object, controller: AppController, tmp_path: Path
) -> None:
    """
    A corrupt value costs its own field and nothing else.

    Refusing to open would cost the operator the screen they came to fix it with, over a number
    that only decides what a form is pre-filled with.

    TAGS: gui-tests, configuration, defensive, ux
    """
    path = tmp_path / "interface.ini"
    path.write_text("[General]\nreleases_to_retain=not-a-number\n", encoding="utf-8")
    built = SettingsPage(controller, settings_path=path)
    qtbot.addWidget(built)
    assert built.values().releases_to_retain == DEFAULT_RELEASES_TO_RETAIN


# --------------------------------------------------------------------------------------
# Credentials
# --------------------------------------------------------------------------------------


def test_each_saved_target_says_whether_a_password_is_on_file(
    page: SettingsPage, profiles: ProfileStore, keyring: FakeKeyring
) -> None:
    """
    Two targets, one with a stored password, and the list distinguishes them.

    TAGS: gui-tests, credentials, keyring, presentation
    """
    stored = profiles.load()[0]
    CredentialStore(backend=keyring).store_for(stored, SECRET)
    page.refresh_credentials()

    rows = [page.credential_list.item(index).text() for index in
            range(page.credential_list.count())]
    assert len(rows) == 2
    assert any(row.startswith("web-01") and "password stored" in row for row in rows), rows
    assert any(row.startswith("web-02") and "no password stored" in row for row in rows), rows


def test_no_secret_ever_reaches_a_widget(
    page: SettingsPage, profiles: ProfileStore, keyring: FakeKeyring
) -> None:
    """
    The stored password appears nowhere on the page, in any widget, in any state.

    TAGS: gui-tests, credentials, security, secrets
    """
    CredentialStore(backend=keyring).store_for(profiles.load()[0], SECRET)
    page.refresh_credentials()

    rows = [page.credential_list.item(index).text() for index in
            range(page.credential_list.count())]
    assert all(SECRET not in row for row in rows)
    assert all(SECRET not in field.text() for field in page.findChildren(QLineEdit))


def test_forgetting_a_credential_removes_only_that_entry(
    page: SettingsPage, profiles: ProfileStore, keyring: FakeKeyring
) -> None:
    """
    Forget clears the password for the selected target and leaves the profile itself alone.

    TAGS: gui-tests, credentials, keyring, security
    """
    saved = profiles.load()
    store = CredentialStore(backend=keyring)
    store.store_for(saved[0], SECRET)
    store.store_for(saved[1], SECRET)
    page.refresh_credentials()

    page.credential_list.setCurrentRow(0)
    assert page.forget_credential() is True
    assert store.has_password_for(saved[0]) is False
    assert store.has_password_for(saved[1]) is True
    assert len(profiles.load()) == 2


def test_forgetting_with_nothing_selected_is_refused_quietly(page: SettingsPage) -> None:
    """
    No selection, no deletion, and a status line saying so rather than a modal.

    TAGS: gui-tests, credentials, ux
    """
    page.credential_list.setCurrentRow(-1)
    assert page.forget_credential() is False


def test_a_machine_with_no_saved_targets_says_so(
    qtbot: object, controller: AppController, tmp_path: Path, keyring: FakeKeyring
) -> None:
    """
    An empty list reads as "nothing saved" rather than as "no secrets stored".

    TAGS: gui-tests, credentials, ux, defensive
    """
    built = SettingsPage(
        controller,
        settings_path=tmp_path / "interface.ini",
        profiles=ProfileStore(tmp_path / "none.json"),
        credentials=CredentialStore(backend=keyring),
    )
    qtbot.addWidget(built)
    assert built.credential_list.count() == 1
    assert "No saved targets" in built.credential_list.item(0).text()


def test_the_page_contacts_no_server(page: SettingsPage, controller: AppController) -> None:
    """
    Nothing on this page opens a channel or issues a command.

    TAGS: gui-tests, safety, read-only
    """
    page.save()
    page.restore_defaults()
    page.refresh_credentials()
    assert controller.transport is None


# --------------------------------------------------------------------------------------
# Screenshots
# --------------------------------------------------------------------------------------


def _capture(qtbot: object, widget: SettingsPage, artifacts_dir: Path, state: str) -> Path:
    """
    Render the page offscreen and copy the capture to `tests/_artifacts/<ticket>/<state>.png`.

    TAGS: gui-tests, screenshots, artifacts, visual-review
    """
    widget.resize(1100, 820)
    widget.show()
    qtbot.waitExposed(widget)
    captured = qtbot.screenshot(widget)
    destination = artifacts_dir / TICKET / f"{state}.png"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(captured, destination)
    assert destination.stat().st_size > 0
    return destination


def test_the_populated_page_renders_offscreen(
    page: SettingsPage, profiles: ProfileStore, keyring: FakeKeyring, themed: QApplication,
    qtbot: object, artifacts_dir: Path,
) -> None:
    """
    Capture the page with two saved targets, one of them carrying a stored password.

    TAGS: gui-tests, screenshots, visual-review, credentials
    """
    del themed
    CredentialStore(backend=keyring).store_for(profiles.load()[0], SECRET)
    page.refresh_credentials()
    _capture(qtbot, page, artifacts_dir, "populated")


def test_the_empty_page_renders_offscreen(
    qtbot: object, controller: AppController, tmp_path: Path, keyring: FakeKeyring,
    themed: QApplication, artifacts_dir: Path,
) -> None:
    """
    Capture the page on a machine with no saved targets and no preferences file yet.

    TAGS: gui-tests, screenshots, visual-review, ux
    """
    del themed
    built = SettingsPage(
        controller,
        settings_path=tmp_path / "fresh.ini",
        profiles=ProfileStore(tmp_path / "none.json"),
        credentials=CredentialStore(backend=keyring),
    )
    qtbot.addWidget(built)
    _capture(qtbot, built, artifacts_dir, "empty")

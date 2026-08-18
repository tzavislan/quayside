"""
Pick a target, describe how to reach it, and find out what answered.

The stage an operator starts on. A list of saved targets on the left, one form on the right, and
below it the five verdicts a connection attempt produced — reachable, authenticated, elevated,
Windows PowerShell 5.1, tar.exe present. Those five are the whole reason this page shows a result
list rather than a green tick: on a box hosting nine other businesses, "it connected" is not the
question. Whether the session can actually see `applicationHost.config`, and whether the
interpreter on the far side is the one whose IIS modules behave, decides whether everything after
this page is trustworthy.

Nothing here decides anything. The page builds a `ServerProfile` out of its fields and hands it to
`ConnectionController`; verdicts, severities and remediation text all arrive already formed. The
one judgement made in this file is which colour to paint a row, and even that is looked up by
name from the theme so that a WARN and a FAIL can never drift into the same red.

Two dialogs are deliberate and everything else is inline. A password is collected through a modal
with the echo mode set, and a key file through the platform file picker. Everything else — a
malformed port, a profile that would not save, a failed probe — is reported in a notice line above
the form, because a tool that interrupts with a modal for every mistake trains people to dismiss
modals.

TAGS: gui, pyside6, layout, server-profile, credentials, connectivity, ux
LINKS:
- src/quayside/controllers/connection_controller.py — every action on this page goes through it
- src/quayside/controllers/app_controller.py — the session services the page is constructed with
- src/quayside/ui/theme.py — severity_color, so a verdict is never given a colour here
- src/quayside/core/models/server.py — ServerProfile, which validates what the form collects
- src/quayside/ui/pages/README.md — the page contract this implements
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.controllers.connection_controller import ConnectionController, ProbeReport
from quayside.controllers.workers import describe_failure
from quayside.core.models import (
    DEFAULT_SSH_PORT,
    DEFAULT_WINRM_HTTP_PORT,
    CheckResult,
    ConnectionSettings,
    ServerProfile,
    TransportKind,
)
from quayside.ui.theme import DARK, severity_color

__all__ = ["LIST_WIDTH_PX", "ConnectionsPage"]

LIST_WIDTH_PX = 236

_PORT_RANGE = (1, 65535)

# The application stylesheet paints every QWidget with the window background and exempts only
# QLabel, so a checkbox laid into a raised panel draws its own darker rectangle across the whole
# field column. Transparency alone does not fix it: any stylesheet on a QCheckBox switches Qt to
# stylesheet rendering for that widget, and the indicator then has to be described too or it is
# drawn at zero size. Colours come from the palette, so nothing here picks a hue.
#
# This rule belongs in theme.py beside the QLabel exemption. Until it is there, the widget that
# needs it carries it.
_CHECKBOX_QSS = f"""
QCheckBox {{ background: transparent; spacing: 8px; }}
QCheckBox::indicator {{
    width: 13px;
    height: 13px;
    border: 1px solid {DARK.border_strong};
    border-radius: 3px;
    background: {DARK.surface};
}}
QCheckBox::indicator:hover {{ border-color: {DARK.accent}; }}
QCheckBox::indicator:checked {{ background: {DARK.accent}; border-color: {DARK.accent}; }}
"""


class ConnectionsPage(QWidget):
    """
    The saved-target list, the connection form, and the result of the last attempt.

    Constructed with the session's `AppController`. A `ConnectionController` is built for it
    unless one is supplied, which is how a test drives the page against a temporary profile file
    and a fake credential backend instead of the developer's own.

    TAGS: gui, pyside6, layout, server-profile, connectivity
    LINKS:
    - src/quayside/ui/main_window.py — registers this page as the first pipeline stage
    """

    def __init__(
        self,
        controller: AppController,
        connection: ConnectionController | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("connectionsPage")
        self._app = controller
        self._connection = (
            connection if connection is not None else ConnectionController(controller, parent=self)
        )
        self._current: ServerProfile | None = None

        self._notice = QLabel()
        self._profile_list = QListWidget()
        self._result_list = QListWidget()
        self._display_name = QLineEdit()
        self._host = QLineEdit()
        self._username = QLineEdit()
        self._transport = QComboBox()
        self._ssh_port = QSpinBox()
        self._winrm_port = QSpinBox()
        self._key_path = QLineEdit()
        self._credential = QLabel()
        self._trust = QCheckBox("Trust an unknown host key for the next attempt")
        self._buttons: dict[str, QPushButton] = {}

        self._build_layout()
        self._connect_signals()
        self._load()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        Assemble the two columns: the saved-target list, and the form above the results.

        TAGS: gui, layout
        """
        outer = QHBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 22)
        outer.setSpacing(18)
        outer.addLayout(self._build_left_column())

        right = QVBoxLayout()
        right.setSpacing(12)
        self._notice.setWordWrap(True)
        self._notice.setProperty("muted", "true")
        right.addWidget(self._notice)
        right.addWidget(self._build_form_panel())
        right.addLayout(self._build_actions())
        right.addWidget(self._build_results_panel(), 1)
        outer.addLayout(right, 1)

    def _build_left_column(self) -> QVBoxLayout:
        """
        The saved-target list and the two buttons that add to and remove from it.

        TAGS: gui, layout, server-profile
        """
        heading = QLabel("Saved targets")
        heading.setProperty("muted", "true")
        self._profile_list.setObjectName("profileList")
        self._profile_list.setFixedWidth(LIST_WIDTH_PX)

        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        buttons.addWidget(self._button("new", "New", self._on_new))
        buttons.addWidget(self._button("remove", "Remove", self._on_remove))

        column = QVBoxLayout()
        column.setSpacing(8)
        column.addWidget(heading)
        column.addWidget(self._profile_list, 1)
        column.addLayout(buttons)
        return column

    def _build_form_panel(self) -> QFrame:
        """
        The target form: address, identity, channel, ports, key file, and stored credential.

        The two port fields are always shown rather than swapped in behind the transport choice.
        A profile set to `Automatic` uses both, and hiding the one that is not currently selected
        would make an operator believe a wrong value was not in play.

        TAGS: gui, layout, server-profile, transport
        """
        # Object names rather than bare widgets: the stylesheet targets them, and a headless test
        # reaches a field the same way an operator's eye does, by what it is called.
        fields = (
            ("displayNameField", self._display_name),
            ("hostField", self._host),
            ("usernameField", self._username),
            ("transportField", self._transport),
            ("sshPortField", self._ssh_port),
            ("winrmPortField", self._winrm_port),
            ("keyPathField", self._key_path),
            ("credentialLabel", self._credential),
            ("trustHostKeyCheck", self._trust),
        )
        for name, widget in fields:
            widget.setObjectName(name)
        self._trust.setStyleSheet(_CHECKBOX_QSS)

        for kind in TransportKind:
            self._transport.addItem(kind.label, kind)
        self._ssh_port.setRange(*_PORT_RANGE)
        self._winrm_port.setRange(*_PORT_RANGE)
        self._host.setPlaceholderText("web-01.example.com")
        self._username.setPlaceholderText("deploy")
        self._key_path.setPlaceholderText("no key file - authenticate with a stored password")

        key_row = QHBoxLayout()
        key_row.setSpacing(8)
        key_row.addWidget(self._key_path, 1)
        key_row.addWidget(self._button("browse", "Browse...", self._on_browse_key))

        credential_row = QHBoxLayout()
        credential_row.setSpacing(8)
        credential_row.addWidget(self._credential, 1)
        credential_row.addWidget(self._button("store", "Store...", self._on_store_secret))
        credential_row.addWidget(self._button("forget", "Forget", self._on_forget_secret))

        form = QFormLayout()
        form.setContentsMargins(18, 16, 18, 16)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(9)
        form.addRow("Display name", self._display_name)
        form.addRow("Host", self._host)
        form.addRow("Username", self._username)
        form.addRow("Transport", self._transport)
        form.addRow("SSH port", self._ssh_port)
        form.addRow("WinRM port", self._winrm_port)
        form.addRow("SSH key file", key_row)
        form.addRow("Credential", credential_row)
        form.addRow("", self._trust)

        panel = QFrame()
        panel.setObjectName("targetPanel")
        panel.setProperty("panel", "true")
        panel.setLayout(form)
        return panel

    def _build_actions(self) -> QHBoxLayout:
        """
        The action row, with the connection attempt as the primary control.

        TAGS: gui, layout, ux
        """
        row = QHBoxLayout()
        row.setSpacing(8)
        test = self._button("test", "Test connection", self._on_test)
        test.setProperty("primary", "true")
        test.setToolTip(
            "Opens the channel and keeps it: this is how the session connects, and the results "
            "below describe the connection it is now holding."
        )
        row.addWidget(test)
        row.addWidget(self._button("save", "Save profile", self._on_save))
        row.addWidget(self._button("disconnect", "Disconnect", self._on_disconnect))
        row.addWidget(self._button("console", "Open PowerShell on server", self._on_console))
        row.addStretch(1)
        return row

    def _build_results_panel(self) -> QFrame:
        """
        The verdict list from the last attempt.

        TAGS: gui, layout, presentation, safety-check
        """
        heading = QLabel("Connection test")
        heading.setProperty("muted", "true")
        self._result_list.setObjectName("resultList")
        self._result_list.setAlternatingRowColors(True)
        self._result_list.setWordWrap(True)

        layout = QVBoxLayout()
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(8)
        layout.addWidget(heading)
        layout.addWidget(self._result_list, 1)

        panel = QFrame()
        panel.setObjectName("resultsPanel")
        panel.setProperty("panel", "true")
        panel.setLayout(layout)
        return panel

    def _button(self, key: str, text: str, slot: Callable[[], None]) -> QPushButton:
        """
        Build one action button, register it by key, and wire it to its slot.

        Registration is what lets `_on_busy_changed` disable every action from one place, rather
        than from a list that a later button forgets to join.

        TAGS: gui, layout, factory
        """
        button = QPushButton(text)
        button.setObjectName(f"{key}Button")
        button.clicked.connect(slot)
        self._buttons[key] = button
        return button

    def _connect_signals(self) -> None:
        """
        Wire the list, the controller's signals, and the per-attempt host key checkbox.

        TAGS: gui, controllers
        """
        self._profile_list.currentRowChanged.connect(self._on_row_changed)
        self._connection.profiles_changed.connect(self._on_profiles_changed)
        self._connection.probe_finished.connect(self._on_probe_finished)
        self._connection.busy_changed.connect(self._on_busy_changed)
        self._connection.failed.connect(self._on_failed)
        self._trust.toggled.connect(self._connection.set_trust_on_first_use)

    def _load(self) -> None:
        """
        Populate the list at construction and select something sensible to show.

        In simulated mode the modelled estate is prepended, so the page has a target that works
        with no server, no credentials and no risk to anybody's production box.

        TAGS: gui, server-profile, scenario
        """
        self._connection.load_profiles()
        if self._profile_list.count():
            self._profile_list.setCurrentRow(0)
        else:
            self.clear_form()
        self._on_busy_changed(self._connection.busy)

    # ----------------------------------------------------------------------------------
    # What a test or a caller reaches for
    # ----------------------------------------------------------------------------------

    @property
    def connection(self) -> ConnectionController:
        """
        The controller every action on this page goes through.

        TAGS: gui, controllers
        """
        return self._connection

    @property
    def profile_list(self) -> QListWidget:
        """
        The saved-target list on the left.

        TAGS: gui, server-profile
        """
        return self._profile_list

    @property
    def result_list(self) -> QListWidget:
        """
        The verdict list from the last connection attempt.

        TAGS: gui, presentation
        """
        return self._result_list

    @property
    def notice(self) -> str:
        """
        The message currently shown above the form, or an empty string.

        TAGS: gui, presentation
        """
        return self._notice.text()

    @property
    def result_rows(self) -> list[str]:
        """
        The verdict rows as text, in order, for a test that cannot look at a widget.

        TAGS: gui, presentation, summary
        """
        return [self._result_list.item(row).text() for row in range(self._result_list.count())]

    def button(self, key: str) -> QPushButton:
        """
        One action button by key: new, remove, browse, store, forget, test, save,
        disconnect, console.

        TAGS: gui, lookup
        """
        return self._buttons[key]

    @property
    def current_profile(self) -> ServerProfile | None:
        """
        The profile the form was last populated from, saved or not.

        TAGS: gui, server-profile
        """
        return self._current

    def show_profile(self, profile: ServerProfile) -> None:
        """
        Populate the form from a profile and refresh what is said about its credential.

        TAGS: gui, server-profile, presentation
        """
        self._current = profile
        self._display_name.setText(profile.display_name)
        self._host.setText(profile.host)
        self._username.setText(profile.username)
        index = self._transport.findData(profile.transport)
        self._transport.setCurrentIndex(max(index, 0))
        self._ssh_port.setValue(profile.ssh_port)
        self._winrm_port.setValue(profile.winrm_port)
        self._key_path.setText(str(profile.ssh_key_path) if profile.ssh_key_path else "")
        self._refresh_credential(profile)

    def clear_form(self, display_name: str = "New server") -> None:
        """
        Empty the form for a target that does not exist yet, reserving an id for it.

        Deliberately not a `ServerProfile` with blank fields: the model refuses an empty host, and
        a value object that can exist in an invalid state is one every consumer has to re-check. A
        draft is a form plus a reserved id, and it becomes a profile when it is saved.

        TAGS: gui, server-profile, validation
        """
        self._current = None
        self._display_name.setText(display_name)
        self._host.clear()
        self._username.clear()
        self._transport.setCurrentIndex(max(self._transport.findData(TransportKind.AUTO), 0))
        self._ssh_port.setValue(DEFAULT_SSH_PORT)
        self._winrm_port.setValue(DEFAULT_WINRM_HTTP_PORT)
        self._key_path.clear()
        self._credential.setText("Save this target before storing a credential for it.")
        self._on_busy_changed(self._connection.busy)

    def form_profile(self) -> ServerProfile:
        """
        Build a `ServerProfile` from the current field values.

        Validation belongs to the model, not to this method: an empty host or an out-of-range port
        raises out of `ServerProfile.__post_init__`, and every caller here turns that into the
        notice line. Checking it twice would be two places for the rules to disagree.

        A saved target keeps the id it already has, whatever its display name is edited to: the id
        links the profile to its journal entries and its cached snapshot, and renaming a server
        must not orphan either. A draft derives one from the name being typed.

        TAGS: gui, server-profile, validation, naming
        """
        base = self._current
        key_text = self._key_path.text().strip()
        display = self._display_name.text().strip()
        return ServerProfile(
            id=base.id if base is not None else self._connection.next_profile_id(display),
            display_name=display,
            host=self._host.text().strip(),
            username=self._username.text().strip(),
            ssh_port=self._ssh_port.value(),
            winrm_port=self._winrm_port.value(),
            transport=self._transport.currentData() or TransportKind.AUTO,
            ssh_key_path=Path(key_text) if key_text else None,
            use_stored_credential=base.use_stored_credential if base is not None else True,
            credential_key=base.credential_key if base is not None else None,
            connection=base.connection if base is not None else ConnectionSettings(),
        )

    def store_secret(self, secret: str) -> bool:
        """
        Store a secret for the profile on screen, reporting whether it was written.

        Separate from the button so a test can exercise the path without a modal, and so the
        refusals in the credential store — an empty value, key material, an over-long blob — are
        reported through the same notice line as everything else.

        TAGS: gui, credentials, keyring, security
        """
        profile = self._current
        if profile is None:
            self._show_notice("Save this target before storing a credential for it.", DARK.warn)
            return False
        if not profile.use_stored_credential:
            self._show_notice(
                f"'{profile.display_name or profile.id}' does not authenticate with a stored "
                "credential, so there is nowhere for this to go.",
                DARK.warn,
            )
            return False
        try:
            self._connection.store_password(profile, secret)
        except Exception as exc:
            self._show_notice(describe_failure(exc), DARK.fail)
            return False
        self._refresh_credential(profile)
        self._show_notice(f"Stored a credential for '{profile.display_name or profile.id}'.")
        return True

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_profiles_changed(self, profiles: object) -> None:
        """
        Rebuild the saved-target list, keeping the selected profile selected where possible.

        The modelled estate is prepended in simulated mode. It is a real `ServerProfile` rather
        than a placeholder row, so selecting it drives exactly the same code path as a real target.

        TAGS: gui, server-profile, scenario
        """
        entries = list(profiles) if isinstance(profiles, (list, tuple)) else []
        if self._app.options.simulated:
            entries.insert(0, self._app.simulated_profile())

        wanted = self._current.id if self._current is not None else ""
        self._profile_list.blockSignals(True)
        self._profile_list.clear()
        for profile in entries:
            item = QListWidgetItem(profile.display_name or profile.id)
            item.setToolTip(f"{profile.username}@{profile.host}" if profile.host else profile.id)
            item.setData(Qt.ItemDataRole.UserRole, profile)
            self._profile_list.addItem(item)
        self._profile_list.blockSignals(False)

        row = next((i for i, p in enumerate(entries) if p.id == wanted), 0 if entries else -1)
        if row >= 0:
            self._profile_list.setCurrentRow(row)

    def _on_row_changed(self, row: int) -> None:
        """
        Show the newly selected target, and clear results that describe a different one.

        TAGS: gui, server-profile, navigation
        """
        item = self._profile_list.item(row)
        if item is None:
            return
        profile = item.data(Qt.ItemDataRole.UserRole)
        if isinstance(profile, ServerProfile):
            self.show_profile(profile)
            self._result_list.clear()

    def _on_new(self) -> None:
        """
        Put an unsaved target in the form, ready to be filled in and saved.

        TAGS: gui, server-profile
        """
        self._profile_list.setCurrentRow(-1)
        self.clear_form()
        self._result_list.clear()
        self._show_notice("Fill in the target and press Save profile.")

    def _on_remove(self) -> None:
        """
        Delete the selected target from the profile file.

        No confirmation: the entry is a few fields that can be typed again, and the credential is
        deliberately left in Credential Manager, so nothing unrecoverable happens here.

        TAGS: gui, server-profile, configuration
        """
        profile = self._current
        if profile is None:
            return
        self._guard(lambda: self._connection.delete_profile(profile.id))
        self._show_notice(f"Removed '{profile.display_name or profile.id}'.")

    def _on_save(self) -> None:
        """
        Write the form to the profile file.

        TAGS: gui, server-profile, configuration
        """
        profile = self._guard(self.form_profile)
        if profile is None:
            return
        if self._guard(lambda: self._connection.save_profile(profile)) is not None:
            self.show_profile(profile)
            self._show_notice(f"Saved '{profile.display_name or profile.id}'.")

    def _on_test(self) -> None:
        """
        Open a channel to the target in the form and populate the verdict list from the result.

        The form is used rather than the saved profile, so an operator can correct a port and try
        again without saving a target they may be about to discard.

        TAGS: gui, transport, connectivity, execution
        """
        profile = self._guard(self.form_profile)
        if profile is None:
            return
        self._result_list.clear()
        self._show_notice(f"Connecting to {profile.host or profile.id}...")
        self._guard(lambda: self._connection.test_connection(profile))

    def _on_disconnect(self) -> None:
        """
        Close the session's channel.

        TAGS: gui, transport
        """
        self._connection.disconnect()
        self._show_notice("Disconnected.")

    def _on_console(self) -> None:
        """
        Launch a real PowerShell console against the target in its own window.

        TAGS: gui, process, ssh, winrm
        """
        profile = self._guard(self.form_profile)
        if profile is None:
            return
        if self._guard(lambda: self._connection.open_console(profile)) is not None:
            self._show_notice(f"Opened a console on {profile.host}.")

    def _on_browse_key(self) -> None:
        """
        Choose an SSH private key file by path.

        The path is stored and the file is never read here. A key is referenced by path precisely
        because it cannot go into the credential store, and reading one into the interface would
        be the first step towards putting it somewhere it must not be.

        TAGS: gui, ssh, credentials, security, filesystem
        """
        start = self._key_path.text().strip() or str(Path.home() / ".ssh")
        chosen, _ = QFileDialog.getOpenFileName(self, "Select an SSH private key", start)
        if chosen:
            self._key_path.setText(str(Path(chosen)))

    def _on_store_secret(self) -> None:
        """
        Collect a secret in a masked field and hand it to the credential store.

        TAGS: gui, credentials, keyring, security
        """
        profile = self._current
        if profile is None:
            return
        secret, accepted = QInputDialog.getText(
            self,
            self._secret_label(profile),
            self._secret_prompt(profile),
            QLineEdit.EchoMode.Password,
        )
        if accepted:
            self.store_secret(secret)

    def _on_forget_secret(self) -> None:
        """
        Remove this target's stored secret from Credential Manager.

        TAGS: gui, credentials, keyring
        """
        profile = self._current
        if profile is None:
            return
        removed = self._guard(lambda: self._connection.forget_password(profile))
        self._refresh_credential(profile)
        if removed is not None:
            self._show_notice("Removed the stored credential." if removed else "None was stored.")

    def _on_probe_finished(self, report: object) -> None:
        """
        Render a finished attempt as one coloured row per verdict.

        TAGS: gui, presentation, safety-check, connectivity
        """
        if not isinstance(report, ProbeReport):
            return
        self._result_list.clear()
        for result in report.results:
            self._result_list.addItem(_result_item(result))
        self._show_notice(report.summary, _report_color(report))

    def _on_busy_changed(self, busy: bool) -> None:
        """
        Disable every action while an attempt is in flight, and restore them afterwards.

        Restoring goes through `_action_available` rather than enabling everything, so a button
        that was disabled for a reason of its own is not switched back on by an unrelated event.

        TAGS: gui, execution, ux
        """
        for key, button in self._buttons.items():
            button.setEnabled(not busy and self._action_available(key))

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Show a failure the controller handled, in the notice line.

        TAGS: gui, error-handling, presentation
        """
        del exc
        self._show_notice(message, DARK.fail)

    # ----------------------------------------------------------------------------------
    # Helpers
    # ----------------------------------------------------------------------------------

    def _guard(self, action: Callable[[], Any]) -> Any:
        """
        Run an action, turning any failure into the notice line rather than a traceback.

        Every action on this page is one click by a person who may have mistyped a port. The
        alternative to catching here is an unhandled exception in a slot, which Qt prints to a
        console the operator does not have open.

        TAGS: gui, error-handling, defensive
        """
        try:
            return action()
        except Exception as exc:
            self._show_notice(describe_failure(exc), DARK.fail)
            return None

    def _show_notice(self, text: str, color: str = "") -> None:
        """
        Put one line above the form, in the given colour or the muted default.

        TAGS: gui, presentation
        """
        self._notice.setText(text)
        self._notice.setStyleSheet(f"color: {color};" if color else "")
        self._app.set_status(text)

    def _action_available(self, key: str) -> bool:
        """
        Whether one action makes sense for the target on screen, ignoring whether it is busy.

        TAGS: gui, ux, server-profile
        """
        if key == "console":
            return not self._app.options.simulated
        if key in ("store", "forget"):
            return self._current is not None and self._current.use_stored_credential
        return True

    def _refresh_credential(self, profile: ServerProfile) -> None:
        """
        Say whether a secret is on file for this target, and what kind it would be.

        A profile that does not authenticate with a stored credential is not looked up at all.
        That is what keeps the modelled estate — which authenticates against nothing — from
        reaching into the machine's real Credential Manager during a screenshot or a widget test.

        TAGS: gui, credentials, keyring, presentation, security
        """
        usable = profile.use_stored_credential
        busy = self._connection.busy
        self._buttons["store"].setEnabled(usable and not busy)
        self._buttons["forget"].setEnabled(usable and not busy)
        if not usable:
            self._credential.setText("This target does not use a stored credential.")
            return

        noun = "key passphrase" if profile.uses_key_authentication else "password"
        stored = self._connection.has_password(profile)
        self._credential.setText(f"A {noun} is stored." if stored else f"No {noun} is stored.")
        self._buttons["store"].setText(f"Store {noun}...")

    @staticmethod
    def _secret_label(profile: ServerProfile) -> str:
        """
        The title of the secret dialog, naming which secret it is asking for.

        TAGS: gui, credentials, presentation
        """
        return "SSH key passphrase" if profile.uses_key_authentication else "Password"

    @staticmethod
    def _secret_prompt(profile: ServerProfile) -> str:
        """
        The prompt inside the secret dialog, naming where the value is going.

        TAGS: gui, credentials, presentation, security
        """
        subject = "key passphrase" if profile.uses_key_authentication else "password"
        return (
            f"The {subject} for {profile.username or 'this target'}@{profile.host or profile.id}.\n"
            "It is written to Windows Credential Manager, never to the profile file."
        )


def _result_item(result: CheckResult) -> QListWidgetItem:
    """
    One verdict as a coloured list row, with its evidence and remedy in the tooltip.

    The colour is looked up by severity name from the theme. A page that chose its own red would
    eventually give a WARN and a FAIL the same one, and the difference between a stale URL ACL and
    a live port conflict is exactly what this tool exists to keep visible.

    TAGS: gui, presentation, severity, safety-check, evidence
    """
    item = QListWidgetItem(f"{result.severity.label} - {result.name}: {result.message}")
    item.setForeground(QColor(severity_color(result.severity.name)))

    detail = [line.as_line for line in result.evidence]
    if result.remediation:
        detail.append(result.remediation)
    item.setToolTip("\n".join(detail) if detail else result.message)
    return item


def _report_color(report: ProbeReport) -> str:
    """
    The colour for the summary line of a finished attempt.

    TAGS: gui, presentation, severity
    """
    return severity_color(report.severity.name)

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

The fields themselves are not defined here. They are `ServerForm`, shared with the editor the
guided setup flow opens inline, because a server profile that is described in two places is one
that grows a field in one of them.

TAGS: gui, pyside6, layout, server-profile, credentials, connectivity, ux
LINKS:
- src/quayside/ui/widgets/server_form.py — ServerForm, the fields and credential row laid out here
- src/quayside/controllers/connection_controller.py — every action on this page goes through it
- src/quayside/controllers/app_controller.py — the session services the page is constructed with
- src/quayside/ui/theme.py — severity_color, so a verdict is never given a colour here
- src/quayside/core/models/server.py — ServerProfile, which validates what the form collects
- src/quayside/ui/pages/README.md — the page contract this implements
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.controllers.connection_controller import ConnectionController, ProbeReport
from quayside.controllers.workers import describe_failure
from quayside.core.models import CheckResult, ServerProfile
from quayside.ui.theme import DARK, severity_color
from quayside.ui.widgets.server_form import ServerForm

__all__ = ["LIST_WIDTH_PX", "ConnectionsPage"]

LIST_WIDTH_PX = 236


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
        self._form = ServerForm(self._connection)

        self._notice = QLabel()
        self._profile_list = QListWidget()
        self._result_list = QListWidget()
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
        The shared target form, in the page's raised panel.

        TAGS: gui, layout, server-profile
        """
        layout = QVBoxLayout()
        layout.setContentsMargins(18, 16, 18, 16)
        layout.addWidget(self._form)

        panel = QFrame()
        panel.setObjectName("targetPanel")
        panel.setProperty("panel", "true")
        panel.setLayout(layout)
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
        Wire the list, the controller's signals, and the form's notice line.

        TAGS: gui, controllers
        """
        self._profile_list.currentRowChanged.connect(self._on_row_changed)
        self._connection.profiles_changed.connect(self._on_profiles_changed)
        self._connection.probe_finished.connect(self._on_probe_finished)
        self._connection.busy_changed.connect(self._on_busy_changed)
        self._connection.failed.connect(self._on_failed)
        self._form.notice.connect(self._show_notice)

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

        Three of those — browse, store, forget — belong to the form rather than to the page, and
        are looked up there. Callers ask this page for a button by what it does, not by which
        widget happens to own it.

        TAGS: gui, lookup
        """
        if key in self._buttons:
            return self._buttons[key]
        owned = self._form.button(key)
        if owned is None:
            raise KeyError(key)
        return owned

    @property
    def current_profile(self) -> ServerProfile | None:
        """
        The profile the form was last populated from, saved or not.

        TAGS: gui, server-profile
        """
        return self._form.current_profile

    @property
    def form(self) -> ServerForm:
        """
        The shared target form this page lays out.

        TAGS: gui, server-profile
        """
        return self._form

    def show_profile(self, profile: ServerProfile) -> None:
        """
        Populate the form from a profile and refresh what is said about its credential.

        TAGS: gui, server-profile, presentation
        """
        self._form.show_profile(profile)

    def clear_form(self, display_name: str = "New server") -> None:
        """
        Empty the form for a target that does not exist yet, reserving an id for it.

        TAGS: gui, server-profile, validation
        """
        self._form.clear_form(display_name)
        self._on_busy_changed(self._connection.busy)

    def form_profile(self) -> ServerProfile:
        """
        Build a `ServerProfile` from the current field values.

        TAGS: gui, server-profile, validation
        """
        return self._form.form_profile()

    def store_secret(self, secret: str) -> bool:
        """
        Store a secret for the profile on screen, reporting whether it was written.

        TAGS: gui, credentials, keyring, security
        """
        return self._form.store_secret(secret)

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

        current = self._form.current_profile
        wanted = current.id if current is not None else ""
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
        profile = self._form.current_profile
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
        The form's own three are restored by the same rule, inside the form.

        TAGS: gui, execution, ux
        """
        for key, button in self._buttons.items():
            button.setEnabled(not busy and self._action_available(key))
        self._form.set_busy(busy)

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
        return True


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

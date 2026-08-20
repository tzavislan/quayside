"""
Everything step two of the guided flow does: the target list, the editor that fills it, the probe.

Split out of `page.py` when the step learned to create a profile rather than send the operator to
another screen to make one. It is a real seam and not a line-count one: this is the only step that
*writes* anything before the flow finishes — a server profile, and a password into Windows
Credential Manager — and it is the only one holding a dialog's lifetime. The rest of `page.py` is
navigation, copy and a form, and none of it wants to know about either.

The object owns no widgets of its own beyond the dialog it opens. It is handed the combo box the
page already built and two callbacks, because a helper that reached back into the page for
`_report` or `set_value` would be a circular dependency wearing a different name. `report` puts an
answer under the step and announces that there is one; `note` says work has started without making
that announcement, which is the distinction the flow's `checked` signal rests on; `select` answers
the step's field. Between them they are the whole of what this needs to say to the flow it sits
inside.

TAGS: gui, pyside6, server-profile, credentials, connectivity, transport, navigation, workflow
LINKS:
- src/quayside/ui/pages/setup/page.py — the flow that owns one of these and renders what it reports
- src/quayside/ui/widgets/server_form.py — ServerFormDialog, the editor this opens in place
- src/quayside/controllers/connection_controller.py — the saved targets, the probe, the credential
- src/quayside/controllers/app_controller.py — options.simulated, which prepends the modelled estate
- src/quayside/ui/pages/setup/README.md — how this sits beside the flow and its copy
"""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtWidgets import QComboBox, QWidget

from quayside.controllers.app_controller import AppController
from quayside.controllers.connection_controller import ConnectionController, ProbeReport
from quayside.controllers.workers import describe_failure
from quayside.core.errors import QuaysideError
from quayside.core.models import ServerProfile, Severity
from quayside.ui.widgets.server_form import ServerFormDialog

__all__ = ["ServerStep"]


class ServerStep:
    """
    The saved targets behind step two, the editor that adds one, and the connection test.

    Constructed with the page's own controllers and the three callbacks it answers through:
    `report(message, severity)` for a finished answer, `note(message)` for one that has only
    started, and `select(profile_id)` for the step's field. None of them is a signal, because this
    is not a QObject and does not need to be — it is owned by exactly one widget, for that
    widget's lifetime.

    TAGS: gui, server-profile, credentials, connectivity, workflow
    """

    def __init__(
        self,
        app: AppController,
        connections: ConnectionController,
        host: QWidget,
        report: Callable[[str, str], None],
        note: Callable[[str], None],
        select: Callable[[str], None],
    ) -> None:
        self._app = app
        self._connections = connections
        self._host = host
        self._report = report
        self._note = note
        self._select = select
        self._profiles: tuple[ServerProfile, ...] = ()
        self._combo: QComboBox | None = None
        self._dialog: ServerFormDialog | None = None

        self._connections.probe_finished.connect(self._on_probe_finished)
        self._connections.failed.connect(self._on_failed)

    # ----------------------------------------------------------------------------------
    # The saved targets
    # ----------------------------------------------------------------------------------

    @property
    def profiles(self) -> tuple[ServerProfile, ...]:
        """
        The targets currently offered, in the order they are listed.

        TAGS: gui, server-profile
        """
        return self._profiles

    @property
    def dialog(self) -> ServerFormDialog | None:
        """
        The profile editor while it is open, or None.

        TAGS: gui, server-profile, lookup
        """
        return self._dialog

    def bind(self, combo: QComboBox | None) -> None:
        """
        Adopt the step's field, so a reload has somewhere to put what it read.

        TAGS: gui, server-profile, layout
        """
        self._combo = combo

    def load(self) -> tuple[ServerProfile, ...]:
        """
        Fill the target list from the saved profiles, prepending the modelled estate in a demo.

        TAGS: gui, server-profile, scenario, controllers
        """
        saved = list(self._connections.load_profiles())
        if self._app.options.simulated:
            saved.insert(0, self._app.simulated_profile())
        self._profiles = tuple(saved)

        if self._combo is not None:
            self._combo.clear()
            for profile in self._profiles:
                self._combo.addItem(profile.display_name or profile.id, profile.id)
            self._combo.setCurrentIndex(0 if self._profiles else -1)
        return self._profiles

    def find(self, profile_id: str) -> ServerProfile | None:
        """
        One offered target by id, or None when the id is not one of them.

        TAGS: gui, server-profile, lookup
        """
        return next((profile for profile in self._profiles if profile.id == profile_id), None)

    # ----------------------------------------------------------------------------------
    # Creating one in place
    # ----------------------------------------------------------------------------------

    def add(self) -> bool:
        """
        Open the profile editor over the flow, and keep the operator where they were standing.

        `open()` rather than `exec()`: an application-modal event loop nested inside a slot is
        untestable headlessly and, more to the point, it stops every signal the flow is waiting
        on. The dialog is window-modal, the flow is alive underneath it, and the outcome arrives
        through `finished`.

        One connection rather than two. `QDialog::done` emits `finished` before `accepted`, so an
        owner that listened to both would be tearing the dialog down in the first slot and reading
        it in the second — correct today only because `deleteLater` is queued.

        The editor is the same `ServerForm` the Connections page lays out, so a field added to a
        server profile appears in both places or in neither.

        TAGS: gui, server-profile, credentials, navigation, ux
        """
        dialog = ServerFormDialog(self._connections, parent=self._host)
        self._dialog = dialog
        dialog.finished.connect(lambda _result, editor=dialog: self._on_editor_closed(editor))
        dialog.open()
        return True

    def _on_editor_closed(self, dialog: ServerFormDialog) -> None:
        """
        Take whatever the editor produced, then let it go.

        A cancelled editor produced nothing, so nothing below the guard runs and no answer the
        flow already held is touched — which is the whole promise of a Cancel button on a dialog
        that opened over a half-finished wizard.

        The list is reloaded rather than appended to: the controller is the authority on what is
        saved, and a list maintained by hand here would drift the first time a profile was created
        in the flow and removed on the Connections page.

        TAGS: gui, server-profile, navigation, presentation
        """
        profile = dialog.profile
        if self._dialog is dialog:
            self._dialog = None
        dialog.deleteLater()
        if not isinstance(profile, ServerProfile):
            return

        self.load()
        self._select(profile.id)
        self._report(
            f"Saved '{profile.display_name or profile.id}' and selected it. Test this connection "
            "to see what answers.",
            "pass",
        )

    # ----------------------------------------------------------------------------------
    # The connection test
    # ----------------------------------------------------------------------------------

    def test(self, profile: ServerProfile | None) -> bool:
        """
        Open a channel to the chosen target, reporting whether the attempt was started.

        TAGS: gui, transport, connectivity, controllers
        """
        if profile is None:
            self._report("Choose a server first.", "warn")
            return False
        self._note(f"Connecting to {profile.display_name or profile.host} ...")
        try:
            self._connections.test_connection(profile)
        except QuaysideError as exc:
            self._report(describe_failure(exc), "fail")
            return False
        return True

    def _on_probe_finished(self, report: object) -> None:
        """
        Turn the connection probe into one line: what opened, and what is still wrong with it.

        TAGS: gui, connectivity, presentation, controllers
        """
        if not isinstance(report, ProbeReport):
            return
        lines = [report.summary]
        lines += [
            f"  {result.severity.name}  {result.name}: {result.message}"
            for result in report.results
            if result.severity is not Severity.PASS
        ]
        self._report("\n".join(lines), report.severity.name.lower())

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Show a failure the controller already handled, and count it as an answer.

        Reported rather than noted: the attempt is over, and anything waiting for this step to
        produce a verdict would otherwise wait for one that is never coming.

        TAGS: gui, error-handling, presentation
        """
        del exc
        self._report(message, "info")

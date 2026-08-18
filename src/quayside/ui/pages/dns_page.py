"""
Where the names point now, where they have to point, and the reason the two can disagree for hours.

The stage that answers a question the rest of the tool structurally cannot. Everything else here
reads the server; this reads the world's opinion of where the server is. A deployment can pass
every check, apply cleanly and verify, and still leave an operator staring at somebody else's
website — because the hostname resolves somewhere else, and nothing on the machine knows that.

The layout follows the order the question is actually asked in. What am I checking, and against
which address. What each name needs. What each name currently says. What to type into the
registrar. And, last and unconditionally, the caveat: a record corrected a minute ago can still
resolve to the old address, so a stale answer here is not evidence that the deployment failed.

The page decides nothing. Every verdict, every colour name and every sentence in the table is
produced by `DnsController` and arrives as text — which is why the judgement is testable with no
display, and why a widget cannot get it wrong.

Nothing is looked up until somebody presses the button. A page that queried a name server merely
because a nav entry was clicked would make a record's state look like it was moving on its own,
and would do it against infrastructure nobody asked us to touch.

TAGS: gui, pyside6, dns, layout, ux, navigation, presentation
LINKS:
- src/quayside/controllers/dns_controller.py — resolves the names and builds every cell shown here
- src/quayside/ui/widgets/evidence_table.py — the grid the per-host rows are drawn in
- src/quayside/ui/theme.py — severity_color and monospace_font, so no colour is chosen in this file
- src/quayside/core/dns/README.md — why the verdict is a warning and never a refusal
- src/quayside/ui/pages/README.md — the page contract this implements
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.controllers.dns_controller import (
    PROPAGATION_NOTE,
    DnsController,
    split_hosts,
)
from quayside.controllers.inventory_controller import PLAIN
from quayside.core.models import DeploymentSpec
from quayside.ui.theme import monospace_font, severity_color
from quayside.ui.widgets.evidence_table import EvidenceTable

__all__ = ["HOSTS_PLACEHOLDER", "NO_RECORDS_NOTE", "SERVER_PLACEHOLDER", "DnsPage"]

HOSTS_PLACEHOLDER = "example.com, www.example.com"
SERVER_PLACEHOLDER = "203.0.113.10  (or the server's hostname)"

NO_RECORDS_NOTE = (
    "Records appear here once the server's address is known and at least one host name has been "
    "entered."
)


class DnsPage(QWidget):
    """
    The DNS stage: the names, their verdicts, the records to create, and the propagation caveat.

    Constructed with the session's `AppController` per the page contract. `dns` is optional and
    exists so a test can inject a controller wired to a stand-in resolver — without it, the page
    builds its own, which performs real lookups.

    TAGS: gui, pyside6, dns, layout
    LINKS:
    - src/quayside/controllers/dns_controller.py — the controller constructed here
    """

    def __init__(
        self,
        controller: AppController,
        dns: DnsController | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("dnsPage")
        self._dns = dns if dns is not None else DnsController(controller, parent=self)
        if self._dns.parent() is None:
            self._dns.setParent(self)
        self._notice = ""
        self._verdict_color = ""

        self._hosts_edit = QLineEdit()
        self._server_edit = QLineEdit()
        self._check_button = QPushButton("Check now")
        self._verdict = QLabel()
        self._server_source = QLabel()
        self._table = EvidenceTable()
        self._records = QPlainTextEdit()

        self._build_layout()
        self._connect_signals()
        self._render()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        Query form, verdict line, host grid, then the records block and the caveat beneath it.

        The caveat is a fixed part of the layout rather than something shown only when a lookup
        disappoints. It is exactly as true of a clean result — the operator who sees every row
        green has not established that everyone else does.

        TAGS: gui, layout, dns, ux
        """
        self._hosts_edit.setObjectName("dnsHosts")
        self._hosts_edit.setPlaceholderText(HOSTS_PLACEHOLDER)
        self._hosts_edit.setClearButtonEnabled(True)
        self._server_edit.setObjectName("dnsServer")
        self._server_edit.setPlaceholderText(SERVER_PLACEHOLDER)
        self._server_edit.setClearButtonEnabled(True)
        self._check_button.setObjectName("dnsCheckButton")
        self._check_button.setDefault(True)

        query = QGroupBox("What to check")
        form = QGridLayout(query)
        form.setContentsMargins(14, 14, 14, 14)
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(8)
        form.addWidget(QLabel("Host names"), 0, 0)
        form.addWidget(self._hosts_edit, 0, 1)
        form.addWidget(QLabel("Server address"), 1, 0)
        form.addWidget(self._server_edit, 1, 1)
        form.addWidget(self._check_button, 1, 2)
        form.setColumnStretch(1, 1)

        self._server_source.setObjectName("dnsServerSource")
        self._server_source.setWordWrap(True)
        self._server_source.setProperty("muted", "true")
        form.addWidget(self._server_source, 2, 1, 1, 2)

        self._verdict.setObjectName("dnsVerdict")
        self._verdict.setWordWrap(True)
        self._verdict.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        self._records.setObjectName("dnsRecords")
        self._records.setReadOnly(True)
        self._records.setFont(monospace_font(9))
        self._records.setMaximumHeight(150)
        # Wrapping a fixed-width table folds one record onto two lines and destroys the column
        # alignment that makes it copy-pasteable in the first place.
        self._records.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)

        records_box = QGroupBox("Records to create at your registrar")
        records_layout = QVBoxLayout(records_box)
        records_layout.setContentsMargins(14, 14, 14, 14)
        records_layout.setSpacing(8)
        records_layout.addWidget(self._records)

        caveat = QLabel(PROPAGATION_NOTE)
        caveat.setObjectName("dnsPropagationNote")
        caveat.setWordWrap(True)
        caveat.setProperty("muted", "true")

        caveat_frame = QFrame()
        caveat_frame.setObjectName("dnsCaveat")
        caveat_frame.setProperty("panel", "true")
        caveat_row = QHBoxLayout(caveat_frame)
        caveat_row.setContentsMargins(14, 10, 14, 10)
        caveat_row.addWidget(caveat)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)
        layout.addWidget(query)
        layout.addWidget(self._verdict)
        layout.addWidget(self._table, 1)
        layout.addWidget(records_box)
        layout.addWidget(caveat_frame)

    def _connect_signals(self) -> None:
        """
        Wire the controls to the controller and every controller signal to what it redraws.

        TAGS: gui, controllers, dns
        """
        self._check_button.clicked.connect(self.refresh)
        self._hosts_edit.returnPressed.connect(self.refresh)
        self._server_edit.returnPressed.connect(self.refresh)
        self._hosts_edit.textChanged.connect(self._on_query_edited)
        self._server_edit.textChanged.connect(self._on_query_edited)
        self._dns.started.connect(self._on_started)
        self._dns.checked.connect(self._on_checked)
        self._dns.failed.connect(self._on_failed)

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def dns(self) -> DnsController:
        """
        The controller that owns this stage's lookups and verdict.

        TAGS: gui, controllers, dns
        """
        return self._dns

    @property
    def table(self) -> EvidenceTable:
        """
        The per-host grid.

        TAGS: gui, dns, presentation
        """
        return self._table

    @property
    def hosts_edit(self) -> QLineEdit:
        """
        The field holding the host names to check.

        TAGS: gui, dns
        """
        return self._hosts_edit

    @property
    def server_edit(self) -> QLineEdit:
        """
        The field holding the address those names should point at.

        TAGS: gui, dns
        """
        return self._server_edit

    @property
    def check_button(self) -> QPushButton:
        """
        The control that performs the lookup, and the only thing on this page that does I/O.

        TAGS: gui, dns, execution
        """
        return self._check_button

    @property
    def verdict_text(self) -> str:
        """
        The sentence currently shown above the grid.

        TAGS: gui, dns, presentation
        """
        return self._verdict.text()

    @property
    def verdict_color(self) -> str:
        """
        The colour the verdict line is drawn in, as a `#rrggbb` string.

        TAGS: gui, dns, severity, contrast
        """
        return self._verdict_color

    @property
    def records_text(self) -> str:
        """
        The records block, as a fixed-width table an operator can copy.

        TAGS: gui, dns, presentation
        """
        return self._records.toPlainText()

    def set_deployment(self, spec: DeploymentSpec, server_host: str) -> None:
        """
        Fill the form from a deployment request instead of from what somebody typed.

        The fields are filled rather than replaced by a read-only summary, so an operator can
        still check one name at a time, or check a name against a different address while a
        migration is half done.

        TAGS: gui, dns, deployment-spec
        """
        self._dns.set_deployment(spec, server_host)
        self._hosts_edit.setText(", ".join(self._dns.hosts))
        self._server_edit.setText(self._dns.server_host)
        self._render()

    def refresh(self) -> None:
        """
        Adopt whatever is in the form and look every name up again.

        The controller answers for itself when it will not run — nothing to check, or a pass
        already in flight — so the return value is deliberately ignored rather than duplicating
        that refusal here where the two could drift apart.

        TAGS: gui, dns, execution
        """
        self._adopt_query()
        self._dns.refresh()

    # ----------------------------------------------------------------------------------
    # Rendering
    # ----------------------------------------------------------------------------------

    def _adopt_query(self) -> None:
        """
        Push the two fields into the controller.

        TAGS: gui, dns
        """
        self._dns.set_hosts(split_hosts(self._hosts_edit.text()), self._server_edit.text())

    def _render(self) -> None:
        """
        Redraw the verdict, the grid, the records block and the button's enabled state.

        TAGS: gui, dns, presentation, layout
        """
        self._render_verdict()
        self._table.show_table(self._dns.table())
        self._records.setPlainText(self._dns.records_table() or NO_RECORDS_NOTE)
        self._check_button.setEnabled(
            not self._dns.is_busy and bool(split_hosts(self._hosts_edit.text()))
        )

    def _render_verdict(self) -> None:
        """
        Draw the sentence over the grid, and where the address it was judged against came from.

        A failure of the lookup machinery displaces the verdict, because the previous verdict is
        no longer about anything that just happened. A DNS answer that is merely unwelcome does
        not: that is a verdict, and it belongs on screen.

        TAGS: gui, dns, presentation, severity, failure-messages
        """
        if self._notice:
            self._set_verdict(self._notice, "fail")
            self._server_source.setText("")
            return

        outcome = self._dns.outcome
        if outcome is None:
            self._set_verdict(
                "Nothing has been looked up yet. Press Check now to ask where these names point.",
                PLAIN,
            )
            self._server_source.setText("")
            return

        self._set_verdict(outcome.verdict.message, outcome.verdict.severity.name)
        source = outcome.server.source
        addresses = ", ".join(outcome.server.all_addresses)
        self._server_source.setText(
            f"Judged against {addresses} — from {source}." if addresses else f"No address: {source}"
        )

    def _set_verdict(self, text: str, severity: str) -> None:
        """
        Set the verdict sentence and the colour its severity name resolves to.

        TAGS: gui, dns, severity, presentation
        """
        self._verdict_color = severity_color(severity)
        self._verdict.setText(text)
        self._verdict.setStyleSheet(f"color: {self._verdict_color}; font-weight: 600;")

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_query_edited(self, text: str) -> None:
        """
        Push the edited question into the controller and redraw.

        Adopting on every keystroke rather than only on Check now is what discards the previous
        verdict the moment the question changes. A table of yesterday's verdicts sitting under
        today's host names is worse than an empty one, because it looks like an answer.

        TAGS: gui, dns, ux, staleness
        """
        del text
        self._notice = ""
        self._adopt_query()
        self._render()

    def _on_started(self) -> None:
        """
        Say a lookup is running, and close the button while it is.

        TAGS: gui, dns, execution, ux
        """
        self._notice = ""
        self._check_button.setEnabled(False)
        self._set_verdict("Resolving ...", PLAIN)

    def _on_checked(self, outcome: object) -> None:
        """
        Draw a completed pass.

        The outcome arrives on the signal and is deliberately not unpacked here: the controller
        holds it, and a page that built cells out of engine objects would be a second place where
        a verdict is decided.

        TAGS: gui, dns, presentation
        """
        del outcome
        self._notice = ""
        self._render()

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Report a failure of the lookup machinery and leave the previous rows on screen.

        Those rows are still a true account of the moment they were taken, and blanking them would
        replace known-old information with none at all.

        TAGS: gui, dns, error-handling, presentation
        """
        del exc
        self._notice = message
        self._render()

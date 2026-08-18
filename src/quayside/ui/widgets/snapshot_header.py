"""
The banner above a snapshot: which server it describes, how old it is, and a button to re-read it.

The age line is the reason this widget exists. Everything below it — nine sites, a hundred and
twenty port claims, six certificates — is a photograph of a machine that other people administer,
and a photograph gives no hint of its own age. So the age is stated in words next to the data,
coloured, and re-stated as *stale* once it is old enough that planning against it would be
planning against a server that may no longer be shaped that way.

The widget computes none of that. It is handed a sentence and a severity name; what fifteen
minutes means is a decision, and decisions live in the controller.

TAGS: gui, pyside6, presentation, layout, staleness, ux
LINKS:
- src/quayside/controllers/inventory_controller.py — staleness_note, which writes the age sentence
- src/quayside/ui/theme.py — severity_color and the interface font
- src/quayside/ui/pages/inventory_page.py — the page this sits at the top of
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.ui.theme import severity_color, ui_font

__all__ = ["BUSY_LABEL", "IDLE_LABEL", "SnapshotHeader"]

IDLE_LABEL = "Refresh"
BUSY_LABEL = "Reading..."


class SnapshotHeader(QFrame):
    """
    Target, age, summary, a Refresh button, and an indeterminate bar while a read is running.

    `refresh_requested` is emitted on a click and on nothing else; the widget never starts work
    itself, so a page can refuse the request — no channel is open, or a collection is already
    running — without the button having promised anything.

    TAGS: gui, pyside6, presentation, layout
    LINKS:
    - src/quayside/ui/pages/inventory_page.py — connects refresh_requested to the controller
    """

    refresh_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("snapshotHeader")
        self.setProperty("panel", "true")

        self._target = QLabel()
        self._target.setObjectName("snapshotTarget")
        title_font = ui_font(11)
        title_font.setBold(True)
        self._target.setFont(title_font)
        self._target.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        self._age = QLabel()
        self._age.setObjectName("snapshotAge")
        self._age.setWordWrap(True)

        self._summary = QLabel()
        self._summary.setObjectName("snapshotSummary")
        self._summary.setWordWrap(True)
        self._summary.setProperty("muted", "true")

        self._button = QPushButton(IDLE_LABEL)
        self._button.setObjectName("refreshButton")
        self._button.setProperty("primary", "true")
        self._button.setToolTip(
            "Read this server again. The collector only reads: it calls no cmdlet that could "
            "change anything on the machine."
        )
        self._button.clicked.connect(self.refresh_requested)

        self._progress = QProgressBar()
        self._progress.setObjectName("snapshotProgress")
        # A busy indicator rather than a percentage: the collector reports no fraction of itself,
        # and a fake percentage is worse than an honest "still working".
        self._progress.setRange(0, 0)
        self._progress.setTextVisible(False)
        self._progress.setFixedHeight(4)
        self._progress.hide()

        self._busy = False
        self._build_layout()
        self.set_age("No inventory collected yet.", "info")

    def _build_layout(self) -> None:
        """
        Stack the three lines, with the button held at the top right beside the target.

        TAGS: gui, layout
        """
        lines = QVBoxLayout()
        lines.setContentsMargins(0, 0, 0, 0)
        lines.setSpacing(4)
        lines.addWidget(self._target)
        lines.addWidget(self._age)
        lines.addWidget(self._summary)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(16)
        top.addLayout(lines, 1)
        top.addWidget(self._button, 0, Qt.AlignmentFlag.AlignTop)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 12)
        layout.setSpacing(10)
        layout.addLayout(top)
        layout.addWidget(self._progress)

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def refresh_button(self) -> QPushButton:
        """
        The Refresh button, for a caller that needs to disable or click it.

        TAGS: gui, pyside6
        """
        return self._button

    @property
    def target_text(self) -> str:
        """
        The server line.

        TAGS: gui, presentation
        """
        return self._target.text()

    @property
    def age_text(self) -> str:
        """
        The age sentence currently on screen.

        TAGS: gui, presentation, staleness
        """
        return self._age.text()

    @property
    def summary_text(self) -> str:
        """
        The counts line beneath the age.

        TAGS: gui, presentation, summary
        """
        return self._summary.text()

    @property
    def is_busy(self) -> bool:
        """
        True while the header is showing a collection in progress.

        TAGS: gui, execution
        """
        return self._busy

    def set_target(self, text: str) -> None:
        """
        Name the server this snapshot describes.

        TAGS: gui, presentation
        """
        self._target.setText(text)

    def set_summary(self, text: str, severity: str = "") -> None:
        """
        Set the counts line, or the last failure, in the colour that says which of the two it is.

        The default severity restores the muted styling the theme gives this line, so a failure
        that has been superseded by a successful read cannot leave a red sentence behind.

        TAGS: gui, presentation, summary, failure-messages
        """
        self._summary.setText(text)
        self._summary.setStyleSheet(f"color: {severity_color(severity)};" if severity else "")

    def set_age(self, text: str, severity: str = "") -> None:
        """
        Set the age sentence and the colour that carries its urgency.

        The colour is applied as a one-property stylesheet rather than through the palette,
        because the application stylesheet sets `color` on `QWidget` and a stylesheet rule beats
        any palette a widget carries. Setting the palette here would silently do nothing.

        TAGS: gui, presentation, staleness, contrast
        """
        self._age.setText(text)
        if severity:
            self._age.setStyleSheet(f"color: {severity_color(severity)};")
        else:
            self._age.setStyleSheet("")

    def set_busy(self, busy: bool) -> None:
        """
        Show or hide the running indicator, and stop the button offering a second collection.

        TAGS: gui, execution, ux
        """
        self._busy = busy
        self._button.setEnabled(not busy)
        self._button.setText(BUSY_LABEL if busy else IDLE_LABEL)
        self._progress.setVisible(busy)

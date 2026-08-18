"""
The preflight verdicts, one row each, with the evidence folded away and the warnings acceptable.

Eighteen checks produce eighteen sentences, and the operator has to read all of them before a plan
is built against somebody else's server. So each row leads with its severity and its message, keeps
its evidence and its remediation behind a toggle, and — where the verdict is a warning — carries a
checkbox saying "I have read this".

The acknowledgement is per row on purpose. One "accept all warnings" control is a control people
learn to press without reading, which turns the whole WARN tier into decoration. Eight separate
boxes cannot be cleared without looking at eight separate sentences.

**There is no acknowledgement for a failure and this widget offers no way to add one.** A FAIL is a
condition on the server that has to change; a checkbox next to it would be a lie about what the
tool is able to promise.

Nothing here judges anything. Severity, message, evidence and remediation all arrive on a
`CheckResult` the engine produced, and the only decision this file makes is which colour name to
hand `severity_color`.

TAGS: gui, pyside6, preflight, safety-check, severity, evidence, remediation, approval, layout
LINKS:
- src/quayside/core/models/checks.py — CheckResult and Severity, the shapes rendered here
- src/quayside/ui/theme.py — severity_color, so no verdict is given a colour in this file
- src/quayside/ui/pages/deploy/preflight_page.py — the stage that hosts one of these
- src/quayside/controllers/deploy_controller.py — records the acknowledgements this emits
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from quayside.core.models import CheckResult, Severity
from quayside.ui.theme import DARK, monospace_font, severity_color

__all__ = ["ACKNOWLEDGE_TEXT", "CheckList", "CheckRow"]

ACKNOWLEDGE_TEXT = "I have read this"

# The application stylesheet paints every QWidget with the window background and exempts only
# QLabel, so a checkbox laid into a raised panel draws its own darker rectangle across the row.
# Transparency alone is not enough: any stylesheet on a QCheckBox switches Qt to stylesheet
# rendering for that widget, and the indicator then has to be described too or it is drawn at zero
# size. Every colour comes from the theme.
#
# The same block exists in connections_page.py. It belongs in theme.py beside the QLabel
# exemption; until it is there, the widgets that need it carry it.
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
QCheckBox::indicator:checked {{ background: {DARK.warn}; border-color: {DARK.warn}; }}
"""


class CheckRow(QFrame):
    """
    One verdict: a severity badge, the sentence, a details toggle, and a warning's checkbox.

    Construct it with a `CheckResult`. `acknowledged` fires only for warnings, because only a
    warning has a checkbox; a pass has nothing to accept and a failure is not acceptable.

    TAGS: gui, pyside6, preflight, safety-check, severity, approval, layout
    """

    acknowledged = Signal(str, bool)

    def __init__(self, result: CheckResult, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName(f"checkRow_{result.name}")
        self.setProperty("panel", "true")
        self._result = result

        self._badge = QLabel(result.severity.label.upper())
        self._badge.setObjectName("checkBadge")
        self._badge.setFixedWidth(72)
        self._badge.setStyleSheet(f"color: {self._color}; font-weight: 700;")

        self._name = QLabel(result.name)
        self._name.setObjectName("checkName")
        self._name.setFixedWidth(168)
        self._name.setFont(monospace_font(9))

        self._message = QLabel(result.message)
        self._message.setObjectName("checkMessage")
        self._message.setWordWrap(True)

        self._toggle = QToolButton()
        self._toggle.setObjectName("checkDetailToggle")
        self._toggle.setText("Details")
        self._toggle.setCheckable(True)
        self._toggle.setArrowType(Qt.ArrowType.RightArrow)
        self._toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self._toggle.toggled.connect(self._on_toggled)

        self._detail = QLabel(self._detail_text())
        self._detail.setObjectName("checkDetail")
        self._detail.setWordWrap(True)
        self._detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._detail.setProperty("muted", "true")
        self._detail.hide()

        self._accept: QCheckBox | None = None
        if result.needs_acknowledgement:
            self._accept = QCheckBox(ACKNOWLEDGE_TEXT)
            self._accept.setObjectName(f"acknowledge_{result.name}")
            self._accept.setStyleSheet(_CHECKBOX_QSS)
            self._accept.setToolTip(
                "This warning does not stop the deployment, but somebody has to have read it."
            )
            self._accept.toggled.connect(
                lambda state: self.acknowledged.emit(self._result.name, state)
            )

        self._build_layout()

    def _build_layout(self) -> None:
        """
        Badge, name and message on one line; the checkbox and the detail beneath it.

        TAGS: gui, layout
        """
        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(10)
        top.addWidget(self._badge, 0, Qt.AlignmentFlag.AlignTop)
        top.addWidget(self._name, 0, Qt.AlignmentFlag.AlignTop)
        top.addWidget(self._message, 1)
        if self._has_detail:
            top.addWidget(self._toggle, 0, Qt.AlignmentFlag.AlignTop)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(6)
        layout.addLayout(top)
        if self._accept is not None:
            layout.addWidget(self._accept)
        layout.addWidget(self._detail)

    @property
    def _color(self) -> str:
        """
        The colour this verdict is drawn in, looked up by severity name.

        TAGS: gui, severity, presentation
        """
        return severity_color(self._result.severity.name)

    @property
    def _has_detail(self) -> bool:
        """
        True when there is evidence or a remedy worth a toggle.

        TAGS: gui, evidence, remediation
        """
        return bool(self._result.evidence or self._result.remediation)

    def _detail_text(self) -> str:
        """
        The evidence rows and the remediation, as the expanded body reads.

        Remediation is last and prefixed, because it is the only line that asks the operator to do
        something and it must not be mistaken for one more observed fact.

        TAGS: gui, evidence, remediation, presentation
        """
        lines = [row.as_line for row in self._result.evidence]
        if self._result.remediation:
            lines.append(f"What to do: {self._result.remediation}")
        return "\n".join(lines)

    def _on_toggled(self, expanded: bool) -> None:
        """
        Show or hide the evidence, and turn the arrow to match.

        TAGS: gui, layout, ux
        """
        self._detail.setVisible(expanded)
        self._toggle.setArrowType(
            Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
        )

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def result(self) -> CheckResult:
        """
        The verdict this row renders.

        TAGS: gui, safety-check
        """
        return self._result

    @property
    def name(self) -> str:
        """
        The check's name, which is also the key an acknowledgement is recorded under.

        TAGS: gui, safety-check, lookup
        """
        return self._result.name

    @property
    def badge_text(self) -> str:
        """
        The severity word shown at the left of the row.

        TAGS: gui, severity, presentation
        """
        return self._badge.text()

    @property
    def badge_color(self) -> str:
        """
        The colour the badge is drawn in, as a `#rrggbb` string.

        TAGS: gui, severity, contrast
        """
        return self._color

    @property
    def detail_text(self) -> str:
        """
        The evidence and remediation body, whether or not it is currently shown.

        TAGS: gui, evidence, remediation
        """
        return self._detail.text()

    @property
    def is_expanded(self) -> bool:
        """
        True while the evidence is showing.

        Asked with `isHidden` rather than `isVisible`: a widget inside a window nobody has shown
        yet is not visible however it was configured, and a headless test would then be unable to
        tell an expanded row from a collapsed one.

        TAGS: gui, layout, headless-qt
        """
        return not self._detail.isHidden()

    @property
    def acknowledge_box(self) -> QCheckBox | None:
        """
        The acknowledgement checkbox, or None for a row that has nothing to acknowledge.

        TAGS: gui, approval, severity
        """
        return self._accept

    def expand(self, expanded: bool = True) -> None:
        """
        Show or hide this row's evidence.

        TAGS: gui, layout, evidence
        """
        self._toggle.setChecked(expanded)

    def set_acknowledged(self, accepted: bool) -> None:
        """
        Set the checkbox without pretending the operator clicked it.

        Used when a report is redrawn and an earlier acknowledgement is still in force; the signal
        is blocked so redrawing cannot manufacture consent that was never given in this pass.

        TAGS: gui, approval, defensive
        """
        if self._accept is None:
            return
        self._accept.blockSignals(True)
        self._accept.setChecked(accepted)
        self._accept.blockSignals(False)


class CheckList(QWidget):
    """
    A scrolling column of verdicts, worst first, with a sentence above them.

    Call `show_results` with the report's results; the widget rebuilds itself completely each time,
    because a partial update is how a list ends up showing one run's rows beside another's.

    TAGS: gui, pyside6, preflight, report, layout, presentation
    LINKS:
    - src/quayside/ui/pages/deploy/preflight_page.py — the stage that drives this
    """

    acknowledged = Signal(str, bool)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("checkList")
        self._rows: list[CheckRow] = []

        self._empty = QLabel("No checks have been run yet.")
        self._empty.setObjectName("checkListEmpty")
        self._empty.setWordWrap(True)
        self._empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty.setProperty("muted", "true")

        self._holder = QWidget()
        self._holder.setObjectName("checkListHolder")
        self._column = QVBoxLayout(self._holder)
        self._column.setContentsMargins(0, 0, 8, 0)
        self._column.setSpacing(8)
        self._column.addWidget(self._empty)
        self._column.addStretch(1)

        self._scroll = QScrollArea()
        self._scroll.setObjectName("checkScroll")
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._scroll.setWidget(self._holder)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._scroll, 1)

    # ----------------------------------------------------------------------------------
    # Rendering
    # ----------------------------------------------------------------------------------

    def show_results(
        self,
        results: Sequence[CheckResult],
        acknowledged: Iterable[str] = (),
    ) -> None:
        """
        Replace every row with this run's verdicts, worst first.

        Ordering is by severity because the first thing on screen has to be the thing that stops
        the deployment. `acknowledged` restores boxes the operator already ticked, so a redraw
        prompted by one checkbox does not silently clear the other seven.

        TAGS: gui, preflight, severity, ordering, presentation
        """
        self.clear()
        accepted = set(acknowledged)
        ordered = sorted(results, key=lambda item: (-int(item.severity), item.name))
        for result in ordered:
            row = CheckRow(result)
            row.set_acknowledged(result.name in accepted)
            row.acknowledged.connect(self.acknowledged)
            self._rows.append(row)
            self._column.insertWidget(self._column.count() - 1, row)
        self._empty.setVisible(not ordered)

    def clear(self) -> None:
        """
        Remove every row, leaving the empty note behind.

        TAGS: gui, presentation
        """
        for row in self._rows:
            self._column.removeWidget(row)
            row.setParent(None)
            row.deleteLater()
        self._rows = []
        self._empty.setVisible(True)

    def set_empty_note(self, text: str) -> None:
        """
        Set the sentence shown when there are no rows.

        TAGS: gui, presentation, ux
        """
        self._empty.setText(text)

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def rows(self) -> tuple[CheckRow, ...]:
        """
        Every row currently displayed, in the order they appear.

        TAGS: gui, presentation, summary
        """
        return tuple(self._rows)

    @property
    def row_names(self) -> tuple[str, ...]:
        """
        The check name of every row, top to bottom.

        TAGS: gui, lookup, summary
        """
        return tuple(row.name for row in self._rows)

    def row(self, name: str) -> CheckRow | None:
        """
        One row by check name, or None when no row carries that name.

        TAGS: gui, lookup
        """
        return next((row for row in self._rows if row.name == name), None)

    def rows_of(self, severity: Severity) -> tuple[CheckRow, ...]:
        """
        Every row at one severity.

        TAGS: gui, severity, lookup
        """
        return tuple(row for row in self._rows if row.result.severity is severity)

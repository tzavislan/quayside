"""
The typed confirmation: read what is about to happen, then type the name of the thing it happens to.

A gate is not a warning. It is a consequential action — registering a server-wide IIS module,
recycling a pool other sites run in — that is legitimately part of the job and whose blast radius
reaches past the site being deployed. The tool will do it, once somebody has said so in a way that
cannot be done by reflex.

That is why the field takes a phrase and not a click. Muscle memory carries people through
checkboxes and OK buttons at a speed that makes them worthless as a safety measure; typing the
server's own host name, or the name of the pool being recycled, requires having read the dialog.
`GateRequest.matches` is forgiving about case and whitespace and unforgiving about everything else,
so **"yes" does not work**, and neither does anything else that is not the object's own name.

Two rules this file exists to keep:

**The field is never pre-filled and never carries the phrase as a placeholder.** A dialog that
offers the answer is a dialog that gets confirmed without being read. The phrase is in the prompt,
which is where reading it costs the two seconds this whole mechanism is buying.

**The button is disabled until the phrase matches, and the matching is the engine's.** This widget
calls `request.matches` rather than comparing strings itself, so the interface cannot be more
permissive than the ledger that records the confirmation — and `ConfirmationLedger.confirm` checks
it again anyway, because a question asked in a dialog is not an enforcement point.

TAGS: gui, pyside6, gate, confirmation, approval, safety, server-global, ux
LINKS:
- src/quayside/core/safety/gates.py — GateRequest.prompt and .matches, which this renders and calls
- src/quayside/core/models/plan.py — GateId, the closed set of gates a plan can need
- src/quayside/ui/pages/deploy/apply_page.py — the stage that opens one of these before an apply
- src/quayside/ui/theme.py — the monospace font the prompt is set in
"""

from __future__ import annotations

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.core.safety import GateRequest
from quayside.ui.theme import monospace_font, severity_color

__all__ = ["CONFIRM_TEXT", "DIALOG_WIDTH_PX", "GateDialog"]

CONFIRM_TEXT = "Confirm"

DIALOG_WIDTH_PX = 620


class GateDialog(QDialog):
    """
    One gate: the consequence in full, an empty field, and a button that waits for the phrase.

    Construct it with the `GateRequest` the planner attached to the step. `typed` carries whatever
    was entered, and the dialog only accepts while `request.matches(typed)` is true — so a caller
    that reads `exec()` as accepted still has a phrase the ledger will take.

    TAGS: gui, pyside6, gate, confirmation, approval, safety
    LINKS:
    - src/quayside/controllers/deploy_controller.py — confirm_gate, which records what this collects
    """

    def __init__(self, request: GateRequest, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._request = request
        self.setObjectName("gateDialog")
        self.setWindowTitle(request.definition.title)
        self.setModal(True)
        self.setMinimumWidth(DIALOG_WIDTH_PX)

        self._heading = QLabel(request.definition.title)
        self._heading.setObjectName("gateHeading")
        self._heading.setWordWrap(True)
        self._heading.setStyleSheet(
            f"color: {severity_color('fail' if self._is_wide else 'warn')}; font-weight: 700;"
        )

        self._prompt = QPlainTextEdit(request.prompt())
        self._prompt.setObjectName("gatePrompt")
        self._prompt.setReadOnly(True)
        self._prompt.setFont(monospace_font(9))
        self._prompt.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self._prompt.setMinimumHeight(230)

        self._instruction = QLabel(
            f"Type <b>{request.expected_phrase}</b> to proceed. Nothing else is accepted."
        )
        self._instruction.setObjectName("gateInstruction")
        self._instruction.setWordWrap(True)

        self._field = QLineEdit()
        self._field.setObjectName("gatePhraseField")
        # No placeholder and no initial text, on purpose. A field that shows the answer is a field
        # that gets filled in without the prompt above it being read.
        self._field.setClearButtonEnabled(True)
        self._field.textChanged.connect(self._on_text_changed)

        self._buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Cancel | QDialogButtonBox.StandardButton.Ok
        )
        self._buttons.setObjectName("gateButtons")
        self._confirm = self._buttons.button(QDialogButtonBox.StandardButton.Ok)
        self._confirm.setObjectName("gateConfirmButton")
        self._confirm.setText(CONFIRM_TEXT)
        self._confirm.setProperty("primary", "true")
        self._confirm.setEnabled(False)
        self._buttons.accepted.connect(self._on_accepted)
        self._buttons.rejected.connect(self.reject)

        self._build_layout()

    def _build_layout(self) -> None:
        """
        Heading, the whole consequence, then the instruction and the field beneath it.

        The field is last because the reading has to come first; a dialog with the input at the top
        is a dialog answered before the text below it is looked at.

        TAGS: gui, layout, ux
        """
        field_row = QHBoxLayout()
        field_row.setContentsMargins(0, 0, 0, 0)
        field_row.setSpacing(8)
        field_row.addWidget(QLabel("Confirmation"))
        field_row.addWidget(self._field, 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(12)
        layout.addWidget(self._heading)
        layout.addWidget(self._prompt, 1)
        layout.addWidget(self._instruction)
        layout.addLayout(field_row)
        layout.addWidget(self._buttons)

    @property
    def _is_wide(self) -> bool:
        """
        True when this gate's scope is the whole server rather than one site.

        TAGS: gui, gate, risk, server-global
        """
        return self._request.definition.scope.is_server_global

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def request(self) -> GateRequest:
        """
        The gate this dialog is asking about.

        TAGS: gui, gate
        """
        return self._request

    @property
    def typed(self) -> str:
        """
        Whatever is currently in the field, verbatim.

        TAGS: gui, gate, confirmation
        """
        return self._field.text()

    @property
    def field(self) -> QLineEdit:
        """
        The confirmation field, for a caller that needs to focus or drive it.

        TAGS: gui, pyside6, gate
        """
        return self._field

    @property
    def confirm_button(self) -> QPushButton:
        """
        The button that only becomes pressable once the phrase matches.

        TAGS: gui, pyside6, gate, approval
        """
        return self._confirm

    @property
    def prompt_text(self) -> str:
        """
        The consequence as shown, which is `GateRequest.prompt()` unaltered.

        TAGS: gui, gate, presentation
        """
        return self._prompt.toPlainText()

    def matches(self, text: str) -> bool:
        """
        Whether some text would satisfy this gate, answered by the engine and not by this widget.

        TAGS: gui, gate, confirmation, safety
        """
        return self._request.matches(text)

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_text_changed(self, text: str) -> None:
        """
        Enable the confirm button exactly while the typed phrase satisfies the gate.

        TAGS: gui, gate, confirmation, approval
        """
        self._confirm.setEnabled(self._request.matches(text))

    def _on_accepted(self) -> None:
        """
        Accept only when the phrase still matches.

        Checked again here because `accept()` can be reached by a Return key press on some
        platforms even while the default button is disabled, and a confirmation that arrived by
        keyboard shortcut without the phrase would be a gate that never happened.

        TAGS: gui, gate, confirmation, defensive, safety
        """
        if self._request.matches(self._field.text()):
            self.accept()

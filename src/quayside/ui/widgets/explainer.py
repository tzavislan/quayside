"""
Teach, then ask: a heading, a short explanation, an optional consequence, and the input beneath.

Every form in this application assumes the operator already knows what a host header is, what an
application pool does, and why a deploy root matters. The guided setup flow assumes the opposite,
and this panel is the shape that assumption takes on screen: one concept, one paragraph, then the
one question that concept was needed for.

Three things about the arrangement are deliberate.

**The explanation comes before the input, and is short.** A paragraph above a field gets read; the
same words in a help dialog behind a question mark do not. The width is capped near sixty
characters per line because a measure much wider than that stops being read and starts being
skimmed, and a skimmed explanation is the same as no explanation.

**The consequence is a separate element, not a longer paragraph.** "Many sites share port 443 and
are told apart by SNI" is background. "A binding without SNI takes over TLS for every site on this
machine" is what happens if you get it wrong, and it is the sentence that has to survive being
half-read. It gets its own block, its own colour from the theme's severity scale, and it can be
changed at runtime as the operator's answers change.

**Colour comes from `theme.severity_color` and nothing else.** A callout is a verdict about what
an answer will do, drawn on the same three-colour scale as a preflight result, so a warning here
and a WARN in the preflight report cannot drift into different shades of the same idea.

The panel holds no logic. It renders the words it is given and shows the widget it is handed;
which words those are, and whether the answer beneath them is usable, is decided elsewhere.

TAGS: gui, pyside6, ui-component, layout, presentation, ux, accessibility, severity
LINKS:
- src/quayside/ui/theme.py — severity_color, the only source of the callout's colour
- src/quayside/ui/pages/setup/steps.py — the copy every one of these panels is built from
- src/quayside/ui/pages/setup/page.py — the flow that stacks eight of these
- src/quayside/ui/widgets/README.md — what earns a place in this package
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QWidget

from quayside.ui.theme import severity_color, ui_font

__all__ = ["EXPLANATION_WIDTH_PX", "ExplainerPanel", "fit_wrapped"]

# Roughly sixty characters at the interface font size. Prose set much wider than this is skimmed
# rather than read, and a skimmed explanation teaches nothing — which would defeat the whole panel.
EXPLANATION_WIDTH_PX = 620

# The severity a callout takes when the caller does not name one. WARN rather than INFO because a
# consequence callout exists to describe what goes wrong; a note that carries no risk should be
# part of the explanation instead of being raised into a coloured block.
DEFAULT_SEVERITY = "warn"


def fit_wrapped(label: QLabel, text: str) -> None:
    """
    Give a wrapped label its text and ask outright for the height that text needs.

    Two Qt behaviours combine badly here. A word-wrapped QLabel reports a minimum height of one
    line however much it is holding, and its `heightForWidth` does not survive being nested
    several layouts deep. Together they mean a panel is measured as though nothing wrapped, so a
    long explanation - or a summary of eight answers - is drawn under whatever comes after it.

    Measuring at the width the label is capped to, and asking for that height as a minimum, is
    what keeps the last line on screen and lets a scroll area know there is something to scroll.

    TAGS: gui, layout, presentation, defensive
    """
    label.setText(text)
    label.setMinimumHeight(label.heightForWidth(EXPLANATION_WIDTH_PX) if text else 0)


class ExplainerPanel(QFrame):
    """
    One concept explained, one consequence spelled out, and the input that concept was needed for.

    Construct it with the copy and call `set_body` with the widget that collects the answer. Both
    the consequence and the body can be replaced afterwards, which is what lets a step sharpen its
    warning as the operator types — a host header field with nothing in it and one with a name
    already claimed on the server are different situations and must not read the same.

    TAGS: gui, pyside6, ui-component, layout, presentation, ux
    LINKS:
    - src/quayside/ui/theme.py — the severity scale the callout is coloured from
    """

    def __init__(
        self,
        heading: str,
        explanation: str,
        consequence: str = "",
        severity: str = DEFAULT_SEVERITY,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("explainerPanel")
        self.setProperty("panel", "true")

        self._severity = severity or DEFAULT_SEVERITY
        self._heading = QLabel(heading)
        self._explanation = QLabel(explanation)
        self._callout = QLabel()
        self._callout_frame = QFrame()
        self._body: QWidget | None = None

        self._build_layout()
        self.set_consequence(consequence, severity)

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        Stack the four elements in reading order: heading, explanation, callout, input.

        The input area is an empty container rather than a placeholder widget, so a step with no
        question to ask — the opening one — costs no blank row and needs no special case.

        TAGS: gui, layout, ux
        """
        self._heading.setObjectName("explainerHeading")
        self._heading.setWordWrap(True)
        self._heading.setMaximumWidth(EXPLANATION_WIDTH_PX)
        # Set on the widget rather than in the stylesheet: a font-size rule in a stylesheet wins
        # over every setFont in the application, which is why theme.py carries no font rules.
        heading_font = ui_font(12)
        heading_font.setBold(True)
        self._heading.setFont(heading_font)

        self._explanation.setObjectName("explainerExplanation")
        self._explanation.setWordWrap(True)
        self._explanation.setMaximumWidth(EXPLANATION_WIDTH_PX)
        self._explanation.setAlignment(Qt.AlignmentFlag.AlignTop)
        fit_wrapped(self._heading, self._heading.text())
        fit_wrapped(self._explanation, self._explanation.text())

        self._callout.setObjectName("explainerCallout")
        self._callout.setWordWrap(True)
        self._callout.setMaximumWidth(EXPLANATION_WIDTH_PX)

        callout_layout = QVBoxLayout(self._callout_frame)
        callout_layout.setContentsMargins(12, 9, 12, 9)
        callout_layout.setSpacing(0)
        callout_layout.addWidget(self._callout)
        self._callout_frame.setObjectName("explainerCalloutFrame")

        self._body_holder = QWidget()
        self._body_holder.setObjectName("explainerBody")
        holder_layout = QVBoxLayout(self._body_holder)
        holder_layout.setContentsMargins(0, 0, 0, 0)
        holder_layout.setSpacing(0)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)
        layout.addWidget(self._heading)
        layout.addWidget(self._explanation)
        layout.addWidget(self._callout_frame)
        layout.addWidget(self._body_holder)

    # ----------------------------------------------------------------------------------
    # The copy
    # ----------------------------------------------------------------------------------

    @property
    def heading(self) -> str:
        """
        The heading this panel is showing.

        TAGS: gui, presentation
        """
        return self._heading.text()

    @property
    def explanation(self) -> str:
        """
        The paragraph between the heading and the callout.

        TAGS: gui, presentation
        """
        return self._explanation.text()

    @property
    def consequence(self) -> str:
        """
        The callout text, or an empty string when no callout is shown.

        TAGS: gui, presentation, ux
        """
        return self._callout.text()

    @property
    def severity(self) -> str:
        """
        The severity name the callout is currently coloured with.

        TAGS: gui, severity, presentation
        """
        return self._severity

    def set_heading(self, text: str) -> None:
        """
        Replace the heading.

        TAGS: gui, presentation
        """
        fit_wrapped(self._heading, text)

    def set_explanation(self, text: str) -> None:
        """
        Replace the explanation paragraph.

        TAGS: gui, presentation
        """
        fit_wrapped(self._explanation, text)

    def set_consequence(self, text: str, severity: str = DEFAULT_SEVERITY) -> None:
        """
        Replace the callout, hiding it entirely when there is nothing to warn about.

        An empty callout is hidden rather than left as a blank coloured strip. A block that is
        sometimes empty teaches an operator to stop looking at it, and this is the one block on the
        panel that has to be read every time it appears.

        TAGS: gui, presentation, ux, severity
        """
        resolved = (severity or DEFAULT_SEVERITY).strip().lower()
        self._severity = resolved
        fit_wrapped(self._callout, text)
        self._callout_frame.setVisible(bool(text))
        self._apply_severity(resolved)

    def _apply_severity(self, severity: str) -> None:
        """
        Paint the callout from the theme's severity scale, never from a colour chosen here.

        Only the left edge and the text are coloured. A filled block in a warning colour reads as
        an error the operator has already made, and most of these callouts describe something that
        has not happened and is not going to.

        TAGS: gui, design, contrast, severity, presentation
        """
        colour = severity_color(severity)
        self._callout_frame.setStyleSheet(
            f"QFrame#explainerCalloutFrame {{ border: none; border-left: 3px solid {colour}; }}"
        )
        self._callout.setStyleSheet(f"color: {colour};")

    # ----------------------------------------------------------------------------------
    # The input area
    # ----------------------------------------------------------------------------------

    @property
    def body(self) -> QWidget | None:
        """
        The widget currently collecting this step's answer, or None when the step asks nothing.

        TAGS: gui, layout
        """
        return self._body

    def set_body(self, widget: QWidget | None) -> None:
        """
        Put a widget in the input area, replacing whatever was there.

        The previous body is reparented to None rather than deleted, so a caller that kept a
        reference to it still holds a live widget. Deleting it here would turn a perfectly ordinary
        swap — showing a different set of fields once a choice is made — into a crash later.

        TAGS: gui, layout, defensive
        """
        holder = self._body_holder.layout()
        if holder is None:
            return
        if self._body is not None:
            holder.removeWidget(self._body)
            self._body.setParent(None)
        self._body = widget
        if widget is not None:
            holder.addWidget(widget)
        self._body_holder.setVisible(widget is not None)

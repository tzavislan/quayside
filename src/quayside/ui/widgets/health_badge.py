"""
A pill that says whether one deployed site is answering, in the colour that verdict carries.

Small, and deliberately dumb. The badge is handed a label and a severity name; it decides nothing
about what "healthy" means and never asks a server anything. That judgement is made in the
dashboard controller from a loopback probe, where it can be tested with no display — and where the
distinction the whole health check exists for is drawn: a site that answered 500 is up and broken,
a site behind a 502 never started at all, and a site nobody has asked is not evidence of either.

The colour comes from `severity_color`, so the badge cannot invent a shade: an unchecked site is
never green, and a warning is never the same red as a failure. The background is the same colour
at low opacity rather than a second token, which keeps a new severity from needing a new pair.

Written as a QLabel with its own stylesheet rather than a painted widget. The application
stylesheet sets `color` on every QWidget, and a stylesheet rule beats any palette a widget carries
— so a badge that set its palette would silently show body text in the theme's default colour.

TAGS: gui, pyside6, presentation, health, contrast, accessibility
LINKS:
- src/quayside/ui/theme.py — severity_color and the palette tokens this borrows
- src/quayside/controllers/dashboard_state.py — health_severity, which chooses the name passed in
- src/quayside/ui/pages/deployments_page.py — the page that puts one beside the selected site
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QWidget

from quayside.ui.theme import severity_color

__all__ = ["UNCHECKED_LABEL", "HealthBadge"]

# What the badge says before anything has been asked. "Unknown" rather than an empty pill: a blank
# badge reads as a broken interface, and this reads as a question nobody has asked yet.
UNCHECKED_LABEL = "Unknown"

# Alpha applied to the severity colour for the pill's fill. Low enough that the text keeps its
# contrast against the panel behind it, high enough that the pill reads as a pill.
_FILL_ALPHA = 38


class HealthBadge(QLabel):
    """
    One health verdict: its word, its colour, and the sentence explaining it on hover.

    Call `set_state` with the label and severity a controller produced. Everything else — the
    tooltip, the fill, the border — follows from those two, so a caller cannot put a healthy word
    in an alarming colour.

    TAGS: gui, pyside6, presentation, health
    LINKS:
    - src/quayside/ui/pages/deployments_page.py — updates this when a probe answers
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("healthBadge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        self._severity = ""
        self._detail = ""
        self.set_state(UNCHECKED_LABEL, "info")

    @property
    def severity(self) -> str:
        """
        The severity name currently displayed.

        TAGS: gui, presentation, health
        """
        return self._severity

    @property
    def detail(self) -> str:
        """
        The explanation behind the verdict, which is also the tooltip.

        TAGS: gui, presentation, health
        """
        return self._detail

    @property
    def color(self) -> str:
        """
        The colour this badge is drawn in, as a `#rrggbb` string.

        Exposed so a test can assert that a warning and a failure are not the same shade without
        carrying its own copy of the palette — which would still pass after the two had drifted
        into each other.

        TAGS: gui, presentation, contrast, health
        """
        return severity_color(self._severity)

    def set_state(self, label: str, severity: str = "", detail: str = "") -> None:
        """
        Show one verdict: the word, the colour its severity carries, and the reason on hover.

        TAGS: gui, presentation, health, contrast
        """
        self._severity = severity
        self._detail = detail
        self.setText(label or UNCHECKED_LABEL)
        self.setToolTip(detail)
        self.setStyleSheet(_badge_qss(severity_color(severity)))

    def clear_state(self) -> None:
        """
        Return to the unchecked state, for a selection that moved to another site.

        TAGS: gui, presentation, health
        """
        self.set_state(UNCHECKED_LABEL, "info")


def _badge_qss(color: str) -> str:
    """
    The pill's stylesheet for one colour: text, a tinted fill of the same hue, and a border.

    TAGS: gui, design, presentation, contrast
    """
    red, green, blue = (int(color.lstrip("#")[index : index + 2], 16) for index in (0, 2, 4))
    return (
        "QLabel#healthBadge {"
        f" color: {color};"
        f" background: rgba({red}, {green}, {blue}, {_FILL_ALPHA});"
        f" border: 1px solid {color};"
        " border-radius: 9px;"
        " padding: 2px 10px;"
        " min-width: 64px;"
        " font-weight: 600; }"
    )

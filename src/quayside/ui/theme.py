"""
One dark theme for the whole application: the Fusion style, a palette, and a stylesheet.

Fusion is chosen deliberately over the native Windows style. The native style ignores most of
what a stylesheet asks for and renders differently between Windows 10 and 11, so a layout
reviewed on one machine cannot be trusted on another; Fusion honours the palette and the
stylesheet identically everywhere, including the offscreen platform the test suite runs on. That
last part is what makes a screenshot in `tests/_artifacts/` worth looking at.

Dark, because this tool is used beside a terminal and a server console at hours when nobody
wanted to be awake. The palette is defined once here as tokens; no widget hardcodes a colour, so
a contrast complaint is fixed in one place rather than found by grep.

The three severity colours carry meaning rather than decoration — they are the PASS, WARN and
FAIL of a preflight report — and are exposed by name so a page never picks its own red. They are
looked up by lowercase string rather than by importing the engine's `Severity` enum, which keeps
this module free of core imports and therefore trivially reusable from any widget.

TAGS: gui, pyside6, design, contrast, accessibility, presentation
LINKS:
- src/quayside/ui/main_window.py — the shell this theme is applied to
- src/quayside/ui/widgets/log_pane.py — takes its monospace font from here
- src/quayside/app.py — calls apply_theme once, on the QApplication
- src/quayside/core/models/checks.py — the Severity scale the severity colours mirror
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from string import Template

from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

__all__ = [
    "DARK",
    "MONOSPACE_FAMILIES",
    "SEVERITY_COLORS",
    "STYLE_NAME",
    "UI_FAMILIES",
    "Palette",
    "apply_theme",
    "monospace_font",
    "palette_for",
    "severity_color",
    "stylesheet",
    "ui_font",
]

# Fusion ships with Qt on every platform and is the only style that honours a stylesheet
# consistently. Changing this to the native style silently discards most of the rules below.
STYLE_NAME = "Fusion"

# The interface font, in preference order. Named explicitly rather than left to Qt's default:
# the offscreen platform builds its font database from a directory rather than from the system,
# and with no family named it picks the first one alphabetically — which is how a review
# screenshot ends up rendered in a decorative face nobody chose.
UI_FAMILIES = (
    "Segoe UI",
    "Noto Sans",
    "DejaVu Sans",
    "Helvetica Neue",
    "sans-serif",
)

# In preference order. Cascadia Mono ships with Windows Terminal, Consolas with every Windows
# since Vista; the rest are fallbacks for a developer machine that is not Windows.
MONOSPACE_FAMILIES = (
    "Cascadia Mono",
    "Consolas",
    "DejaVu Sans Mono",
    "Menlo",
    "monospace",
)


@dataclass(frozen=True)
class Palette:
    """
    Every colour the interface is allowed to use, named for its role rather than its hue.

    Roles, not hues, because `surface` survives a redesign and `slate_800` does not. A widget
    asking for "the colour of a raised panel" keeps working when that colour changes; one asking
    for a specific grey has to be found and edited.

    TAGS: gui, design, contrast, value-object
    """

    background: str
    surface: str
    surface_raised: str
    border: str
    border_strong: str
    text: str
    text_muted: str
    text_inverted: str
    accent: str
    accent_hover: str
    selection: str
    ok: str
    warn: str
    fail: str
    info: str


# Contrast against `background` is at least 4.5:1 for every text token and at least 7:1 for
# `text`, so the interface stays readable on the washed-out panel of a laptop in a server room.
DARK = Palette(
    background="#12161c",
    surface="#1a2029",
    surface_raised="#222a35",
    border="#2c3542",
    border_strong="#3a4552",
    text="#e6ebf2",
    text_muted="#9aa8b8",
    text_inverted="#0a1017",
    accent="#4f9cf9",
    accent_hover="#6fb0ff",
    selection="#26405e",
    ok="#4cb782",
    warn="#e2a33f",
    fail="#e8635c",
    info="#7aa2c4",
)

# Keyed by the lowercase name of the engine's Severity members, plus "info" for text that is
# neither a verdict nor a problem.
SEVERITY_COLORS: dict[str, str] = {
    "pass": DARK.ok,
    "warn": DARK.warn,
    "fail": DARK.fail,
    "info": DARK.info,
}


def severity_color(name: str, palette: Palette = DARK) -> str:
    """
    The colour for a preflight verdict, by name, falling back to ordinary body text.

    Falls back rather than raising because an unknown verdict must still render. A missing colour
    is a cosmetic defect; a table that refuses to draw because one row carried an unexpected
    string is an outage in the interface that reports outages.

    TAGS: gui, design, presentation, defensive
    """
    resolved = SEVERITY_COLORS.get(name.strip().lower())
    return resolved if resolved is not None else palette.text


def ui_font(point_size: int = 10) -> QFont:
    """
    The proportional font the interface is laid out in.

    TAGS: gui, design, presentation
    """
    font = QFont()
    font.setFamilies(list(UI_FAMILIES))
    font.setStyleHint(QFont.StyleHint.SansSerif)
    font.setPointSize(point_size)
    return font


def monospace_font(point_size: int = 9) -> QFont:
    """
    The fixed-width font used for log output and command previews.

    Fixed width is not a style choice here: a command preview an operator is about to approve has
    to show exactly the characters that will be sent, and a proportional font makes a doubled
    space, a trailing space, and `l` versus `1` indistinguishable.

    TAGS: gui, design, presentation
    """
    font = QFont()
    font.setFamilies(list(MONOSPACE_FAMILIES))
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setPointSize(point_size)
    font.setFixedPitch(True)
    return font


def palette_for(colors: Palette = DARK) -> QPalette:
    """
    Build the QPalette Fusion draws from.

    The stylesheet below covers the widgets the application builds itself; the palette covers
    everything Qt draws on its own account — native dialogs, tooltips, the text cursor, the
    selection highlight inside a line edit. Setting only the stylesheet leaves those light.

    TAGS: gui, pyside6, design, contrast
    """
    palette = QPalette()
    role = QPalette.ColorRole
    group = QPalette.ColorGroup

    palette.setColor(role.Window, QColor(colors.background))
    palette.setColor(role.WindowText, QColor(colors.text))
    palette.setColor(role.Base, QColor(colors.surface))
    palette.setColor(role.AlternateBase, QColor(colors.surface_raised))
    palette.setColor(role.Text, QColor(colors.text))
    palette.setColor(role.PlaceholderText, QColor(colors.text_muted))
    palette.setColor(role.Button, QColor(colors.surface_raised))
    palette.setColor(role.ButtonText, QColor(colors.text))
    palette.setColor(role.BrightText, QColor(colors.fail))
    palette.setColor(role.Link, QColor(colors.accent))
    palette.setColor(role.LinkVisited, QColor(colors.accent_hover))
    palette.setColor(role.Highlight, QColor(colors.selection))
    palette.setColor(role.HighlightedText, QColor(colors.text))
    palette.setColor(role.ToolTipBase, QColor(colors.surface_raised))
    palette.setColor(role.ToolTipText, QColor(colors.text))

    # Disabled text at full strength reads as available. Muting it is the only cue a Fusion
    # button gives that it cannot be pressed.
    palette.setColor(group.Disabled, role.Text, QColor(colors.text_muted))
    palette.setColor(group.Disabled, role.ButtonText, QColor(colors.text_muted))
    palette.setColor(group.Disabled, role.WindowText, QColor(colors.text_muted))
    return palette


# `string.Template` rather than str.format: QSS is made of braces, and every one of them would
# have to be doubled under format().
_STYLESHEET = Template(
    """
/* No font rules here: a font-size in a stylesheet overrides setFont on the widget itself, and
   the log pane would silently lose the fixed-pitch size it was given. Fonts come from
   apply_theme and from monospace_font. */
QWidget { background: $background; color: $text; }
QMainWindow, QDialog { background: $background; }

QLabel { background: transparent; }
QLabel#pageTitle { font-size: 15pt; font-weight: 600; padding: 0; }
QLabel#pageSummary, QLabel[muted="true"] { color: $text_muted; }
QLabel#targetLabel { color: $text_muted; padding-right: 4px; }

QFrame#headerBar { background: $surface; border-bottom: 1px solid $border; }
QFrame[panel="true"] { background: $surface; border: 1px solid $border; border-radius: 6px; }

QListWidget#navList {
    background: $surface;
    border: none;
    border-right: 1px solid $border;
    outline: 0;
    padding: 8px 0;
}
QListWidget#navList::item {
    padding: 9px 16px;
    margin: 1px 8px;
    border-radius: 5px;
    color: $text_muted;
}
QListWidget#navList::item:hover { background: $surface_raised; color: $text; }
QListWidget#navList::item:selected { background: $selection; color: $text; }
QListWidget#navList::item:disabled { color: $border_strong; }

QPlainTextEdit#logPane {
    background: $background;
    border: none;
    border-top: 1px solid $border;
    selection-background-color: $selection;
}

QPushButton {
    background: $surface_raised;
    border: 1px solid $border_strong;
    border-radius: 5px;
    padding: 6px 14px;
}
QPushButton:hover { border-color: $accent; }
QPushButton:pressed { background: $border; }
QPushButton:disabled { color: $text_muted; border-color: $border; }
QPushButton[primary="true"] {
    background: $accent;
    border-color: $accent;
    color: $text_inverted;
    font-weight: 600;
}
QPushButton[primary="true"]:hover { background: $accent_hover; border-color: $accent_hover; }
QPushButton[primary="true"]:disabled { background: $border; border-color: $border; }

QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextEdit {
    background: $surface;
    border: 1px solid $border_strong;
    border-radius: 5px;
    padding: 5px 8px;
    selection-background-color: $selection;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: $accent; }
QComboBox::drop-down { border: none; width: 18px; }
QComboBox QAbstractItemView {
    background: $surface_raised;
    border: 1px solid $border_strong;
    selection-background-color: $selection;
}

QTableView, QTreeView {
    background: $surface;
    alternate-background-color: $surface_raised;
    border: 1px solid $border;
    border-radius: 6px;
    gridline-color: $border;
    selection-background-color: $selection;
    selection-color: $text;
}
QHeaderView::section {
    background: $surface_raised;
    color: $text_muted;
    border: none;
    border-right: 1px solid $border;
    border-bottom: 1px solid $border;
    padding: 6px 8px;
    font-weight: 600;
}

QGroupBox {
    border: 1px solid $border;
    border-radius: 6px;
    margin-top: 14px;
    padding-top: 8px;
}
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: $text_muted; }

QSplitter::handle { background: $border; }
QSplitter::handle:vertical { height: 1px; }
QSplitter::handle:horizontal { width: 1px; }

QStatusBar { background: $surface; border-top: 1px solid $border; color: $text_muted; }
QStatusBar::item { border: none; }

QScrollBar:vertical { background: transparent; width: 11px; margin: 0; }
QScrollBar:horizontal { background: transparent; height: 11px; margin: 0; }
QScrollBar::handle { background: $border_strong; border-radius: 5px; min-height: 28px; }
QScrollBar::handle:hover { background: $text_muted; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

QToolTip {
    background: $surface_raised;
    color: $text;
    border: 1px solid $border_strong;
    padding: 4px 6px;
}
QProgressBar {
    background: $surface;
    border: 1px solid $border;
    border-radius: 5px;
    text-align: center;
    height: 16px;
}
QProgressBar::chunk { background: $accent; border-radius: 4px; }
"""
)


def stylesheet(colors: Palette = DARK) -> str:
    """
    Render the application stylesheet against a palette.

    Taking the palette as an argument rather than reading the module constant is what makes a
    light variant, or a high-contrast one for review, a matter of passing a different `Palette`
    instead of editing every rule.

    TAGS: gui, pyside6, design, presentation
    """
    return _STYLESHEET.substitute(**asdict(colors)).strip() + "\n"


def apply_theme(app: QApplication, colors: Palette = DARK) -> None:
    """
    Put the style, the font, the palette and the stylesheet on the application, in that order.

    Order matters: Qt re-resolves the stylesheet when the style changes, so setting the sheet
    first and the style second discards it.

    TAGS: gui, pyside6, design, contrast
    """
    app.setStyle(STYLE_NAME)
    app.setFont(ui_font())
    app.setPalette(palette_for(colors))
    app.setStyleSheet(stylesheet(colors))

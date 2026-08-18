"""
The presentation layer: widgets that render state and collect intent, and nothing else.

A page asks its controller for services and displays what comes back. It never opens a transport,
never starts a thread, and never decides whether a deployment is safe — a widget that makes that
judgement is a bug, because the judgement then cannot be tested without a display and cannot be
reused by anything that is not this window.

Import from this package for the shell and the theme. Modules inside it import each other by
their full module path rather than through this file, so the package can re-export the shell
without the circular import that `from quayside.ui import ...` inside a `quayside.ui` submodule
would create.

TAGS: gui, pyside6, package, re-export, layering
LINKS:
- src/quayside/ui/README.md — what lives here, and the contract a page implements
- src/quayside/ui/main_window.py — the shell: nav, page stack, log pane
- src/quayside/ui/theme.py — the Fusion style, palette, and stylesheet
- src/quayside/controllers/README.md — the layer below, which owns every thread and signal
- CODING_RULES.md — rule 4, the dependency direction that keeps this layer thin
"""

from quayside.ui.main_window import PAGE_SPECS, MainWindow, PageSpec, PlaceholderPage
from quayside.ui.theme import DARK, Palette, apply_theme, severity_color, stylesheet

__all__ = [
    "DARK",
    "PAGE_SPECS",
    "MainWindow",
    "PageSpec",
    "Palette",
    "PlaceholderPage",
    "apply_theme",
    "severity_color",
    "stylesheet",
]

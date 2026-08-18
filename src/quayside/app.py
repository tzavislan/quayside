"""
The bootstrap: one QApplication, one theme, one controller, one window, in that order.

This module is where the three layers are joined and the only place that knows about all of
them. Everything it does is wiring — no deployment logic lives here, and nothing here decides
anything a controller could decide instead.

Constructing the pieces is kept separate from running the event loop. `build_shell` returns a
controller and a window without calling `exec()`, which is what lets a test or a screenshot run
drive the real shell, and `run` adds the event loop on top for the actual application. A
bootstrap that could only be entered through `exec()` would be untestable by construction.

TAGS: gui, pyside6, entry-point, configuration, controllers
LINKS:
- src/quayside/__main__.py — parses the command line and calls run
- src/quayside/controllers/app_controller.py — the services the window is built around
- src/quayside/ui/main_window.py — the shell this shows
- src/quayside/ui/theme.py — applied once, to the application
- docs/architecture.md — the layering this file assembles
"""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtWidgets import QApplication

from quayside import __version__
from quayside.controllers.app_controller import AppController, AppOptions
from quayside.core.errors import QuaysideError
from quayside.ui.branding import application_icon, declare_windows_app_id
from quayside.ui.main_window import MainWindow
from quayside.ui.theme import apply_theme

__all__ = [
    "APPLICATION_NAME",
    "ORGANIZATION_NAME",
    "build_shell",
    "create_application",
    "run",
]

APPLICATION_NAME = "quayside"
ORGANIZATION_NAME = "Zav Ventures"


def create_application(argv: Sequence[str] | None = None) -> QApplication:
    """
    Return the QApplication, creating it only if one does not already exist.

    Reusing an existing instance is what lets this function be called from a test session where
    pytest-qt already owns the application. Constructing a second `QApplication` in one process
    is a hard error in Qt, and it is an easy one to cause from a helper that assumes it is first.

    TAGS: gui, pyside6, entry-point, defensive
    """
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing

    # Before the QApplication exists, so the first window the shell sees already belongs to this
    # application rather than to the Python interpreter every other script also runs under.
    declare_windows_app_id()

    app = QApplication(list(argv) if argv is not None else [])
    app.setApplicationName(APPLICATION_NAME)
    app.setApplicationDisplayName(APPLICATION_NAME)
    app.setOrganizationName(ORGANIZATION_NAME)
    app.setApplicationVersion(__version__)
    app.setWindowIcon(application_icon())
    return app


def build_shell(
    options: AppOptions | None = None,
    app: QApplication | None = None,
) -> tuple[AppController, MainWindow]:
    """
    Assemble the controller and the window, connect them, and open the demo channel if asked.

    In simulated mode the transport is opened here rather than left to the operator, because the
    whole point of that mode is that the interface is already looking at the modelled estate when
    it appears. A failure to open it is reported into the status bar and the window still opens:
    a broken scenario name should leave the tool usable, not leave the operator with no window.

    TAGS: gui, entry-point, controllers, scenario
    """
    resolved = options if options is not None else AppOptions()
    controller = AppController(resolved)
    window = MainWindow(controller)

    if app is not None:
        # Not connected to the window's close event: closing the last window is only one of the
        # ways an application quits, and the services must be released on all of them.
        app.aboutToQuit.connect(controller.shutdown)

    if resolved.simulated:
        try:
            controller.open_transport()
        except QuaysideError as exc:
            controller.set_status(str(exc))

    return controller, window


def run(options: AppOptions | None = None, argv: Sequence[str] | None = None) -> int:
    """
    Start the application and return the exit code its event loop produced.

    TAGS: gui, pyside6, entry-point
    """
    app = create_application(argv)
    apply_theme(app)
    _, window = build_shell(options, app)
    window.show()
    return app.exec()

"""
The application's identity: its icon, its window title, and the bar that carries them.

Two things here are less cosmetic than they look.

**The taskbar icon on Windows.** A packaged Python application inherits the interpreter's icon
unless the process declares an explicit AppUserModelID, because the shell groups and icons windows
by that id and every Python process shares one by default. Without the call below the taskbar
shows a Python logo next to a tool that is about to reconfigure a production web server, which is
a small thing that reads as an unfinished one.

**The window title states the target.** A deployment tool with several windows open onto several
servers is a way to run the right command against the wrong machine. The title carries the profile
and the server, so the answer to "which box is this?" survives being minimised to a taskbar
button — which is exactly when it is easiest to get wrong.

There is deliberately no in-window title bar widget here. `MainWindow` already carries a header
naming the current page and the target server, and a second identity strip beneath the system one
would repeat it rather than add anything.

TAGS: gui, branding, icon, windows, presentation, title-bar
LINKS:
- src/quayside/app.py — sets the icon and declares the shell identity once, at startup
- src/quayside/ui/main_window.py — the page header, and the consumer of window_title()
- src/quayside/resources/icons/ — the rendered icon in every size the shell asks for
"""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtGui import QIcon

__all__ = [
    "APP_ID",
    "ICON_DIR",
    "application_icon",
    "declare_windows_app_id",
    "window_title",
]

# Reverse-DNS-ish and stable. Changing it makes Windows treat the application as a different one,
# losing taskbar pinning and window grouping for anybody who had pinned the old identity.
APP_ID = "zavventures.quayside.deploy.1"

ICON_DIR = Path(__file__).resolve().parent.parent / "resources" / "icons"


def application_icon() -> QIcon:
    """
    The application icon, with every rendered size attached.

    The `.ico` carries all seven resolutions, so the shell picks the right one rather than scaling
    a single bitmap — the difference is visible at 16px in a taskbar, which is where an icon is
    seen most.

    TAGS: gui, branding, icon
    """
    icon = QIcon()
    bundled = ICON_DIR / "quayside.ico"
    if bundled.is_file():
        icon.addFile(str(bundled))
    if not icon.isNull():
        return icon

    # Falling back to the individual PNGs keeps a source checkout working if the .ico was not
    # generated; an application with no icon at all is worse than a slightly wrong one.
    for size in (16, 24, 32, 48, 64, 128, 256):
        candidate = ICON_DIR / f"quayside-{size}.png"
        if candidate.is_file():
            icon.addFile(str(candidate))
    return icon


def declare_windows_app_id(app_id: str = APP_ID) -> None:
    """
    Tell the Windows shell this process is its own application, not a Python interpreter.

    Without it the taskbar groups every Python process together and shows the interpreter's icon.
    The call is a no-op off Windows and is deliberately allowed to fail quietly: a missing taskbar
    icon must never be a reason the tool will not start.

    TAGS: gui, branding, windows, icon, taskbar
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:  # noqa: BLE001 - cosmetic; never worth failing a launch over
        pass


def window_title(*, profile: str = "", server: str = "", simulated: bool = False) -> str:
    """
    The window title, most specific part first.

    Windows truncates a long title from the right and a taskbar preview shows even less, so the
    part that identifies *which deployment this is* comes first and the application name last.

    TAGS: gui, branding, title-bar, presentation
    """
    parts: list[str] = []
    if profile:
        parts.append(profile)
    if server:
        parts.append(f"on {server}")
    if simulated:
        parts.append("— simulated")
    parts.append("· quayside" if parts else "quayside")
    return " ".join(parts)

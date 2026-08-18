"""
Rule 4: the dependency direction is strictly ui to controllers to core.

`core/` holds the deployment engine. Keeping Qt out of it is what lets the engine be tested
without a display and reused from a command line later; it also means a bug in the planner can
be reproduced without standing up a widget. Progress leaves core through injected callbacks,
and controllers adapt those into Qt signals.

Imports are read with `ast`, never grepped. A module that *documents* the rule by naming
PySide6 in its docstring — as several core modules should — must not fail this test. Imports
written as `importlib.import_module("PySide6")` are caught too, since a rule enforced only
against the `import` keyword invites exactly that dodge.

TAGS: meta-tests, layering, architecture, imports, rule-4
LINKS:
- CODING_RULES.md — rule 4 and the reasoning behind the direction
- docs/architecture.md — the layer diagram this test keeps honest
- tests/meta/conventions.py — module_imports resolves relative imports to absolute names
"""

from __future__ import annotations

from pathlib import Path

import pytest

from . import conventions

pytestmark = pytest.mark.meta

# PySide6 and shiboken6 are the Qt binding itself; qdarkstyle is a Qt stylesheet package and is
# equally meaningless without a widget. All three name the presentation layer, which is what
# rule 4 keeps out of the engine.
QT_PACKAGES = ("PySide6", "shiboken6", "qdarkstyle")
CORE_FORBIDDEN = QT_PACKAGES + ("quayside.controllers", "quayside.ui")
CONTROLLER_FORBIDDEN = ("quayside.ui",)


def _violations(
    directory: Path, repo_root: Path, forbidden: tuple[str, ...]
) -> list[tuple[str, conventions.ImportRef]]:
    """
    Collect every import under `directory` that names a forbidden module.

    TAGS: layering, imports, validation
    """
    found: list[tuple[str, conventions.ImportRef]] = []
    for path in conventions.iter_python_files(directory):
        refs = conventions.module_imports(path, repo_root)
        for ref in conventions.imports_any(refs, forbidden):
            found.append((path.relative_to(repo_root).as_posix(), ref))
    return found


def _describe(
    violations: list[tuple[str, conventions.ImportRef]], layer: str, remedy: str
) -> str:
    """
    Render layering violations as a failure message that names the fix.

    TAGS: reporting, failure-messages, layering
    """
    lines = [f"{len(violations)} import(s) break the layering rule in {layer}:", ""]
    for name, ref in violations:
        lines.append(f"  {name}:{ref.lineno}: {ref.statement}")
    lines += ["", remedy]
    return "\n".join(lines)


def _package_dir(repo_root: Path, name: str) -> Path:
    """
    Locate one package directory inside the source tree.

    TAGS: repository-layout, discovery
    """
    return repo_root / "src" / "quayside" / name


def test_core_never_imports_qt_or_upper_layers(repo_root: Path) -> None:
    """
    Nothing under `src/quayside/core/` imports PySide6, controllers or ui.

    TAGS: meta-tests, layering, core, pyside6, rule-4
    """
    core = _package_dir(repo_root, "core")
    if not core.is_dir():
        pytest.skip(f"{core.relative_to(repo_root).as_posix()} does not exist yet")
    if not list(conventions.iter_python_files(core)):
        pytest.skip("src/quayside/core/ contains no Python modules yet")

    violations = _violations(core, repo_root, CORE_FORBIDDEN)
    assert not violations, _describe(
        violations,
        "src/quayside/core/",
        "Core must stay importable without a GUI. Report progress through an injected\n"
        "Callable[[str], None] and let a controller turn that callback into a Qt signal.",
    )


def test_controllers_never_import_the_ui_layer(repo_root: Path) -> None:
    """
    Nothing under `src/quayside/controllers/` imports `quayside.ui`.

    Controllers own the Qt signals a widget connects to; the widget knows the controller, and
    the arrow does not point back. Importing Qt itself is fine here — that is the layer's job.

    TAGS: meta-tests, layering, controllers, rule-4
    """
    controllers = _package_dir(repo_root, "controllers")
    if not controllers.is_dir():
        pytest.skip(f"{controllers.relative_to(repo_root).as_posix()} does not exist yet")
    if not list(conventions.iter_python_files(controllers)):
        pytest.skip("src/quayside/controllers/ contains no Python modules yet")

    violations = _violations(controllers, repo_root, CONTROLLER_FORBIDDEN)
    assert not violations, _describe(
        violations,
        "src/quayside/controllers/",
        "A controller must not reach up into the widgets. Expose a signal and let the\n"
        "window connect to it.",
    )

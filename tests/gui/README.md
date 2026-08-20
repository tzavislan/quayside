# tests/gui/

Widget tests. Real Qt objects, rendered offscreen, no display required.

TAGS: gui-tests, pyside6, pytest-qt, offscreen, screenshots
LINKS:
- [tests/conftest.py](../conftest.py) — pins QT_QPA_PLATFORM before any module here imports Qt
- [tests/README.md](../README.md) — the four suites and how to run them
- [pyproject.toml](../../pyproject.toml) — the `gui` marker and the pytest-qt dependency

---

## What lives here

`__init__.py` marks the package so a module name here cannot collide with one in another suite.
Test modules are added beside it as the interface grows, named after the widget they cover.

One module here is not a test module. [`setup_support.py`](setup_support.py) builds the synthetic
Next.js project, the table-driven resolver, the dictionary credential backend and the `SetupPage`
that both [`test_setup_page.py`](test_setup_page.py) and
[`test_setup_servers.py`](test_setup_servers.py) are driven against. It exports builders rather
than fixtures on purpose: every module in this directory declares its own `page` and `controller`,
and a fixture arriving by import would shadow the parameter of every test that asked for one. Like
`tests/meta/conventions.py`, it carries a full header block and documented functions — a reader has
to trust the machinery before trusting a failure it reports.

## Running headless

`tests/conftest.py` sets `QT_QPA_PLATFORM=offscreen` at import time, before pytest collects
anything. This has to happen that early: Qt reads the variable once, when the platform plugin
loads during the first `QGuiApplication` construction, and a module here that imports PySide6
at module scope reaches that point before any fixture body runs. A test that sets it inside a
fixture would find the value ignored and the suite trying to open a window.

To watch a test run on a machine that has a display, export `QT_QPA_PLATFORM=windows` before
invoking pytest — the variable is set with `setdefault`, so an explicit value wins.

## Conventions

Mark every test in this directory with `@pytest.mark.gui`, so `pytest -m "not gui"` gives a
clean run on a machine without the GUI extra installed.

Import PySide6 inside this package only. The meta, unit and integration suites must remain
runnable when PySide6 is absent, which is why `conftest.py` imports no Qt itself.

Use `qtbot` from pytest-qt to construct and drive widgets; it owns the application instance and
tears widgets down between tests. A widget created outside `qtbot` tends to outlive its test and
crash a later one.

## Screenshots

The `artifacts_dir` fixture returns `tests/_artifacts/`, created the first time it is asked for
and gitignored. Write `qtbot.screenshot()` output there when a test covers something a human
should look at — layout, theming, a dialog's default focus. The directory is the handoff point
between this suite and design review.

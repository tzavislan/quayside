# tests/

The test suite. Four directories, each answering a different question about the project.

TAGS: testing, pytest, test-layout, quality-assurance
LINKS:
- [CODING_RULES.md](../CODING_RULES.md) — the rules `meta/` enforces mechanically
- [pyproject.toml](../pyproject.toml) — pytest configuration, markers, and the `dev` extra
- [tests/meta/README.md](meta/README.md) — how rule enforcement is implemented

---

## What lives here

| Path | What it answers |
| --- | --- |
| `conftest.py` | Session setup shared by everything: headless Qt, repository discovery, file inventories |
| `meta/` | *Does the codebase obey its own rules?* — one module per rule in `CODING_RULES.md` |
| `unit/` | *Does a single piece of core logic behave?* — no Qt, no network, no server |
| `gui/` | *Does the interface wire up correctly?* — real widgets, rendered offscreen |
| `integration/` | *Do the pieces work together?* — several units against recorded fixtures |
| `fixtures/` | Sanitized data files the tests read; no code |
| `_artifacts/` | Screenshots and other run output. Created on demand, gitignored, never committed |

## Running

```
uv run --extra dev pytest              # everything
uv run --extra dev pytest tests/meta   # just the rule enforcement
uv run --extra dev pytest -m gui       # just the widget tests
uv run --extra dev pytest -m "not gui" # everything that needs no Qt
```

`meta` and `gui` are registered markers, declared in `pyproject.toml`. The meta suite is the
fastest of the four and the one most worth running before a commit: it reads files and parses
them, and touches neither Qt nor the network.

## What `conftest.py` provides

`QT_QPA_PLATFORM` is pinned to `offscreen` at *import* time, not inside a fixture. Qt reads
that variable once, when the platform plugin loads during the first `QGuiApplication`
construction, and a GUI module that imports PySide6 at module scope reaches that point before
any fixture body runs. Setting it later has no effect, and the suite would try to open a window
on a machine with no display. The value is set with `setdefault`, so exporting
`QT_QPA_PLATFORM=windows` to watch a test run still works.

PySide6 is deliberately *not* imported by `conftest.py`. Only `tests/gui/` imports Qt, which
keeps the other three suites runnable when the GUI extra is not installed.

Fixtures, all session-scoped:

- `repo_root` — the directory containing `pyproject.toml`, found by walking up from this file.
- `python_files`, `powershell_files`, `source_files` — repository file inventories with build
  output, virtual environments and caches already excluded.
- `artifacts_dir` — `tests/_artifacts/`, created the first time a test asks for it.

## Conventions

Every suite directory is a package with an `__init__.py`, so a module named `test_plan.py` can
exist in more than one of them without an import collision.

Test modules are exempt from the header-block rule; test *helpers* are not. Anything under
`tests/` that is not a `test_*.py` — `conftest.py`, `meta/conventions.py` — carries a full
header block and documented functions, because a reader has to trust that machinery before
trusting a failure it reports.

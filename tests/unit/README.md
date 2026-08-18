# tests/unit/

Tests for one piece of `src/quayside/core/` at a time, with nothing else running.

TAGS: unit-tests, core, pytest, deployment-engine
LINKS:
- [tests/README.md](../README.md) — the four suites and how to run them
- [tests/integration/README.md](../integration/README.md) — where multi-component tests go
- [CODING_RULES.md](../../CODING_RULES.md) — rule 4, the layering that makes this suite possible

---

## What lives here

`__init__.py` marks the package so a module name here cannot collide with one in another suite.
Test modules are added beside it as core grows, named after the module they cover:
`test_banned.py` for `core/safety/banned.py`, `test_planner.py` for `core/planner/`.

## What belongs in this suite

Anything reachable without a GUI, a network connection, or a server. Rule 4 keeps Qt out of
`core/`, and this suite is the payoff: the planner, the safety linter, the inventory parser and
the transport contracts can all be exercised directly, in milliseconds, with no display.

A test belongs here when it constructs one component, calls it, and checks what came back.
Progress reporting is checked by passing a `Callable[[str], None]` that appends to a list —
that injected callback is the same mechanism a controller adapts into a Qt signal.

## What does not belong here

- Anything importing PySide6. That is `tests/gui/`.
- Anything wiring several components together against recorded server data. That is
  `tests/integration/`.
- Anything reaching a real server. Nothing in this repository's test suite does.

## Fixtures

The session fixtures from `tests/conftest.py` are available — `repo_root` most usefully, for
locating sample data. Sanitized server snapshots live in `tests/fixtures/`; a unit test may
read one when it needs realistic input, but a test that needs *several* of them working
together has probably become an integration test.

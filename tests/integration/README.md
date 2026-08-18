# tests/integration/

Tests that run several components together against recorded server data.

TAGS: integration-tests, fixtures, deployment-engine, transport
LINKS:
- [tests/fixtures/README.md](../fixtures/README.md) — the recorded snapshots these tests replay
- [tests/unit/README.md](../unit/README.md) — where single-component tests go instead
- [tests/README.md](../README.md) — the four suites and how to run them

---

## What lives here

`__init__.py` marks the package so a module name here cannot collide with one in another suite.
Test modules are added beside it as the engine grows: inventory parsing feeding the planner,
a plan executing against a fake transport, a failed step unwinding through its rollbacks.

## What belongs in this suite

A test belongs here when the thing worth checking is the *seam* rather than either side of it:

- A recorded inventory snapshot parsed, planned against a deployment spec, and the resulting
  plan inspected step by step.
- A plan executed against a transport double that records the commands it was handed, proving
  the engine emits what it claims and nothing more.
- A step failing partway and every preceding step's `rollback()` running in reverse order.

## The rule that shapes this suite

Nothing here touches a real server. There is no live-server test in this repository and there
should not be one: the code under test exists to change production IIS configuration, and a
test suite with credentials is a test suite that can break a customer's site.

Every server interaction is either a recorded fixture from `tests/fixtures/` or a transport
double built in the test. When a new server behaviour needs covering, capture a sanitized
snapshot, commit it to `tests/fixtures/`, and replay it here.

## Marking

These tests need no marker. They run in the default selection and in `pytest -m "not gui"`,
because — like the unit suite — they import no Qt.

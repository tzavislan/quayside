# `core/` — the deployment engine

Everything quayside does that is not a window. Connecting to a server, reading its state,
deciding what to change, and changing it safely all happen here.

TAGS: documentation, readme, package-map, architecture, deployment-engine
LINKS:
- [models/README.md](models/README.md) — the data layer everything else is written against
- [transport/README.md](transport/README.md) — the remote-command contract and its four channels
- [inventory/README.md](inventory/README.md) — turning the collector's JSON into a snapshot
- [simulator/README.md](simulator/README.md) — the modelled server that makes all of it testable
- [../README.md](../README.md) — the distribution this package ships in
- [../../../CODING_RULES.md](../../../CODING_RULES.md) — rule 4 defines the layering below

## The layering rule

The dependency direction is strictly:

```
ui ──▶ controllers ──▶ core
```

and never back. Nothing under `core/` may import `PySide6`, `quayside.controllers`, or
`quayside.ui`. Progress and log output travel outward through injected callbacks
(`Callable[[str], None]`); controllers adapt those into Qt signals at the boundary.

Two things fall out of this. The whole engine is unit-testable without a GUI or a display
server, and a command-line front end could reuse this package untouched.

## What lives here

| Directory | Purpose |
| --- | --- |
| [`models/`](models/) | The data types every other subsystem is written against — pure value objects and enums, no I/O |
| [`errors.py`](errors.py) | The exception hierarchy. Note what it is *not*: a preflight check that finds a conflict returns FAIL, it does not raise. These mean the tool could not determine an answer |
| [`transport/`](transport/) | Running PowerShell on a remote host — the `Transport` contract, the `-EncodedCommand` builder, and four channels behind one interface |
| [`inventory/`](inventory/) | Turning the collector's JSON into a typed snapshot: parsing, hosting-pattern classification, the port registry, and the snapshot cache |
| [`simulator/`](simulator/) | A modelled Windows server implementing the same `Transport` contract. Why the test suite and the demo mode need no real VPS |

`models/` is the foundation layer: it depends on nothing but the standard library, and
everything else under `core/` depends on it.

`simulator/` deserves a second look if you are new here. It is a *model*, not a mock — it holds
state, and a mutation is visible to later commands, so a rollback test genuinely observes the
server returning to its prior shape rather than a recorded script replaying. It also fails loudly
on any command it does not recognise, because a simulator that quietly succeeds at everything
makes every green test meaningless.

## Where the rest of the engine goes

The subsystems below are not implemented yet. They are listed so the intended shape of this
package is legible from the start, and so nobody has to guess where a new file belongs.

- **`transport/`** — SSH and WinRM channels behind one contract. Also where the `AUTO`
  transport preference gets resolved by probing.
- **`inventory/`** — running the read-only collector script and parsing its JSON into an
  `InventorySnapshot`.
- **`safety/`** — the preflight checks that produce a `PreflightReport`, plus `banned.py`, which
  lints every command before it is sent so a forbidden operation cannot reach a server.
- **`planner/`** — turning a spec plus a snapshot into a `DeploymentPlan`, with the executable
  steps under `planner/steps/`. Each mutating step defines `execute`, `rollback`, and `verify`.
- **`registry/`** — persisting `DeploymentRecord` entries, which is what makes ownership
  checkable before any mutation.

Note the split between `models/plan.py` and `planner/steps/`: the model describes a step, the
planner package knows how to run one. The description stays inert so a plan can be hashed and
approved before anything is capable of executing it.

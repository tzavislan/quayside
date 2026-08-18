# `core/models/` — the data model layer

Every type the rest of quayside is written against lives here. These modules are pure data:
frozen dataclasses for value objects, enums for closed sets, properties for anything derived.
Nothing here performs I/O, spawns a process, talks to a server, or imports Qt.

That restraint is the point. Because a model is inert, a plan can be built, hashed, serialised,
and shown to an operator without loading a transport; and every safety check can be tested
against a hand-built snapshot instead of a live server.

TAGS: documentation, readme, package-map, data-layer, value-object
LINKS:
- [../README.md](../README.md) — the engine these types are consumed by
- [../../../../CODING_RULES.md](../../../../CODING_RULES.md) — the conventions every file here follows

## The modules

| File | Covers | Central type |
| --- | --- | --- |
| [`server.py`](server.py) | How to reach one Windows Server: address, ports, transport, timeouts | `ServerProfile` |
| [`inventory.py`](inventory.py) | The parsed read-only view of what is on a server right now | `InventorySnapshot` |
| [`project.py`](project.py) | The local Next.js project, its build, and the artifact that ships | `ReleaseArtifact` |
| [`deployment.py`](deployment.py) | What the operator asked for, and what the tool owns as a result | `DeploymentSpec`, `DeploymentRecord` |
| [`plan.py`](plan.py) | Ordered plan steps, the gates they need, and execution results | `DeploymentPlan` |
| [`checks.py`](checks.py) | Preflight verdicts and their aggregation | `PreflightReport` |
| [`__init__.py`](__init__.py) | Re-exports every public name so call sites import from one place | — |

## How they fit together

A deployment is a pipeline through these types, and each arrow is a different subsystem:

```
ServerProfile ──collect──▶ InventorySnapshot ──┐
                                               ├──preflight──▶ PreflightReport
DeploymentSpec ────────────────────────────────┘                     │
      │                                                     blocks_planning?
      │                                                              │
      └──plan(spec, snapshot)──────────────────────────────▶ DeploymentPlan
                                                                     │
NextProject ──build──▶ BuildResult ──package──▶ ReleaseArtifact ──apply──▶ ApplyResult
                                                                     │
                                                            DeploymentRecord
```

- **`ServerProfile` → `InventorySnapshot`.** A profile says where to connect; the collector
  returns a snapshot keyed by that profile's `id`.
- **`DeploymentSpec` + `InventorySnapshot` → `PreflightReport`.** Checks compare the request
  against observed state. If the report blocks, no plan is built at all.
- **`DeploymentSpec` + `InventorySnapshot` → `DeploymentPlan`.** The planner diffs intent
  against reality and emits ordered `PlanStep` records.
- **`NextProject` → `BuildResult` → `ReleaseArtifact`.** The entirely local half, which never
  touches a server.
- **`DeploymentPlan` → `ApplyResult` → `DeploymentRecord`.** Executing a plan produces a run
  record and updates what the tool claims to own.

## Things worth knowing before you edit

**A `ServerProfile` never holds a secret.** It carries a Credential Manager lookup key and a
path to a key file, never a password or key material. Profiles are written to disk as cleartext
JSON and land in exported diagnostics. `ServerProfile.__post_init__` rejects an `ssh_key_path`
containing a PEM header, because that mistake is silent otherwise.

**`DeploymentRecord` is the ownership registry's source of truth.** Every mutating step checks
it before touching a site, pool, or path. Anything no record claims belongs to someone else and
is never modified, even when the operator names it explicitly.

**Observed state and requested state are separate types.** `inventory.Binding` is what IIS
reported; `deployment.BindingRequest` is what the operator wants. They look alike on purpose and
are kept apart on purpose — mixing them would let unverified request data be read as fact by a
conflict check.

**`PortClaim` keeps its `PortSource`.** A port can be spoken for by an IIS binding, an HTTP.sys
URL group, a URL ACL, or a live TCP listener. Which one it is decides the remedy, so the source
travels all the way to the UI: `is_live_conflict` means something holds the port now,
`is_stale_reservation` means it is a leftover. A *stopped* site's binding is a reservation, not
a conflict — which is exactly the case a naive check gets wrong.

**`plan.py` imports nothing from `core/planner/`.** A `PlanStep` describes an action; the
executable step with its execute, rollback, and verify actions is registered under the same `id`
in `core/planner/steps/`. Keeping the description inert is what lets a plan be hashed and
approved before anything can run it. `DeploymentPlan.content_hash` pins the approved content —
the executor re-derives it and refuses a plan that changed after approval.

**`Severity` is an `IntEnum` deliberately.** `PASS < WARN < FAIL`, so `max()` over a run gives
the overall verdict and sorting puts the worst first without a lookup table.

**Environment variables are partitioned, not merged.** `NEXT_PUBLIC_*` variables are compiled
into the client bundle at build time; changing one has no effect until the project is rebuilt.
`DeploymentSpec.partitioned_environment` splits them so the GUI can label them "requires
rebuild" rather than silently accepting a change that does nothing.

## Conventions inside this package

- Value objects are `@dataclass(frozen=True, slots=True)`. Mutating a record means calling a
  `with_*` helper that returns a new one.
- Collections are tuples, never lists, so a model stays hashable and cannot be edited in place
  by a caller that happens to hold a reference.
- Anything derived is a property, not a stored field. Storing it would let it drift from the
  data it was derived from.
- Constructors validate what is cheap to validate and impossible to recover from later — an
  out-of-range port, an empty site name, a non-SNI binding on 443.

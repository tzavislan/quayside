# Architecture

How quayside is put together: three layers with a one-way dependency rule, a transport
abstraction with three implementations, and a threading model built on `QThreadPool` and
`QProcess` rather than asyncio.

TAGS: architecture, layering, transport, threading, qt, controllers, data-flow
LINKS:
- [../CODING_RULES.md](../CODING_RULES.md) — rule 4 is the layering rule this document explains
- [safety-model.md](safety-model.md) — what preflight, gates, and the journal actually do
- [hosting-httpplatform.md](hosting-httpplatform.md) — the deploy target the planner emits
- [server-prep.md](server-prep.md) — the server-side assumptions the transports rely on

---

## 1. The three layers

```
┌───────────────────────────────────────────────────────────────┐
│ ui/                                                           │
│   PySide6 widgets. Pages, dialogs, the typed-confirmation     │
│   prompt. Renders state; decides nothing.                     │
└──────────────────────────┬────────────────────────────────────┘
                           │  Qt signals and slots
┌──────────────────────────▼────────────────────────────────────┐
│ controllers/                                                  │
│   Owns threads. Wraps core calls in QRunnable, adapts core's   │
│   plain callbacks into signals, supervises QProcess for local  │
│   subprocesses, and holds session state.                      │
└──────────────────────────┬────────────────────────────────────┘
                           │  plain callables — Callable[[str], None]
┌──────────────────────────▼────────────────────────────────────┐
│ core/                                                         │
│   transport · inventory · safety · planner · executor · build  │
│   Pure Python. No PySide6. No event loop. No display.         │
└───────────────────────────────────────────────────────────────┘
```

```mermaid
graph TD
    UI["ui/<br/>widgets, pages, dialogs"]
    CTRL["controllers/<br/>QRunnable workers, QProcess, session state"]
    CORE["core/<br/>transport, inventory, safety, planner, executor, build"]

    UI -->|"signals / slots"| CTRL
    CTRL -->|"direct calls + injected callbacks"| CORE
    CORE -.->|"progress via Callable[[str], None]<br/>never an import"| CTRL

    classDef layer fill:#1f2933,stroke:#7b8794,color:#e4e7eb;
    class UI,CTRL,CORE layer;
```

The dashed arrow is the important one. Core communicates *upward* only through callbacks that
were handed to it. It holds no reference to a controller type, imports nothing from
`controllers/` or `ui/`, and never imports `PySide6` — not at module scope, not inside a
function, not under `TYPE_CHECKING`. `tests/meta/test_layering.py` walks the AST of every module
under `core/` and fails the build on any violation.

**Why the rule earns its keep.** The engine is the part that can break a stranger's production
server, so it has to be exhaustively testable — thousands of fast unit tests with no display, no
event loop, no `QApplication`. It also means a headless CLI is an afternoon's work rather than a
rewrite, and it forces the interesting logic out of widget classes, where it would otherwise
accumulate.

## 2. Module map

| Module | Responsibility |
|---|---|
| `core/models/` | The data layer: frozen value objects and enums, no I/O and no Qt. Call sites import from the package so a type can move between modules without a repo-wide edit. |
| `core/models/server.py` | `ServerProfile` — address, ports, transport preference, timeouts. Persisted as plain JSON, so it holds only *references* to secrets: a Credential Manager key and a path to a private key, never the bytes. |
| `core/models/inventory.py` | `InventorySnapshot` and the observed-state types. Two details drive the design: a stopped site still owns its bindings, so conflicts are judged from `state` rather than "is it running"; and `PortSource` is carried all the way to the UI so an abandoned URL ACL reads differently from a live socket. |
| `core/models/project.py` | The local side — `NextProject`, the build result, and `ReleaseArtifact` with its own SHA-256 so the far side can prove it received what was sent |
| `core/models/deployment.py` | `DeploymentSpec` (the request), `BindingRequest`, `EnvPartition` (build-time vs runtime variables), and `DeploymentRecord` (the ownership registry entry) |
| `core/models/plan.py` | `DeploymentPlan`, `PlanStep`, `GateId`, `RiskLevel`, `StepStatus`, `StepResult`, `ApplyResult` |
| `core/models/checks.py` | `Severity` (`PASS`/`WARN`/`FAIL`), `Evidence`, `CheckResult`, `PreflightReport` |
| `core/errors.py` | Exception hierarchy core raises; controllers translate these into user-facing text |
| `core/transport/` | `base.py` (the contract), `encoded.py`, `ssh_paramiko.py`, `winrm_pypsrp.py`, `simulated.py`, `profiles.py` |
| `core/sim/` | A stateful model of a Windows server: IIS config, HTTP.sys, sockets, Node installs, filesystem |
| `core/inventory/` | `runner.py` ships and runs the script; `parser.py` turns JSON into objects; `snapshot.py` holds the immutable result; `hosting.py` classifies each site's hosting pattern |
| `core/safety/` | `banned.py` (command lint), `preflight.py` (check runner), `checks/` (18 modules), `ownership.py` (registry), `gates.py` (typed confirmation) |
| `core/planner/` | `spec.py` (validated request), `builder.py` (`build_plan`), `plan.py` (ordered steps + gates), `steps/` (concrete steps) |
| `core/executor/` | `engine.py` (walks the plan), `journal.py` (write-ahead record), `rollback.py` (reverse replay) |
| `core/build/` | `standalone.py` (robocopy assembly of the Next.js standalone tree), `archive.py` (tar payload) |
| `core/webconfig/` | Generates the site's `web.config` — handler registration plus the `httpPlatform` element |
| `controllers/workers.py` | `WorkerSignals` and the `QRunnable` base; the only place in the codebase that starts a thread |
| `controllers/*.py` | One controller per pipeline stage: connection, inventory, preflight, plan, deploy, localbuild |
| `ui/` | `main_window.py`, `pages/`, `widgets/`, `dialogs/`, `theme.py` |

## 3. Data flow

```mermaid
flowchart TD
    PS1["scripts/inventory.ps1<br/><i>read-only, meta-test enforced</i>"]
    JSON["JSON on stdout<br/>ConvertTo-Json -Depth 12 -Compress"]
    PARSE["inventory/parser.py<br/>tolerant of missing sections,<br/>strict about shapes"]
    SNAP["InventorySnapshot<br/><i>immutable + freshness token</i>"]
    SPEC["DeploymentSpec<br/><i>what the user asked for</i>"]
    PRE["safety/preflight.py<br/>18 checks → PASS / WARN / FAIL"]
    STOP(["any FAIL → no plan"])
    PLAN["planner/builder.py<br/><b>pure — no transport handle</b>"]
    DP["DeploymentPlan<br/>ordered steps + gates"]
    APPROVE{"human approval<br/>+ typed confirmation<br/>on gated steps"}
    EXEC["executor/engine.py"]
    JRN[("journal<br/>append-only, write-ahead")]
    OK(["deployed + verified"])
    RB["rollback.py<br/>reverse journal replay"]

    PS1 --> JSON --> PARSE --> SNAP --> PRE
    SPEC --> PRE
    PRE -->|FAIL| STOP
    PRE -->|PASS / WARN| PLAN
    SNAP --> PLAN
    SPEC --> PLAN
    PLAN --> DP --> APPROVE
    APPROVE -->|declined| STOP
    APPROVE -->|approved| EXEC
    EXEC -->|"write record<br/>BEFORE mutating"| JRN
    EXEC -->|"all steps verify()"| OK
    EXEC -->|"a step fails"| RB
    JRN --> RB
```

Three properties of this flow are load-bearing:

- **The snapshot is immutable and carries a freshness token.** The token is derived from the
  server's `applicationHost.config` modification time and a hash of the site set. The
  `snapshot-freshness` preflight check re-reads it immediately before apply; if the server changed
  underneath a plan, the plan is invalidated rather than applied to a world it no longer describes.
- **`build_plan(spec, snapshot)` is a pure function.** It receives no transport. It cannot reach
  the server even by accident, so the worst outcome of a planning bug is a plan a human declines.
  When planning seems to need one more fact about the server, the fix is a new field on the
  snapshot or a new preflight check — never a call from inside the planner.
- **A plan is inert, and it is hashed.** `PlanStep` in `core/models/plan.py` is a *description* —
  title, risk level, gate, `command_previews`, `reversible` — with no ability to perform anything.
  The executable counterpart lives in `core/planner/steps/`, and nothing in the model imports it, so
  the UI can render, hash, and store a plan without pulling in the execution machinery or its
  transport dependencies. `DeploymentPlan.content_hash` then makes approval non-transferable: the
  operator approves what they read, the executor re-checks the hash before it runs, and a mismatch
  means the plan was rebuilt and approval must be asked for again.

## 4. The transport abstraction

`core/transport/base.py` defines one small contract:

```python
class Transport(ABC):
    def connect(self) -> None: ...
    def run_powershell(
        self,
        script: str,
        *,
        timeout: float,
        on_output: Callable[[str], None] | None = None,
    ) -> CommandResult: ...
    def upload(self, local: Path, remote: str, on_progress: ProgressCb | None = None) -> None: ...
    def download(self, remote: str, local: Path) -> None: ...
    def close(self) -> None: ...
```

`CommandResult` carries `exit_code`, `stdout`, `stderr`, and elapsed time. Everything above the
transport — inventory, preflight, every executor step — is written against this and nothing else.

All implementations funnel scripts through `encoded.py`, so the bytes that run on the server are
identical regardless of transport. That builder wraps the caller's script with a UTF-8 console
preamble, encodes it as UTF-16LE base64, and appends `exit $LASTEXITCODE`, producing:

```
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <base64>
```

`powershell.exe` — never `pwsh`. Under PowerShell 7 the `WebAdministration` and `IISAdministration`
modules load through the `WinPSCompatSession` shim and return deserialized objects with a broken
`IIS:` drive, which fails in ways that look like data corruption rather than a version problem.
`-EncodedCommand` travels on the command line, so payloads are bounded by the ~32 KB command-line
limit; anything larger is uploaded and invoked with `-File`.

### Why there are two real implementations

| | `ssh_paramiko.py` | `winrm_pypsrp.py` |
|---|---|---|
| **Role** | Default | Fallback for environments that will not permit SSH |
| **Channel** | OpenSSH exec channel; SFTP for payload upload | PSRP over WinRM HTTPS on 5986 |
| **Auth** | Public key from `administrators_authorized_keys` | Negotiate/Kerberos or NTLM over TLS |
| **Why you would pick it** | Nothing to configure beyond sshd; key auth; SFTP is a clean file channel | Already present, already audited, already firewalled in many managed estates; no new service to justify |
| **Sharp edge** | **Never request a PTY.** Windows OpenSSH + paramiko returns exit status `0` for every command when a PTY is allocated, so failures look like successes | Envelope and shell-memory limits mean large payloads must be uploaded, not inlined |

The choice is a deployment-environment fact, not a preference, which is exactly why it is an
abstraction rather than a branch. `pypsrp` is used rather than `pywinrm` because pywinrm caps
scripts near 2700 characters and cannot stream output. `fabric` and `pysftp` are unusable at all:
`paramiko>=4` removed `DSSKey` and both depend on it.

`simulated.py` is the third implementation. It answers against `core/sim/`, a stateful model of a
Windows server, and exists so the entire engine — preflight, planning, execution, journaling,
rollback — is developable and testable with no VPS. It is a model, not a mock: mutations persist,
so a rollback test genuinely observes the server returning to its earlier shape. It also models
failure shapes that are tedious to reproduce on real hardware, such as a port that is free in IIS
but held by a stopped site, a stale URL ACL, and a Hyper-V excluded port range.

## 5. Controllers: callbacks in, signals out

Core knows nothing about Qt, so the adaptation happens in exactly one place. `QRunnable` is not a
`QObject` and cannot carry signals, so each worker owns a small `WorkerSignals` object:

```python
class WorkerSignals(QObject):
    progress = Signal(str)
    event = Signal(object)      # structured ProgressEvent
    finished = Signal(object)   # the core call's return value
    failed = Signal(str, object)


class CoreTask(QRunnable):
    """Runs one core call on a pool thread and republishes its callbacks as signals."""

    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.signals = WorkerSignals()
        self._fn, self._args, self._kwargs = fn, args, kwargs

    def run(self) -> None:
        try:
            result = self._fn(
                *self._args,
                on_progress=self.signals.progress.emit,
                **self._kwargs,
            )
        except Exception as exc:
            self.signals.failed.emit(str(exc), exc)
        else:
            self.signals.finished.emit(result)
```

The callback handed to core is `self.signals.progress.emit` and nothing more. It runs on the pool
thread; Qt delivers the signal to slots on the GUI thread through a queued connection. **No code
on a worker thread ever touches a widget.** A controller that reaches for `self.view` inside a
callback is a crash waiting for a slow machine.

## 6. Threading model

| Concern | Mechanism | Notes |
|---|---|---|
| Long-running core calls (inventory, preflight, apply) | `QThreadPool.globalInstance()` + `CoreTask` | One deploy at a time; the controller refuses to start a second while one is live |
| Progress from core | Injected callback → `Signal.emit` → queued connection | Slots run on the GUI thread |
| Local subprocesses (`npm`/`pnpm build`, `robocopy`, `tar`) | `QProcess` | Asynchronous on the GUI thread; `readyReadStandardOutput` streams into the event loop with no thread at all |
| Cancellation | Cooperative `CancelToken` passed into core | Checked between plan steps and at upload chunk boundaries. Qt cannot kill a thread, and killing one mid-mutation would be the worst possible outcome anyway |
| Widget access | GUI thread only, always | Enforced by convention and by keeping worker bodies free of view references |

`QProcess` deserves its place: local build commands are chatty and long, and running them through
`QProcess` gives incremental stdout in the UI without a thread, without a pipe-reader loop, and
with a `finished(exitCode, exitStatus)` signal that is already on the right thread. It must be
created and used from the GUI thread.

### Why not asyncio

`PySide6.QtAsyncio` implements only part of the asyncio event-loop API, and the missing part is
exactly the part a remoting tool needs: socket operations and DNS resolution. Without
`loop.sock_*` and a working `getaddrinfo` path, neither paramiko nor pypsrp can run on it. Running
a real asyncio loop alongside Qt's loop means putting it on its own thread, which reintroduces the
thread you were trying to avoid and adds a second scheduler to reason about.

`QThreadPool` costs one small class and gives correct cross-thread delivery for free. There is no
third option worth the complexity.

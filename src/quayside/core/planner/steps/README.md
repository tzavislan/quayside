# `core/planner/steps/` — the actions a deployment is made of

Fifteen classes across four families. Each one runs, undoes and checks a single change to a server
that is already hosting other people's production sites.

TAGS: step, execution, rollback, verification, ordering, iis, junction, package-map
LINKS:
- [base.py](base.py) — the `Step` contract, `StepContext`, and the shared command helpers
- [../README.md](../README.md) — why description and behaviour are two different objects
- [../../safety/banned.py](../../safety/banned.py) — the lint every command here has to survive
- [../../simulator/README.md](../../simulator/README.md) — the modelled server these are tested against
- [../../../../../docs/hosting-httpplatform.md](../../../../../docs/hosting-httpplatform.md) — the hosting pattern these steps produce
- [../../../../../docs/safety-model.md](../../../../../docs/safety-model.md) — why a pool recycle is allowed and a service restart is not

---

## What lives here

| File | Steps |
| --- | --- |
| [`base.py`](base.py) | `Step`, `StepContext`, `run_iis_batch`, `safe_argument`, and the pinned tool paths |
| [`prereq.py`](prereq.py) | `EnsureHttpPlatformHandlerStep`, `EnsureNodeRuntimeStep` |
| [`transfer.py`](transfer.py) | `PrepareDeployRootStep`, `UploadReleaseArchiveStep`, `ExtractReleaseStep` |
| [`iis.py`](iis.py) | `BackupServerConfigStep`, `CreateAppPoolStep`, `CreateSiteStep`, `ConfigureBindingsStep`, `WriteWebConfigStep`, `StartSiteStep` |
| [`swap.py`](swap.py) | `SwapCurrentJunctionStep`, `RecycleAppPoolStep`, `WarmUpStep`, `PruneReleasesStep` |

## The order, and why it is that order

```
prereq.module.httpplatformhandler   server-global, gated, skipped when already registered
prereq.node.<version>              gated, side-by-side, skipped when already installed
iis.backup                         before ANY IIS mutation — it is the before-picture
transfer.layout                    deploy root, releases\, shared\, logs\
transfer.upload                    archive to staging, digest compared on the far side
transfer.extract                   tar -xf into releases\<id>, beside the running release
iis.webconfig                      into releases\<id>, so it travels with the release
swap.junction                      THE CUTOVER — current -> releases\<id>
iis.apppool                        No Managed Code, AlwaysRunning, no idle timeout
iis.site                           physicalPath is the junction, never a release directory
iis.bindings                       adds anything the site is missing; a no-op on a first deploy
iis.start                          where a collision with a stopped site finally surfaces
swap.recycle                       our own pool, and only ours
swap.warm                          poll until something below 500 comes back
swap.prune                         releases beyond the retention window
```

Four of those positions are load-bearing:

- **The backup is first.** Everything after it can change `applicationHost.config`, and the
  deployment that needs the snapshot is the one nobody expected to go wrong.
- **The `web.config` goes into the release, before the cutover.** The site points at the junction,
  so a config written into the release travels with it — and the version serving traffic a second
  ago keeps its own, which is what makes a rollback a pointer change rather than a re-render.
- **The pool exists before the site names it.** IIS refuses to create a site in a pool that is not
  there, and the simulator refuses the same way.
- **The prune is last.** It runs only after something answered, so the release it is allowed to
  delete is never the one that just failed to start.

On a redeployment most of this collapses. The prerequisites, the layout, the pool, the site and
the bindings all find their work already done and return `SKIPPED`; what actually runs is the
upload, the expansion, the config, the cutover, the recycle, the warm-up and the prune.

## Rollback, stated rather than implied

Every step implements `rollback()`. Five of them have nothing to undo, and each says which of the
two reasons applies:

| Step | Why there is nothing to undo |
| --- | --- |
| `EnsureHttpPlatformHandlerStep` | Removing a server-wide module recycles every pool again, and other sites may already rely on it |
| `BackupServerConfigStep` | The backup is the only before-picture of the server's configuration |
| `RecycleAppPoolStep` | The worker process that was replaced no longer exists |
| `WarmUpStep` | It only issued HTTP requests |
| `PruneReleasesStep` | A deleted release cannot be reconstructed from the server |

Several others undo conditionally, and the condition is always the same shape: **only what this
run created.** A pool that already existed is not deleted, a site that was already running is not
stopped, a binding that was already on the site is not removed, a Node runtime another deployment
may be using is not deleted, and a deploy root holding earlier releases and `shared\` state is left
where it is. Unwinding our own failure must never take somebody else's working site off the air.

## Commands, and the two nets under them

`safe_argument()` is the first net. Every value that came from a human — a site name, a pool name,
a deploy root — passes through it before it reaches a command line, and any character PowerShell
treats as syntax is a refusal rather than an escaping problem. `safe_address()` is its sibling for
the one field where `*` is legitimate.

`core/safety/banned.py` is the second, and it is the enforcement point. The executor lints what a
step produced rather than trusting the step to have behaved, which is why **nothing in this
package calls the lint**. What these modules do instead is make the safe spelling the convenient
one:

- `appcmd` is reached through `%windir%\system32\inetsrv\appcmd.exe`, never through `PATH`.
- `tar.exe` and `msiexec.exe` are absolute paths, overridable per step because the collector
  reports where they actually are.
- Node is invoked only by the absolute path of a tool-owned side-by-side install. `nvm use` is
  banned and nothing here touches `PATH`.
- The only service control anywhere in the package is `appcmd recycle apppool` aimed at the pool
  this deployment owns.
- HTTPS bindings are SNI with a host header. Certificates are named by thumbprint in the site's own
  configuration; `netsh http add sslcert` writes the machine-wide table and is never issued.
- `applicationHost.config` is changed through `appcmd`, which validates against the schema and
  keeps IIS's own configuration history.

## Grouped IIS edits, and the retry

Configuration edits go through `run_iis_batch`, which wraps them in
`Start-IISCommitDelay` / `Stop-IISCommitDelay` and re-issues the whole batch when the write fails
because IIS configuration is locked. Two administrators editing at once is ordinary on a shared
box — the IIS console holds the lock while a dialog is open — and a deployment that failed on that
would be failing on someone else's mouse.

The window is not a transaction. `appcmd` commits on each invocation and does not join it, so a
re-issued batch runs its statements a second time. **Every statement inside a batch has to be safe
to run twice**, which is why each creation step probes for its object before creating it.

## Testing against the simulator

`core/simulator/` models a real Windows server, and these steps are developed against it. Seven
commands they issue are outside the simulator's built-in vocabulary, and a test that drives them
registers a handler for each with `SimulatedTransport.register()` — the sanctioned extension point,
because a simulator that answered an unrecognised command with success would make every green test
meaningless:

| Command | What a handler has to model |
| --- | --- |
| `Start-IISCommitDelay` / `Stop-IISCommitDelay` | Nothing — the window itself has no observable state |
| `Get-FileHash` | The SHA-256 of the bytes at that path in the virtual filesystem |
| `Get-Item ... .Target` | The target a junction resolves to |
| `[System.IO.Directory]::Delete` | Removing a junction **without** following it to its target |
| `Invoke-WebRequest` | A status code derived from whether the site is started |
| `appcmd add backup` | Creating the backup directory under `inetsrv\backup` |
| `appcmd recycle apppool` | A recycle of a pool the model already has |

`tests/unit/test_steps.py` registers all of them in `teach()`; anything else driving these steps
against the simulator needs the same set.

Two of those rows are worth knowing about before writing another test against these steps.

`Test-Path` is issued **positionally** — `Test-Path "C:\path"`, never `-Path "C:\path"` — because
the simulator's parameter reader finds the `-Path` inside the cmdlet's own name first and would
read the path as the literal string `-Path`. The positional form is what the cmdlet's help shows
anyway, so nothing is given up.

The simulator resolves junctions on every path operation and offers no link-only delete, which is
why `[System.IO.Directory]::Delete` is a registration rather than a built-in. On a real server that
call is the point: it removes the reparse point without following it, where `Remove-Item -Recurse`
would walk into the target and delete the release on the other end.

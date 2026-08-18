# The safety model

The reason this project exists. Everything else — the transports, the parser, the GUI — is
plumbing in service of one claim: **quayside can add a site to a server full of other people's
production sites without disturbing any of them, and it can prove that before it acts.**

TAGS: safety, threat-model, preflight, checks, banned-operations, ownership, gates, journal, rollback
LINKS:
- [../CODING_RULES.md](../CODING_RULES.md) — rules 6 and 7 are the enforced core of this document
- [architecture.md](architecture.md) — where preflight, the planner, and the executor sit
- [hosting-httpplatform.md](hosting-httpplatform.md) — why the deploy target avoids server-global settings
- [server-prep.md](server-prep.md) — the elevation and transport prerequisites several checks verify

---

## 1. Threat model

The asset under protection is **not** the site being deployed. It is everything already running on
the box.

A typical target: a Windows Server VPS carrying an ASP.NET application that takes payments, a
WordPress instance behind a rewrite rule, an ARR reverse proxy pointed at a service on a loopback
port, four certificates bound in HTTP.sys, two sites that were stopped in 2022 but never deleted,
and a `netsh http show urlacl` table nobody has read since it was written. The person deploying
has admin rights and good intentions and does not hold that inventory in their head.

The adversary is not a hacker. It is **ordinary, well-intentioned action under incomplete
information.** The failure modes that matter share a shape: they are *server-global*, they are
*silent*, and they hurt something the operator was not thinking about.

| Hazard | Why it is dangerous |
|---|---|
| Server-global switches | ARR's "Enable proxy" is one checkbox that activates every dormant absolute-URL rewrite rule on every site. Its timeout, buffering, and host-header settings are shared by all proxied sites. |
| Server-global restarts | `iisreset` and `Restart-Service W3SVC` take down every site on the machine to fix one. |
| TLS hijack by omission | A 443 binding without SNI (`sslFlags=0`) claims the `0.0.0.0:443` HTTP.sys certificate binding for the whole machine. |
| Invisible port ownership | A stopped site still owns its port and reclaims it on start. HTTP.sys appears as PID 4, so `netstat` cannot attribute it. Hyper-V silently reserves ranges. |
| Global runtime swaps | `nvm use` changes the Node symlink for every service on the box. A bare `node.exe` on `PATH` does the same thing more slowly. |
| Partial failure | A deploy that dies halfway leaves a site created, a pool created, a binding claimed, and nothing serving. |

Out of scope, stated plainly: quayside does not defend against a malicious operator, a compromised
workstation, or a hostile server. It assumes the credentials you give it are yours and the server
is telling the truth. It defends against mistakes, not attackers.

## 2. Plan → approve → apply

The pipeline exists so that the moment of danger — the first mutation — happens as late as
possible, after everything knowable has been checked and a human has read the consequences.

```
inventory (read-only)  ──►  preflight (18 checks)  ──►  plan (pure)  ──►  approve  ──►  apply
        │                          │                        │              │            │
   cannot mutate            any FAIL stops           no transport      typed        journal
   (meta-test enforced)        the pipeline           handle at all   confirmation  written first
```

Three structural properties, each chosen so the guarantee comes from the shape of the code rather
than from care:

**Inventory cannot mutate.** `scripts/inventory.ps1` runs against a live production server. A meta
test scans it for mutating verbs — `Set-`, `New-`, `Remove-`, `Start-`, `Stop-`, `Restart-`,
`Add-`, `Install-`, `appcmd add|set|delete`, `netsh http add|delete|update` — and fails the build
if one appears. The script's harmlessness is a build-time property, not a review outcome.

**The planner has no I/O.** `build_plan(spec, snapshot)` receives a validated request and an
immutable snapshot and returns a `DeploymentPlan`. It holds no transport. It could not contact the
server if it tried. The worst a planning bug can produce is a bad plan that a human declines. When
planning appears to need one more fact about the server, the fix is a new snapshot field or a new
preflight check — never a call from inside the planner.

**Every step is reversible by construction.** Each step implements `execute()`, `rollback()`, and
`verify()`. `tests/meta/test_step_contract.py` fails the build on any step missing one. A step
whose rollback genuinely has nothing to undo implements `rollback()` anyway and documents why.

**Approval is bound to one specific plan.** `DeploymentPlan` carries a `content_hash` over its
ordered steps. The operator approves what they read; the executor recomputes the hash before it
runs and refuses a mismatch. A plan that was rebuilt — because the spec changed, or because the
snapshot went stale and preflight ran again — is a different plan, and it needs its own approval.
Consent does not carry forward.

## 3. The 18 preflight checks

Each check returns **PASS** (safe to proceed), **WARN** (proceed, but the operator must see this),
or **FAIL** (stop — no plan is produced). A single FAIL anywhere ends the pipeline; there is no
override flag, and adding one would be a defect.

Each check lives in its own module under `src/quayside/core/safety/checks/` and is a pure function
of the snapshot plus the spec, which is why the entire suite runs against the simulator.

### Environment and transport

| Check | What it inspects | WARN | FAIL |
|---|---|---|---|
| `elevation` | The remote session token: Administrators membership and integrity level | — | Token is not elevated. Every IIS configuration write needs this, and discovering it mid-apply is the worst time. |
| `ps-edition` | `$PSVersionTable.PSEdition` and `PSVersion` on the far end | Version is 5.0 rather than 5.1 | Edition is `Core`, or major version is not 5. Under PowerShell 7 the `WebAdministration` and `IISAdministration` modules load through the `WinPSCompatSession` shim and hand back deserialized objects with a broken `IIS:` drive. |
| `iis-present` | The reported IIS version and the global-module registrations, both of which come from `applicationHost.config` | — | IIS is not installed: no version and no global modules. `applicationHost.config` is what the collector reads, and it cannot be read at all when the role is absent |
| `transport-health` | A round trip: a nonce echoed back, a command with a known non-zero exit, and a non-ASCII string through the UTF-8 preamble | Round-trip latency above the interactive threshold | The non-zero exit code does not come back non-zero. This is the PTY trap — Windows OpenSSH plus paramiko reports status `0` for everything when a PTY is allocated, so failures would masquerade as successes for the entire deploy. |
| `tar-present` | `%windir%\system32\tar.exe` | Absent — the deploy falls back to `Expand-Archive`, which is dramatically slower on a standalone `node_modules` tree | — |

`iis-present` has no WARN, and that is a deliberate narrowing rather than a gap. It used to be
specified as warning when the W3SVC service exists but is stopped — a real and useful thing to
say, since quayside will not start a server-global service on your behalf. The collector reads IIS
from `applicationHost.config` rather than from the service control manager, so no service state
reaches `SystemInfo` and the check cannot tell a stopped W3SVC from a running one. Rather than
document a verdict the code cannot produce, the specification is the smaller true one. If the run
state is wanted later, it needs collecting first — the check cannot be written against data that
is not there.

### Platform capability

| Check | What it inspects | WARN | FAIL |
|---|---|---|---|
| `module-httpplatform` | Global modules for `httpPlatformHandler`, and the version resource of the DLL its registration points at | Present but older than 1.2, which lacks `<environmentVariables>` support and forces port injection through `arguments` alone | Absent, and the gated MSI installation was declined. Installing it restarts IIS, so it is never automatic. |
| `node-runtime` | The tool-owned Node directory, its version, and the project's `engines` / `.nvmrc` | A system-wide or nvm-managed Node is on `PATH` and could shadow the pinned interpreter; or a minor-version drift | No tool-owned Node at the pinned absolute path, or a major-version mismatch with what the project requires |

`applicationHost.config` records a global module's name and image path and no version at all, so
the handler's version is read from the DLL's own version resource by the collector and carried on
`GlobalModule.version`. It is empty whenever that file could not be read, and an empty version
**skips** the 1.2 comparison rather than being treated as a low number: "could not determine" and
"too old" must not produce the same verdict, or the warning becomes permanent noise on servers
where the only real problem is a file permission.

### Collision

| Check | What it inspects | WARN | FAIL |
|---|---|---|---|
| `site-name-collision` | The proposed IIS site name against every existing site, **including stopped ones** | A name differing only by case or trailing whitespace exists — likely a human error about to become two sites | The name exists and is **not** in the ownership registry. If it exists and is tool-owned, this is a PASS and the plan updates in place. |
| `binding-uniqueness` | The exact `IP:port:hostHeader` triple against all bindings on all sites, including stopped ones | A wildcard binding such as `*:80:` exists on another site and may shadow or be shadowed by ours | The exact triple is already bound elsewhere |
| `port-conflict-union` | The union of four sources — see below | Only a stale `netsh http show urlacl` reservation claims the port, with no live listener and no IIS binding | A live listener, an IIS binding (including a stopped site's), an HTTP.sys URL group, or a Hyper-V excluded TCP range covers the port |
| `sni-only` | `sslFlags` on every planned 443 binding, and the existing `0.0.0.0:443` HTTP.sys certificate binding | Someone else's IP-based 443 binding already exists on the box and constrains which hostnames can be added | A planned 443 binding has `sslFlags=0`, or the plan would modify the `0.0.0.0:443` binding. Either takes over TLS for every site on the machine. |
| `cert-available` | The certificate store for a subject/SAN match with a private key and a valid date range, plus `netsh http show sslcert` for an existing `hostnameport` binding | Expires within 30 days, or the certificate is outside `LocalMachine\My` | No matching certificate, no private key, or already expired |
| `physical-path-overlap` | The target physical path against every other site root, application path, and virtual directory | The target is a *sibling* under a shared parent such as `C:\inetpub\wwwroot` — legal, but a deletion typo becomes expensive | The target equals, contains, or is contained by another site's path. Nested roots mean one site can serve another site's source, and a cleanup step can delete it. |

`port-conflict-union` deserves the detail, because no single source is sufficient:

1. **IIS bindings, including stopped sites** — a stopped site reclaims its port the instant someone
   starts it, so "not currently listening" is not "free".
2. **`netsh http show servicestate`** — HTTP.sys URL groups and their owning PIDs. HTTP.sys shows up
   as PID 4 in `netstat`, so a port it holds cannot be attributed there at all.
3. **`netsh http show urlacl`** — reservations, which are frequently stale. Reported *distinctly*
   from live conflicts: a stale reservation is a WARN, not a FAIL, because treating it as fatal
   would block deploys on years-old debris.
4. **`Get-NetTCPConnection -State Listen`** joined to `Get-CimInstance Win32_Process` — gives the
   owning command line, which is what makes a conflict report actionable instead of a bare PID.

Plus `netsh int ipv4 show excludedportrange protocol=tcp` for Hyper-V's silent reservations, which
cause binds to fail with an access error and no useful message.

**`arr-dormant-rules` has no FAIL, and that is a reconciliation.** This document previously claimed
one — a plan that enables the proxy without the `ARR_PROXY_ENABLE` gate — and a preflight check
cannot produce it. Preflight is a pure function of a spec and a snapshot and runs *before* the
planner, so there is no plan in scope for it to inspect; the verdict could have been written and
never reached. The tripwire it was meant to be already exists one layer down and closer to the
thing it guards: `build_plan` in `core/planner/builder.py` raises `PlanError` for any step
requesting `GateId.ARR_PROXY_ENABLE`, so a regression that emitted such a step would fail to
produce a plan at all rather than producing one that then had to be caught. That is strictly
earlier and stricter than a FAIL here. `tests/unit/test_checks_currency.py` pins the reconciliation
by asserting the check never returns FAIL in any ARR state.

**The change token is not a file modification time.** An earlier version of this document defined
it as `applicationHost.config`'s mtime plus a hash of the site set. The mtime half is deliberately
gone: IIS rewrites that file on any `appcmd set`, including one writing back the value already
there, and configuration-history rotation touches it as well, so an mtime comparison reports change
on writes that changed nothing observable. `InventorySnapshot.change_token` is a SHA-256 over the
configuration a plan actually depends on — every site with its id, run state, pool and physical
paths; every binding with its `IP:port:hostHeader`, `sslFlags` and certificate thumbprint; every
application pool with its state and managed runtime; every registered global module; and ARR's
installed and proxy-enabled flags — sorted before hashing so collection order cannot masquerade as
change. Run state is in the hash on purpose: somebody starting a stopped site turns a reserved port
into a live conflict without editing a single line of configuration.

The comparison fires only when the caller supplies the plan-time token as
`CheckContext.plan_change_token`. On the first preflight pass no plan exists yet, so there is
nothing that could have changed since, and the check reports age alone.

### Capacity, coexistence, payload, currency

| Check | What it inspects | WARN | FAIL |
|---|---|---|---|
| `disk-space` | Free bytes on the target volume against the payload size, accounting for the archive, the extracted tree, and the retained previous release | Free space below payload × 4, or below 10% of the volume | Free space below payload × 2 plus 1 GiB headroom |
| `arr-dormant-rules` | Whether ARR is installed, whether `proxy enabled` is true, and every rewrite rule on every site whose action is an absolute URL | ARR is installed and dormant absolute-URL rules exist — each is listed with its owning site, because these are what a proxy toggle would wake up | — (see below). ARR absent is a PASS, detected by `appcmd list config -section:system.webServer/proxy` returning `Unknown config section` — that error **is** the absence signal, not a crash. |
| `standalone-build` | The local build output for `.next/standalone/server.js`, `.next/static`, `public`, and `output: "standalone"` in `next.config.*` | Build output is older than the newest source file — you are about to deploy a stale build | Any required path missing. A default Next build never emits `server.js`, so deploying one produces a site that cannot start. |
| `snapshot-freshness` | Snapshot age against threshold, and the server change token (`InventorySnapshot.change_token`) against the token recorded when the plan was built | Snapshot older than 15 minutes with a matching token, or with no earlier token to compare against | The token differs. The server changed under the plan; the plan describes a world that no longer exists and is discarded rather than applied. |
| `ownership-drift` | Every ownership-registry entry against live server state: bindings, physical path, app pool assignment, and run state | Drift on a tool-owned object this plan does not touch — surfaced so the operator knows someone edited it by hand | Drift on an object this plan will mutate. Rollback records assume a known prior state; if that assumption is already false, the unwind would restore the wrong thing. |

## 4. The banned-operation lint

`core/safety/banned.py` inspects every command string before it reaches a transport. This is a
**code path**, not a policy document: a banned command cannot be sent, and there is no `force`
parameter to add.

| Banned | Rationale |
|---|---|
| `iisreset`, `Restart-Service W3SVC`, `Stop-Service WAS` | Takes down every site on the machine. There is no configuration change quayside makes that requires it — HttpPlatformHandler settings live in the site's own `web.config` and are picked up on the next app-pool recycle, which is scoped to our pool alone. |
| Mutating an IIS site or app pool not in the ownership registry | We cannot know what depends on someone else's site, and the operator who set it up is not in the room. Adoption exists and is explicit; accidental adoption does not. |
| Writing `applicationHost.config` directly | Bypasses IIS schema validation and the configuration history that `%windir%\system32\inetsrv\config\history` maintains. A malformed direct write can take the whole web server offline, and it is the one file where a syntax error is catastrophic rather than local. Go through `appcmd` or the IIS modules. |
| A non-SNI binding on port 443, or touching the `0.0.0.0:443` HTTP.sys certificate binding | `sslFlags=0` claims the machine-wide TLS endpoint. Every other HTTPS site on the box would then be served our certificate, producing name-mismatch errors across sites that were working a minute ago. |
| `nvm use` | Swaps the global Node symlink for every service on the machine, including ones started years ago by someone else. quayside pins an absolute interpreter path in `web.config` instead, so our site's runtime is unaffected by anything anyone does to `PATH`. |
| A bare `node.exe` with no absolute path | Resolves through `PATH`, which means our app's runtime version changes whenever anything else on the box changes `PATH`. Silent, delayed, and hard to attribute. |

`tests/unit/test_banned.py` covers the lint, including the obfuscation attempts worth caring
about: casing, quoting, `&` and `;` chaining, and the aliases (`Restart-Service w3svc`, `sc stop`).

Adjacent rules that are enforced elsewhere, for completeness:

| Rule | Enforced by |
|---|---|
| No mutating verbs anywhere in `inventory.ps1` | `tests/meta/test_inventory_readonly.py` |
| Every step defines `execute` / `rollback` / `verify` | `tests/meta/test_step_contract.py` |
| `core/` never imports Qt, controllers, or ui | `tests/meta/test_layering.py` |
| Never `pwsh`; always `powershell.exe` | `core/transport/encoded.py` builds the invocation; nothing else may |
| Never allocate a PTY | `core/transport/ssh_paramiko.py`; asserted by `transport-health` at runtime |
| Never `next start`; always `node server.js` | `core/webconfig/` generation plus the `standalone-build` check |

## 5. The ownership registry

The registry answers one question before every mutation: **did we create this?**

It lives on the server at `C:\ProgramData\quayside\ownership.json` — deliberately on the server
rather than only on the operator's workstation, so that a rebuilt laptop, a second operator, or
anyone administering the box later can see what this tool created and what it did not. A local
mirror at `%LOCALAPPDATA%\quayside\ownership\<host>.json` allows offline plan review.

Each `DeploymentRecord` (`core/models/deployment.py`) carries:

| Field | Purpose |
|---|---|
| `server_profile_id` | Which target this record belongs to |
| `site_name`, `app_pool_name` | The IIS objects claimed. `owns_site()` and `owns_app_pool()` are what every mutating step asks before it acts |
| `deploy_root` | The directory tree quayside created and may write inside — and, by omission, everywhere it may not |
| `releases`, `current_release_id` | The retained release history and which one is live. Rollback is a repoint to a previous entry, so this list *is* the rollback capability |
| `health` | Last known `HealthState` of the deployed site |
| `created_at`, `updated_at`, `tool_version` | Provenance: when this was claimed and by which version of the tool |

Rules:

- Every mutating step consults the record — `owns_site()`, `owns_app_pool()`, or a path check
  against `deploy_root` — before touching anything. There is no code path from a plan step to a
  mutation that skips it.
- **Adoption is explicit.** Bringing an existing site under management requires the
  `EXISTING_SITE_ADOPTION` gate and is journaled. There is no implicit adoption, no "adopt if it
  looks like ours", and no heuristic matching on naming convention.
- Removing an object removes its claim in the same journaled transaction, so the registry does not
  accumulate ghosts.
- Drift — live state that no longer matches the record — is surfaced by the `ownership-drift` check
  rather than silently corrected. Someone edited our site by hand; that is information, not an error
  to paper over.

## 6. Gates and typed confirmation

Some actions are legitimate but consequential. Those are **gates**: the plan carries them, the UI
renders them distinctly, and the operator must type an exact string to proceed. Not "yes", not a
checkbox — the object's own name, so that muscle memory cannot carry someone through.

The gates are a closed set, defined as `GateId` in `core/models/plan.py`:

| `GateId` | Trips on | Why it is gated |
|---|---|---|
| `MAINTENANCE_WINDOW_MODULE_INSTALL` | Installing the HttpPlatformHandler MSI | Registers a global IIS module and **restarts IIS** — every site on the machine drops connections |
| `NODE_RUNTIME_INSTALL` | Installing the side-by-side Node runtime | Writes a new interpreter to the machine. Scoped and tool-owned, but still an installation the operator should know about |
| `SUPERVISED_CONFIG_RESTORE` | Restoring IIS configuration from a captured backup | Rewrites configuration wholesale, which can undo changes someone else made in the interim |
| `ARR_PROXY_ENABLE` | Enabling ARR's server-wide proxy | Activates **every** dormant absolute-URL rewrite rule on **every** site. The gate enumerates each rule it would wake and which site owns it |
| `EXISTING_SITE_ADOPTION` | Bringing a pre-existing site into the ownership registry | Everything downstream trusts the registry; adoption is the one place that trust is created |
| `SHARED_APP_POOL_CHANGE` | Modifying an app pool that more than one site uses | The blast radius is every site in that pool, not just ours |

Separately from gates, **every `PlanStep` carries a `RiskLevel`** — `SITE_LOCAL` or
`SERVER_GLOBAL` — and a `reversible` flag. The plan view sorts and marks on both, so "this step
reaches beyond my site" and "this step cannot be undone" are visible before approval rather than
discovered during apply.

Every gate dialog states, before the input box: what will change, what its scope is (this site, or
the whole server), and whether it is reversible. The typed string and the timestamp are written to
the journal, so the record of who agreed to what survives the session.

Gates are computed by the planner and travel with the plan. A step cannot request confirmation at
apply time — by then the operator has already approved, and a surprise prompt mid-apply is exactly
the moment when people click through.

## 7. The journal and rollback

The journal is an append-only JSONL file at
`%LOCALAPPDATA%\quayside\journals\<host>\<deployment-id>.jsonl`.

The essential discipline is **write-ahead**: the record describing a mutation is written and
flushed to disk *before* the mutation is attempted. If the process is killed between the write and
the mutation, the worst case is an attempted rollback of something that never happened — which
every step's `rollback()` handles idempotently. The reverse ordering would produce the genuinely
bad case: a mutation nobody knows about.

| Record | Contents |
|---|---|
| `plan_approved` | The full plan, the spec, the snapshot freshness token, and every gate confirmation typed |
| `step_started` | Step id, ordinal, and **the inverse payload** — everything `rollback()` will need |
| `step_succeeded` | The evidence `verify()` returned |
| `step_failed` | The error, and whether the step's mutation is believed to have partially landed |
| `rollback_started` / `step_rolled_back` / `rollback_failed` | The unwind, step by step |
| `deployment_finished` | Terminal state: `succeeded`, `rolled_back`, or `partially_rolled_back` |

The inverse payload is on the record, not merely in the in-memory plan. That is what makes the
journal self-sufficient: a deployment can be unwound by a *different process* — the one you launch
after the machine reboots mid-deploy — with no access to the objects that created it.

**Rollback strategy.** On failure, the executor replays the journal backwards over every
`step_succeeded` record and calls `rollback()`. Steps are designed so the inverse is local and
knowable: created objects are deleted; modified files are restored from content captured in the
journal record before the write; claimed bindings are released.

- A rollback failure does **not** abort the unwind. It is recorded and the remaining steps are
  still attempted, because stopping halfway through an unwind leaves strictly more debris than
  continuing. The result is reported as `partially_rolled_back` with an explicit, ordered list of
  manual remediation.
- Steps that cannot be reversed must declare it. The planner surfaces any such step as a gate, so
  "this one is one-way" is something the operator reads before approving rather than discovers
  afterwards.
- On launch, an unfinished journal is detected and the operator is offered the unwind. It is
  offered, never performed automatically — the server may have been fixed by hand in the meantime,
  and an automatic unwind would undo that repair.

## 8. What this tool will never do

An explicit list, because a safety model that only describes what a tool *does* leaves the
interesting question unanswered.

quayside will never:

- **Restart IIS, W3SVC, or WAS.** Not to apply a change, not to recover from an error, not on
  request. Recycling is scoped to our own application pool.
- **Enable ARR's proxy as part of deploying a site**, or create, edit, or delete a rewrite rule on
  any site it does not own. The `ARR_PROXY_ENABLE` gate exists so that if the operation is ever
  requested deliberately, it must first enumerate every dormant rule it would activate and the site
  each one belongs to — never as a silent prerequisite of something else.
- **Modify or delete any site, application pool, directory, binding, or certificate binding it did
  not create** and you did not explicitly adopt through a typed confirmation.
- **Create a non-SNI binding on port 443**, or touch the `0.0.0.0:443` HTTP.sys certificate
  binding.
- **Write `applicationHost.config` directly.**
- **Change the machine's global Node.** No `nvm use`, no `PATH` edits, no machine-level environment
  variables. Our interpreter is installed side by side and referenced by absolute path.
- **Install anything without a gated, typed confirmation** naming what is being installed and that
  it restarts IIS.
- **Change security settings on your behalf** — no file ACLs outside its own directories, no
  `LocalAccountTokenFilterPolicy`, no enabling CredSSP, no firewall profile changes, no
  machine-wide execution policy. Where one of these is genuinely required, quayside tells you the
  exact command and you run it yourself.
- **Store an SSH private key.** Passwords go to Windows Credential Manager, which caps blobs near
  1280 characters; keys are referenced by filesystem path and read at connect time.
- **Send your inventory anywhere.** There is no telemetry, no update check, no remote endpoint.
  Snapshots contain hostnames, certificate subjects, and file paths, and they stay on your machine.
- **Mutate anything during inventory or preflight.** Both phases are read-only, and the inventory
  script's harmlessness is verified by a test rather than asserted by a comment.
- **Proceed past a FAIL.** There is no override flag and no expert mode.
- **Apply a plan built from a stale snapshot.** If the server changed since the snapshot was taken,
  the plan is discarded and re-derived.

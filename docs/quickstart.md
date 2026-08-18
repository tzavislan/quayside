# Quickstart: from a clean checkout to a reviewed plan

For an operator who has never seen this tool and is about to point it at a Windows Server box
with other people's production sites on it.

The order below is the order to do things in. It ends at a **reviewed plan**, deliberately —
everything up to that point is read-only, and nothing on your server has changed. Applying the
plan is one button past the end of this document, and by then you will have read exactly what it
does.

TAGS: documentation, runbook, server-prep, preflight, plan, dry-run, rollback, httpplatform
LINKS:
- [server-prep.md](server-prep.md) — the server-side prerequisites step 2 summarises, in full detail
- [safety-model.md](safety-model.md) — what each of the 18 checks inspects, and why FAIL has no override
- [hosting-httpplatform.md](hosting-httpplatform.md) — why HttpPlatformHandler is the hosting model step 5 depends on
- [inventory-schema.md](inventory-schema.md) — the JSON the collector in step 3 emits, field by field
- [../scripts/README.md](../scripts/README.md) — how to run the collector by hand and what its exit codes mean
- [images/](images/) — the screenshots referenced throughout

---

## What is verified, and what is not

Read this before you decide how much to trust anything below.

| | Status |
|---|---|
| The read-only collector (`scripts/inventory.ps1`) | **Run against a real production Windows Server 2025 host** carrying nine live sites. `tests/fixtures/inventory/crowded_server.json` is a sanitized capture of that run, and most of the test suite reads it. |
| Preflight, planning, apply, the journal, and rollback | **Exercised against the simulator only.** `core/simulator/` models IIS, HTTP.sys, the socket table, the Node installation set and a virtual filesystem, and the whole engine runs end to end against it — but no apply from this build has touched a real server. |
| The two real transports (SSH via paramiko, WinRM via pypsrp) | Unit-tested. Not yet exercised against the box you are about to point this at. |

So: the *observation* half has met reality; the *mutation* half has not. That asymmetry is the
reason this document stops at a plan.

---

## 1. Start here: run the whole tool against a modelled server

**Do this first.** It needs no server, no credentials, and no network, and it cannot reach
anything. You get the entire interface — connect, inventory, preflight, plan, apply, rollback —
against a model of a nine-site Windows box.

Requirements: Windows 10/11 or Windows Server, **64-bit** Python 3.10+, and
[uv](https://docs.astral.sh/uv/). The 64-bit part is not a preference: a 32-bit process is subject
to WOW64 redirection, cannot see `%windir%\System32\inetsrv`, and will tell you `appcmd.exe` does
not exist on a machine where it plainly does.

```powershell
git clone https://github.com/thomaszavislan/quayside.git
cd quayside
uv sync --extra dev
uv run quayside --simulated
```

![The application shell, on the Connections page with the simulated estate selected](images/shell.png)

The default estate is `crowded`, and it is deliberately nasty, because it is a sanitized copy of a
real one: nine sites, two of which both bind `*:80:api.alpha-example.com` with one of them
**Stopped**, six ARR-proxied onto loopback ports 3000, 3001, 5000, 5050, 5100 and 41236, one site
whose run state comes back `Unknown`, and no `httpPlatformHandler` registered at all.

```powershell
uv run quayside --list-scenarios      # crowded, empty, ready — and one line each on why
uv run quayside --simulated --scenario ready    # the happy path: handler present, Node pinned
```

Spend twenty minutes here before you go near a real box. Walk the wizard to the end, let the apply
fail, press **Roll back**, and read the journal it wrote. Everything you learn transfers, because
the simulated transport implements the same contract as the SSH and WinRM ones — the engine cannot
tell which it is talking to.

Run the tests too, if you want the mechanical version of the same reassurance:

```powershell
uv run pytest                  # everything
uv run pytest tests/meta       # just the convention and safety-rule enforcement — the fastest signal
```

## 2. Prepare the server

Full detail is in **[server-prep.md](server-prep.md)**; this is the short version and the traps.

**A transport.** Either OpenSSH Server (the default, port 22) or a WinRM **HTTPS** listener on
5986. Not WinRM over HTTP, and not CredSSP — quayside will not use CredSSP and you should not
enable it, because it delegates reusable credentials to the server and is a permanent change to
the machine's security posture for the sake of one deployment.

**The `administrators_authorized_keys` trap.** For any account in the local Administrators group,
Windows OpenSSH reads `C:\ProgramData\ssh\administrators_authorized_keys`, **not**
`~\.ssh\authorized_keys`. And it silently ignores that file if any principal other than
`Administrators` and `SYSTEM` can read it:

```powershell
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r `
  /grant "Administrators:F" /grant "SYSTEM:F"
```

Write the file as **UTF-8 with no BOM**. PowerShell 5.1's `>` and `Out-File` default to UTF-16LE,
which sshd cannot parse — and, like the ACL problem, it fails by ignoring the file rather than by
logging anything useful. These two together are the single most common "my key works everywhere
else and nothing appears in the log" failure on Windows.

**Elevation.** The session must hold the Administrators role *in the remote session*, not merely
on the account. Without it `applicationHost.config`, the HTTP.sys tables and the machine
certificate store are all unreadable — and the collector refuses outright rather than returning a
snapshot that would describe an empty server and pass every conflict check.

**Windows PowerShell 5.1, 64-bit.** `powershell.exe`, never `pwsh`. Under PowerShell 7 the
`WebAdministration` and `IISAdministration` modules load through a compatibility shim and hand
back deserialized objects with a broken `IIS:` drive. Nothing raises. The data is quietly wrong,
which is worse than an error, because everything downstream would pass on it. Installing
PowerShell 7 on the server is fine; quayside simply will not use it.

Section 9 of [server-prep.md](server-prep.md) is a ten-row checklist mapping each server-side fact
to the preflight check that will otherwise tell you the same thing later, more expensively. Work
down it before you go on.

## 3. Collect an inventory

You can do this before you let quayside connect at all — which is a reasonable thing to want, and
the reason the collector is a separate, readable file.

`scripts/inventory.ps1` is **strictly read-only**, and that is a build-time property rather than a
promise: `tests/meta/test_inventory_readonly.py` scans it for every mutating verb (`Set-`, `New-`,
`Remove-`, `Start-`, `Stop-`, `Restart-`, `Add-`, `Install-`, `appcmd add|set|delete`,
`netsh http add|delete|update`) and fails the build if one appears.

**From your machine, over SSH:**

```powershell
.\scripts\fetch-inventory.ps1 -Server your.server.com -User Administrator `
  -KeyFile ~\.ssh\id_ed25519 -OutFile .\inventory.json
```

It copies the collector up, runs it, brings the JSON back, and deletes the copy it made. It does
this because the collector is a single file over 70 KB, and pasting that into a console is not
reliable: the Windows console and RDP's clipboard both truncate long pastes by dropping the tail
silently, which yields a script that looks complete and is not.

**Or by hand, on the server**, from an elevated 64-bit Windows PowerShell 5.1 prompt:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\inventory.ps1 -OutFile C:\Temp\inventory.json -Pretty
```

Exit code `0` means collected, `2` means it refused because the session was not elevated.

Read the result. It is the whole basis for every decision the tool makes, and it is legible: nine
sites with their bindings and hosting patterns, the app pools, the certificates, and the four
independent sources of port ownership.

> **Handle it as sensitive.** It contains hostnames, certificate subjects, physical paths and
> process command lines from a production machine. Credential-shaped values are redacted at the
> source — that redaction exists because an early real run printed a database password, a JWT
> signing secret and an OAuth client secret into its own output file — but redaction is a second
> line of defence, not a reason to email the file around. `.gitignore` already excludes
> `inventory-output/` and `*.local.json`.

> **Note.** A hand-collected JSON file is for *your* review. This build's interface has no
> "import a snapshot" control: when you connect it to a server, it runs the collector itself over
> the transport. Reading the JSON by hand tells you what quayside will see; it does not feed it.

## 4. The dry run: connect, inventory, plan — and stop

This is the part worth doing carefully, and it is safe to do on a working day.

**Connections.** Add a target: host, username, transport, port, and either an SSH key path or a
password stored in Windows Credential Manager. Private keys are referenced by path and never
copied into the credential store. Press **Test connection**; it opens a channel and reports five
verdicts — reachable, authenticated, elevated, the PowerShell version and edition on the far end,
and whether `tar.exe` is present. Clear those before going further; each maps to a preflight check
that would otherwise tell you the same thing later.

A sixth question is asked later, during **Run checks**, and it is the one that matters most: the
transport probe echoes a nonce and a non-ASCII string, then runs a command with a known non-zero
exit code to prove the channel can report a failure *as* a failure. Windows OpenSSH plus paramiko
returns exit status `0` for *everything* when a PTY is allocated, so a channel that cannot report
failure would make every failed deploy step look like a success. If the probe cannot be issued at
all, `transport-health` reports "not verified" rather than "verified" — which is why you will see
that particular WARN in `--simulated` mode, where there is no real channel to interrogate.

**Inventory.** Press **Refresh**. This runs the read-only collector and parses the result. Read
the Ports tab in particular:

![The inventory port table: 120 claims across 41 ports, each with its source and owner](images/inventory-ports.png)

The **Source** column is the point. A port can be spoken for by an IIS binding (including a
stopped site's, which reclaims it the moment somebody starts that site), by an HTTP.sys URL group,
by a `netsh http` URL ACL that may be years stale, or by a live TCP listener. None of the four is
sufficient alone, and the remedy differs: a stale reservation is one command to delete, a live
listener means the port belongs to something else and your site needs a different one. Windows'
own Hyper-V excluded ranges are reported on the same line, because a port inside one refuses to
bind with an access error and nothing in any table to point at.

**Deploy, stage 1 — Project.** Browse to your Next.js project, **Inspect project**, then **Build
and package**. This runs on *your* machine and writes to *your* disk. The server is not involved.
The project must be configured with `output: "standalone"`; a default `next build` emits no
`server.js`, and a site deployed from one starts, finds no entry point, and serves nothing with no
error until the first request.

**Deploy, stage 2 — Target.** Site name, application pool, deploy root, host header, ports,
whether the binding is HTTPS (SNI, scoped to the host name — the only kind this tool will create),
the Node version, and how many releases to retain. Press **Use these settings**; it validates the
request and tells you what it understood.

**Deploy, stage 3 — Preflight.** Press **Run checks**. This re-collects the inventory, probes the
channel, and runs eighteen checks against the result. All of it is read-only, and the checks
themselves are pure functions of the snapshot plus your request — they perform no I/O at all,
which is why the whole suite also runs against the simulator.

![Preflight: 15 passed, 2 warnings, 1 failure, each with evidence and remediation](images/preflight.png)

**Deploy, stage 4 — Plan.** Press **Build plan**. The planner takes your request and the snapshot
and returns an ordered list of steps. **It holds no transport handle** — it could not contact the
server if it tried — so the worst a planning bug can produce is a bad plan you decline.

![The plan: 14 steps, the server-global one marked and gated](images/plan.png)

Read every row. **Blast radius** is either `Site-local` or `SERVER-GLOBAL`, and the difference is
the whole point of this tool: a site-local step can only break the site you are deploying, while a
server-global one reaches every business on the machine. Any step carrying a **Gate** needs a
typed confirmation before it can run. Expand a row to see the exact command it would issue.

**Now stop.** Nothing on the server has changed. Inventory read; preflight computed; plan
computed. The first mutation happens on stage 5 and not before, and that is the whole design — the
moment of danger is pushed as late as it can go, after everything knowable has been checked and a
human has read the consequences.

If you go on, each gate asks for a typed string — the name of the object it affects, never "OK",
never a checkbox — so muscle memory cannot carry you through:

![The gate dialog: what changes, its scope, whether it is reversible, and the exact string to type](images/gate-dialog.png)

The plan you approve is bound to its own content hash. If the spec changes, or the snapshot goes
stale and preflight runs again, the rebuilt plan is a *different* plan and needs its own approval.
Consent does not carry forward.

## 5. The one unavoidable server-global act: HttpPlatformHandler

Be clear-eyed about this one, because it is the only thing in the entire pipeline that reaches
past your own site by necessity.

quayside hosts Node behind IIS with **HttpPlatformHandler**, chosen because its whole configuration
lives in the site's own `web.config` — nothing shared, nothing server-global, no ARR proxy switch
to flip. But the module itself is a global IIS module, and **installing it restarts IIS**, which
drops in-flight connections for every site on the machine. All nine of them, not just yours.

Without the module registered, the planner refuses outright rather than improvising:

> This server does not have the httpPlatformHandler IIS module and no installer was supplied, so
> no plan can host a Node site on it. Download the HttpPlatformHandler 1.2 x64 package and pass it
> as the request's `module_package`, or install it during your own maintenance window — the step
> disappears from the plan once the module is registered.

There are two routes, and they differ in who chooses the moment.

**Route A — install it yourself, in a window you pick.** Download the HttpPlatformHandler 1.2 x64
MSI from Microsoft and run it on the server at a time you have chosen and, ideally, told the other
sites' owners about. Re-run **Refresh** and **Run checks**; `module-httpplatform` turns green and
the install step never appears in any plan, now or ever again on this machine. It is a one-time
per-server act.

**Route B — supply the package and let it become a gated step in the plan.** The Plan stage has an
**HttpPlatformHandler package** field. Point it at the MSI and the install appears as step 1 of the
plan, marked `SERVER-GLOBAL` in the failure colour, behind the `maintenance_window_module_install`
gate whose dialog names every site that will drop connections.

> **Honest limitation in this build.** Route B is implemented in the engine and reachable from the
> Plan stage, but the wizard's **Next** button will not carry you there while
> `module-httpplatform` is FAILing — and the only place to grant the maintenance-window gate is
> the Apply stage, which is past the block. Practically, **use Route A** for the first deployment
> onto a server. Route B is what makes the install auditable once that constraint is lifted.

Either way the restart happens once per machine, on purpose, at a moment a human chose. What
quayside will never do is `iisreset`, `Restart-Service W3SVC` or `Stop-Service WAS` — those are
refused by a command lint before they can reach the wire, with no `force` parameter to add.

## 6. What FAIL means, and what WARN means

They are not two shades of the same thing.

**FAIL — no plan, no override.** A single FAIL anywhere in the eighteen ends the pipeline. There
is no override flag, no expert mode, and no `--yes`; adding one would be a defect rather than a
feature. The wizard's own words for it: *every failure has to be cleared on the server.* The
remedy is in the check's own **Details** — the evidence it observed and the action that clears
it — because a refusal that does not say what to do is just an obstacle.

Typical FAILs on a first run: the HttpPlatformHandler module is absent (§5); no tool-owned Node
runtime at a pinned absolute path; the requested port is claimed by a live listener or by a
stopped site's binding; a planned 443 binding is not SNI; the site name already exists and is not
in the ownership registry.

**WARN — proceed, but read it first.** A warning does not block the deployment, but each one has
its own **I have read this** checkbox, and the **Next** button stays closed until every one is
ticked. One at a time, deliberately: a single "acknowledge all" would be clicked without reading,
and then the warnings would be decoration.

Typical WARNs: a system-wide or nvm-managed Node is also on the box (it cannot shadow the pinned
absolute path, but `nvm use` will appear to do nothing to your site, which is intended); a stale
URL ACL claims your port with nothing behind it; the snapshot is more than fifteen minutes old; a
certificate expires within thirty days; ARR is installed and dormant with absolute-URL rewrite
rules that a proxy toggle would wake up — each listed with the site that owns it.

## 7. Rollback: what is journaled, what reverses, and what it costs

**Every mutation is written to disk before it is attempted.** The journal is append-only JSONL,
and the record describing a step — including the *inverse payload*, everything `rollback()` will
need — is flushed **before** the step runs. If the process is killed between the write and the
mutation, the worst case is an attempted rollback of something that never happened, which every
step handles idempotently. The other ordering would produce the genuinely bad case: a mutation
nobody knows about.

Because the inverse payload is on the record rather than only in memory, a deployment can be
unwound by a *different process* — the one you start after the machine rebooted mid-deploy.

Journals are written to:

```
%LOCALAPPDATA%\quayside\journals\journals\<host>\<release-id>.jsonl
```

> The doubled `journals` segment is a known path defect in this build, not a typo here. The
> Deployments page reads from `%LOCALAPPDATA%\quayside\journals\<host>\` — one level up — so a
> journal written by the deploy wizard will not be listed there yet. During an incident, go to the
> written path above; the file is plain JSONL and readable in any editor.

**What reverses.** Every step implements `execute()`, `rollback()` and `verify()`; a meta test
fails the build on any step missing one. Created objects are deleted, modified files are restored
from content captured in the journal record before the write, claimed bindings are released, and a
release swap is a pointer change back to the previous release directory — which is why the
retention count *is* the rollback capability. On failure the executor replays the journal
backwards over every step that had already succeeded.

![A failed apply, unwound: 3 steps reversed or nothing-to-undo, each row showing what happened](images/apply-rolled-back.png)

A rollback failure does not abort the unwind. It is recorded and the remaining steps are still
attempted, because stopping halfway through leaves strictly more debris than continuing; the
result is reported as `partially_rolled_back` with an ordered list of what to clean up by hand.

> **Know this before it matters.** If the *application itself* dies mid-apply — a crash, a
> workstation reboot — this build does not offer to resume the unwind when you start it again. The
> engine has the pieces (`is_unfinished()` and `read_journal()` in `core/executor/journal.py`, and
> the inverse payload is on every record precisely so a different process can do the work), but
> nothing in the interface scans for an abandoned journal at launch. The journal file is your
> record: read it, see which steps reported `step_succeeded`, and undo them from the inverse
> payloads it carries. Applying with a colleague within reach of the server is not a bad idea for
> the first real deployment.
>
> This is also why an unwind should never be automatic even once that gap is closed — the server
> may have been repaired by hand in the meantime, and an automatic unwind would undo the repair.

**What does not reverse.** Two things, and both are gated and marked `Reversible: no` in their
dialog before you type anything:

- **The HttpPlatformHandler install** (§5). Uninstalling a global IIS module is another
  server-global act; quayside leaves it in place.
- **A supervised configuration restore.** The plan takes an `appcmd` backup of the IIS
  configuration before it changes anything, and restoring from it is the last resort behind the
  `SUPERVISED_CONFIG_RESTORE` gate. Understand the price: it rewrites **server-wide** IIS
  configuration for **every site on the machine**, which means it also reverts anything another
  administrator changed after the backup was taken — on sites this tool has never touched.
  Per-step rollback from the journal is the normal path and is scoped to your own deployment. Reach
  for the restore only when the journal cannot help you, and tell whoever owns the other sites.

---

## Where to go next

| If you want | Read |
|---|---|
| The full server-side runbook, with the diagnostics for each failure | [server-prep.md](server-prep.md) |
| What each of the eighteen checks inspects, and the list of things this tool will never do | [safety-model.md](safety-model.md) |
| The generated `web.config`, and the Next.js standalone requirements | [hosting-httpplatform.md](hosting-httpplatform.md) |
| The layers, the threading model, and where each phase lives | [architecture.md](architecture.md) |
| An index of every module, its purpose and its relationships | [codemap.md](codemap.md) |

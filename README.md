# quayside

[![CI](https://github.com/tzavislan/quayside/actions/workflows/ci.yml/badge.svg)](https://github.com/tzavislan/quayside/actions/workflows/ci.yml)

**Deploy a Next.js site onto a Windows Server box that is already running production sites —
without touching any of them.**

quayside is a desktop application (PySide6) that inventories a live Windows/IIS server, proves
that a proposed deployment cannot collide with anything already on it, shows you the exact
ordered plan, and only then applies it — journaling every mutation so it can be unwound.

TAGS: documentation, project-overview, iis, nextjs, deployment, safety
LINKS:
- [docs/quickstart.md](docs/quickstart.md) — the operator path: simulator, server prep, dry run, rollback
- [quayside.cmd](quayside.cmd) — double-click launcher; `quayside.cmd --simulated` needs no server
- [CODING_RULES.md](CODING_RULES.md) — the binding conventions, enforced by `tests/meta/`
- [docs/codemap.md](docs/codemap.md) — an index of every module: purpose, tags, relationships
- [docs/safety-model.md](docs/safety-model.md) — the centerpiece: how "do no harm" is enforced
- [docs/architecture.md](docs/architecture.md) — layers, module map, threading model
- [NOTICE.md](NOTICE.md) — third-party licensing (PySide6/Qt is LGPLv3)

---

## The problem

You have a Windows Server VPS. It already hosts things that pay the bills: an ASP.NET site, a
legacy WordPress instance behind a rewrite rule, maybe an ARR reverse proxy pointed at something
on a loopback port. It has certificates bound in HTTP.sys, a handful of stopped-but-not-deleted
sites holding onto their ports, and a `netsh http` URL ACL table nobody has audited since 2019.

You want to add a Next.js site to it.

The naive approach is to RDP in, click through IIS Manager, and find out what broke afterwards.
That works right up until the moment it doesn't, and the failure modes are unusually nasty
because most of them are **server-global**:

| What you do | What actually happens |
|---|---|
| Enable ARR's "Enable proxy" checkbox | Every dormant absolute-URL rewrite rule on *every* site on the box activates at once |
| `iisreset` to pick up a config change | Every site on the box goes down, including the ones you were not touching |
| Bind `example.com:443` without SNI | You take over the `0.0.0.0:443` HTTP.sys certificate binding for the whole machine |
| Reuse a port a stopped site owns | It works — until someone starts that site and the binding collides |
| `nvm use 22` so your app gets the right Node | The global Node symlink changes for every service on the machine |
| Run `next start` in production | You get the dev-flavored server and a dependency tree you did not intend to ship |

None of these are exotic. They are the ordinary way a Windows box gets broken by someone who was
being careful but did not have the whole picture in front of them.

quayside's premise is that **the whole picture is computable**, and that once you have it, the
dangerous operations can be refused mechanically rather than remembered.

## What it does

1. **Inventory.** Runs a strictly read-only PowerShell script against the server and parses the
   result into an immutable snapshot: sites, bindings, app pools, global modules, certificates,
   HTTP.sys reservations, listening sockets with owning command lines, Node installations, and
   the hosting pattern of every existing site (`AspNetCoreModuleV2`, `httpPlatformHandler`,
   `iisnode`, ARR reverse proxy, or classic .NET).
2. **Preflight.** Runs [18 checks](docs/safety-model.md#the-18-preflight-checks) against the
   snapshot plus your deployment spec. Each returns PASS, WARN, or FAIL. A single FAIL means no
   plan is produced.
3. **Plan.** Emits an ordered list of steps. Every step has `execute()`, `rollback()`, and
   `verify()` — that trio is a hard contract, enforced by a meta test. You read the plan. Nothing
   has touched the server yet.
4. **Approve.** Server-global or destructive steps are gated behind typed confirmation: you type
   the object's name, not "OK".
5. **Apply.** The executor walks the plan, writing a write-ahead journal entry before each
   mutation. On failure it replays the journal backwards, calling `rollback()` on every step that
   had already succeeded.

## Why this is the headline feature

Deployment tools are easy to write if you assume you own the machine. quayside assumes the
opposite: **the machine belongs to someone else's running business, and you are a guest on it.**

That single assumption produces the whole design:

- An **ownership registry** records every object quayside creates. A step that would mutate an
  object not in the registry is refused. Adopting a pre-existing object is possible but is an
  explicit, typed, journaled decision.
- A **banned-operation lint** inspects every command string before it leaves the process.
  `iisreset`, `Restart-Service W3SVC`, `Stop-Service WAS`, direct `applicationHost.config` writes,
  non-SNI 443 bindings, and `nvm use` never reach the wire — not as a policy, as a code path.
- **Plan and apply are separate objects.** The planner has no transport handle. It literally
  cannot perform I/O against the server; the worst a planning bug can do is produce a plan you
  then decline to approve.
- **Read-only means read-only.** `scripts/inventory.ps1` is scanned by a meta test for mutating
  verbs (`Set-`, `New-`, `Remove-`, `Start-`, `Stop-`, `Restart-`, `Add-`, `Install-`,
  `appcmd add|set|delete`, `netsh http add|delete|update`). The script that runs against your
  production server cannot change it, and that is a build-time guarantee rather than a promise.

See [docs/safety-model.md](docs/safety-model.md) for the full treatment, including the explicit
list of things this tool will never do.

## Why HttpPlatformHandler

There are three ways to put Node behind IIS. Two of them are wrong for a shared box.

| Approach | Verdict |
|---|---|
| **ARR reverse proxy** | Rejected. "Enable proxy" is a **server-global** switch, and flipping it silently activates every dormant absolute-URL rewrite rule already present on other sites. Its timeout, buffering, and host-header settings are shared by every proxied site on the machine — tuning them for your site changes them for everyone else's. |
| **iisnode** | Rejected. Unmaintained. quayside *detects* it on existing sites (so it can warn you) and will never deploy it. |
| **HttpPlatformHandler** | Chosen. Per-site: its entire configuration lives in that site's own `web.config`. It supervises the Node process itself (start, restart on crash, shutdown with the app pool). It allocates a free loopback port and injects it as `%HTTP_PLATFORM_PORT%`, so there is no port bookkeeping to get wrong and no fixed backend port for anything else to collide with. |

The one server-global act HttpPlatformHandler requires is installing the module itself (a
one-time MSI that restarts IIS), which is therefore gated behind typed confirmation and skipped
entirely when the preflight finds the module already registered.

Full annotated `web.config`, the Next.js standalone requirements, and the known limitations are
in [docs/hosting-httpplatform.md](docs/hosting-httpplatform.md).

## Architecture at a glance

Strict one-way layering. `core/` is a pure Python deployment engine with no Qt anywhere in it;
it reports progress through injected callbacks, and the controller layer adapts those callbacks
into Qt signals. This is enforced by `tests/meta/test_layering.py`, not by discipline.

```
┌──────────────────────────────────────────────┐
│  ui/            PySide6 widgets, wizard,     │  no business logic
│                 plan review, dialogs         │
└───────────────────────┬──────────────────────┘
                        │  Qt signals / slots
┌───────────────────────▼──────────────────────┐
│  controllers/   QThreadPool workers,         │  adapts callbacks → signals
│                 QProcess supervision         │
└───────────────────────┬──────────────────────┘
                        │  plain callables: Callable[[str], None]
┌───────────────────────▼──────────────────────┐
│  core/          transport · inventory ·      │  no PySide6 import, ever
│                 safety · planner · executor  │
└──────────────────────────────────────────────┘
```

The deploy pipeline, end to end:

```
inventory.ps1 ──► JSON ──► parser ──► InventorySnapshot ──► preflight (18 checks)
                                                                   │
                                          FAIL ◄───────────────────┤
                                                                   ▼
                                        DeploymentSpec ──► planner ──► DeploymentPlan
                                                                   │
                                                        human approval + typed gates
                                                                   ▼
                                                        executor ──► journal (write-ahead)
                                                                   │
                                                    failure ──► reverse replay ──► rollback
```

Two transports implement one abstract contract — SSH via paramiko (default) and WinRM via pypsrp
(for boxes where SSH is not permitted) — plus a third, test-only implementation that simulates a
Windows server well enough that the entire engine can be developed without a VPS. Details in
[docs/architecture.md](docs/architecture.md).

## Quickstart

Requirements: Windows 10/11 or Windows Server, **64-bit** Python 3.10+, and
[uv](https://docs.astral.sh/uv/). 64-bit is not optional — a 32-bit process is subject to WOW64
redirection and cannot see `%windir%\System32\inetsrv`, where `appcmd.exe` lives.

```powershell
git clone https://github.com/tzavislan/quayside.git
cd quayside
uv sync --extra dev
uv run quayside --simulated
```

`--simulated` runs the whole interface against a modelled nine-site server: no host, no
credentials, and nothing that can reach a production box. That is where to start, and
**[docs/quickstart.md](docs/quickstart.md)** is the operator's path from there — server
prerequisites, collecting an inventory, a dry run that stops at a reviewed plan, the one
unavoidable server-global act, and what rollback does and does not cover.

Run the test suite. Qt runs offscreen automatically — `tests/conftest.py` pins `QT_QPA_PLATFORM`
at import time, because Qt reads it once when the platform plugin loads and a fixture would be too
late:

```powershell
uv run pytest                  # everything
uv run pytest tests/meta       # just the convention enforcement — the fastest signal
uv run pytest -m "not gui"     # everything that needs no Qt
```

No server is required to develop or test: the simulated transport replays sanitized fixtures from
`tests/fixtures/` and models enough of IIS, HTTP.sys, and the filesystem to exercise preflight,
planning, execution, and rollback end to end.

To point it at a real server, prepare the box first — see
[docs/server-prep.md](docs/server-prep.md). The short version is: install OpenSSH Server, put
your public key in `C:\ProgramData\ssh\administrators_authorized_keys`, and **fix that file's
ACL** (`icacls /inheritance:r /grant Administrators:F /grant SYSTEM:F`) — sshd silently ignores
the file if any other principal can read it, which is the single most common "my key just does
not work and there is nothing in the log" failure on Windows.

## Screenshots

Every image below is a byte copy of a capture produced headless by the GUI test suite —
`qtbot.screenshot()` through Qt's offscreen platform plugin, into
`tests/_artifacts/<ticket-id>/<state>.png` — with a reviewed subset promoted into
[`docs/images/`](docs/images/). Nothing is drawn, annotated, or mocked up. The estate in all of
them is the simulated `crowded` scenario, a sanitized model of a real nine-site production server,
so no hostname or path here belongs to anybody.

![The application shell](docs/images/shell.png)

*The shell: navigation rail, the Connections page, and the log strip that carries every line the
server said.*

![The inventory port table](docs/images/inventory-ports.png)

*The port table — 120 claims across 41 ports. The **Source** column is the point: an IIS binding
(including a stopped site's), an HTTP.sys URL group, a possibly-stale URL ACL, and a live TCP
listener are four different facts with four different remedies, and none of them alone is enough.*

![Preflight, with one failure and two warnings](docs/images/preflight.png)

*Preflight: 15 passed, 2 warnings, 1 failure. The failure closes the stage — there is no override
— and each warning carries its own "I have read this" before Next opens.*

![The plan, with the server-global step marked](docs/images/plan.png)

*The plan, before anything has touched the server. Every step carries a blast radius; the single
`SERVER-GLOBAL` row is marked in the failure colour and names the gate it needs.*

![The typed confirmation dialog](docs/images/gate-dialog.png)

*A gate. What changes, its scope, whether it reverses, and every site that drops connections —
then an exact string to type. Not "OK", not a checkbox.*

![A failed apply after rollback](docs/images/apply-rolled-back.png)

*A failed apply, unwound by replaying the write-ahead journal backwards. Each row says whether it
was reversed, skipped, or had nothing to undo.*

See [docs/quickstart.md](docs/quickstart.md) for what to do at each of these screens, and
[docs/images/README.md](docs/images/README.md) for how the captures are regenerated.

## Conventions

A deployment tool that touches production infrastructure is only as trustworthy as its worst
under-reviewed corner, so the conventions here are enforced mechanically rather than by habit:

- **`CODING_RULES.md` is executable.** Every rule in it has a corresponding test in `tests/meta/`
  — file length, header blocks, docstring coverage, layer violations, folder READMEs, the step
  contract, and the read-only inventory scan. A convention violation is a red build, not a
  review comment.
- **Every file carries `TAGS` and `LINKS`.** Tags come from a controlled vocabulary
  ([docs/tags.md](docs/tags.md)) so code can be found by concept instead of by guessing
  filenames; links are annotated with *why* the target is related, because a bare path teaches
  the next reader nothing.
- **[docs/codemap.md](docs/codemap.md) indexes every module** — purpose, tags, and relationships
  in one table, checked against the tree by a test so it cannot silently go stale.
- **Hard-won constraints are written down where they apply.** The ones that cost hours to
  discover — "never request a PTY over SSH, because Windows OpenSSH plus paramiko reports exit
  status 0 for a failed command" — live in the module that depends on them and in
  [docs/architecture.md](docs/architecture.md), so they are learned once rather than
  rediscovered.

That documentation discipline is a design constraint on the project, not a byproduct of it.

## License

quayside is released under the [MIT License](LICENSE).

It depends on PySide6, which is licensed under the **LGPLv3**. quayside links it dynamically, Qt
is installed separately by pip, and the Qt libraries remain user-replaceable — the conditions
LGPLv3 requires. See [NOTICE.md](NOTICE.md) for the full statement and links to Qt's sources.

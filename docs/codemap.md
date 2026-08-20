# Code map

One row per module: what it is for, the concepts it covers, and the files it relates to.
Use it to find code by concept when you do not already know the filename.

TAGS: documentation, codemap, module-index, navigation, cross-links
LINKS:
- [architecture.md](architecture.md) — the layering and data flow these modules implement
- [tags.md](tags.md) — the controlled vocabulary behind the Tags column
- [../CODING_RULES.md](../CODING_RULES.md) — rule 2, which requires the headers this reads

<!-- GENERATED FILE — do not edit by hand.
     Regenerate with: python tools/codemap.py --write
     tests/meta/test_codemap.py fails if this file drifts from the source tree. -->

---

## `src/quayside/core/models/`

Data model — the vocabulary every other layer speaks.

| Module | Purpose | Tags |
|---|---|---|
| `checks.py` | The result shape every preflight check produces, and the report that collects them. | `preflight`, `safety-check`, `severity`, `evidence`, `report` |
| `deployment.py` | What the operator asked for, and what the tool owns as a result. | `deployment-spec`, `ownership-registry`, `deployment`, `environment`, `value-object` |
| `inventory.py` | The parsed form of the read-only inventory the PowerShell collector returns from a server. | `inventory`, `snapshot`, `iis`, `port-conflict`, `ssl`, `value-object` |
| `plan.py` | The shape of a deployment plan: ordered steps, the gates they need, and what happened when they ran. | `planning`, `plan`, `step`, `gate`, `risk`, `content-hash` |
| `project.py` | The local side of a deployment: the Next.js project on disk, its build, and the zip that comes out of it. | `nextjs`, `standalone`, `build`, `artifact`, `value-object` |
| `project_profile.py` | One site, remembered: which server, which project on disk, and what it becomes over there. | `deployment`, `project`, `server-profile`, `configuration`, `value-object`, `immutability`, `timestamp` |
| `server.py` | How to reach one Windows Server target: address, ports, transport preference, and timeouts. | `server-profile`, `connection-settings`, `transport`, `credentials`, `value-object` |

## `src/quayside/core/transport/`

Transport — running PowerShell on a remote host.

| Module | Purpose | Tags |
|---|---|---|
| `base.py` | The one contract every remote channel implements: run PowerShell, move a file, close. | `transport`, `remoting`, `powershell`, `powershell-quirk`, `openssh`, `transfer`, `timeout` |
| `detect.py` | Resolves `TransportKind.AUTO` into an open channel, and says what it tried when nothing answers. | `transport`, `detection`, `ssh`, `winrm`, `remoting`, `connectivity` |
| `encoded.py` | Builds the exact `powershell.exe -EncodedCommand` invocation every transport sends, and decodes what comes back. | `transport`, `powershell`, `encoding`, `command-line`, `command`, `windows` |
| `ssh_native.py` | The fallback channel: Windows' own `ssh.exe` and `scp.exe`, driven as subprocesses. | `transport`, `ssh`, `openssh`, `native-command`, `remoting`, `transfer` |
| `ssh_paramiko.py` | The primary channel: OpenSSH exec channels driven by paramiko, with SFTP for payload upload. | `transport`, `ssh`, `openssh`, `remoting`, `transfer`, `security` |
| `winrm_pypsrp.py` | The alternate channel: PSRP over WinRM HTTPS, for estates that will not permit SSH. | `transport`, `winrm`, `remoting`, `powershell`, `security`, `credentials` |

## `src/quayside/core/inventory/`

Inventory — turning the collector's JSON into a snapshot.

| Module | Purpose | Tags |
|---|---|---|
| `cache.py` | Keeps the last inventory of each server on disk, and is explicit about how old it is. | `cache`, `inventory`, `snapshot`, `timestamp`, `json`, `filesystem`, `provenance`, `windows` |
| `classify.py` | Which hosting pattern a site already uses, and what that says about who may touch it. | `hosting-pattern`, `iis`, `web-config`, `handler`, `httpplatform`, `iisnode`, `arr`, `proxy-target` |
| `parser.py` | Turns the collector's JSON document into an `InventorySnapshot`. | `inventory`, `parsing`, `json`, `snapshot`, `elevation`, `partial-data`, `port-conflict`, `defensive` |
| `parsing/envelope.py` | The document's outer shell, and the shape rules every section is read through. | `inventory`, `parsing`, `json`, `elevation`, `partial-data`, `validation`, `defensive` |
| `parsing/iis.py` | The `iis` section: sites, bindings, applications, `web.config`, pools, modules, and ARR. | `inventory`, `parsing`, `iis`, `site`, `binding`, `app-pool`, `web-config`, `proxy-target` |
| `parsing/node.py` | The `node` and `system` sections: interpreters, processes, supervised services, disks, host. | `inventory`, `parsing`, `node`, `runtime`, `process`, `service`, `nssm`, `disk`, `system` |
| `parsing/ports.py` | The `ports` section: the union of four independent tables, with every provenance preserved. | `inventory`, `parsing`, `port-conflict`, `union`, `http-sys`, `url-acl`, `tcp-listener`, `iis-binding` |
| `parsing/ssl.py` | The `ssl` section: HTTP.sys certificate bindings and the machine certificate store. | `inventory`, `parsing`, `ssl`, `sni`, `certificate`, `http-sys`, `catch-all` |
| `registry.py` | The queryable view over a snapshot's port claims: what is free, what collides, and on what evidence. | `port-conflict`, `union`, `stale-reservation`, `stopped-site`, `excluded-port-range`, `hyper-v`, `http-sys` |

## `src/quayside/core/safety/`

Safety — preflight checks, bans, ownership, gates.

| Module | Purpose | Tags |
|---|---|---|
| `banned.py` | The banned-operation lint: the mechanical half of "this will not disturb your other sites". | `safety`, `banned-operation`, `veto`, `enforcement`, `command`, `iis`, `security` |
| `checks/base.py` | The preflight check contract: what a check receives, and what it is allowed to do with it. | `safety`, `preflight`, `safety-check`, `severity`, `contract`, `side-effect-free` |
| `checks/capability.py` | Platform capability checks: is the machinery this deployment depends on actually present? | `safety`, `preflight`, `safety-check`, `httpplatform`, `node`, `iis`, `gate` |
| `checks/collision.py` | Collision checks: would this deployment take something that already belongs to someone else? | `safety`, `preflight`, `safety-check`, `port-conflict`, `binding`, `sni`, `certificate`, `path-overlap` |
| `checks/currency.py` | Capacity, coexistence, payload and currency: the five checks that do not fit the other groups. | `safety`, `preflight`, `disk-space`, `arr`, `standalone`, `staleness`, `change-token`, `drift-detection` |
| `checks/dns.py` | `dns-resolves`: does the name in the binding actually point at this server? | `safety`, `preflight`, `safety-check`, `dns`, `resolution`, `host-header`, `severity` |
| `checks/environment.py` | Environment and transport checks: can we work on this machine at all, and can we trust what it says? | `safety`, `preflight`, `safety-check`, `elevation`, `powershell`, `transport`, `iis` |
| `checks/registry.py` | The ordered suite of eighteen checks, and the runner that produces a report from them. | `safety`, `preflight`, `safety-check`, `registry`, `aggregation`, `reporting`, `dns` |
| `gates.py` | Gates: the consequential-but-legitimate actions that need a human to type something exact. | `safety`, `gate`, `confirmation`, `risk`, `planning`, `veto` |
| `ownership.py` | The ownership registry: the record of what this tool created, and therefore what it may touch. | `safety`, `ownership-registry`, `drift-detection`, `source-of-truth`, `serialization`, `deployment` |

## `src/quayside/core/planner/`

Planner — turning a request into an ordered, reversible plan.

| Module | Purpose | Tags |
|---|---|---|
| `builder.py` | The planner: a request and a snapshot in, an ordered and reversible plan out. | `planning`, `plan`, `ordering`, `gate`, `content-hash`, `deployment-spec`, `snapshot`, `ownership-registry` |
| `steps/base.py` | The step contract every deployment action implements, and the context it is handed. | `step`, `plan-step`, `execution`, `rollback`, `verification`, `command`, `appcmd`, `command-injection` |
| `steps/iis.py` | The IIS half of a deployment: the backup, the application pool, the site, its bindings, its config. | `iis`, `app-pool`, `site`, `binding`, `web-config`, `backup`, `appcmd`, `sni`, `ownership-registry` |
| `steps/prereq.py` | The two things a server may be missing before it can host anything: the IIS module, and Node. | `install`, `runtime`, `httpplatform`, `node`, `msi`, `gate`, `server-global`, `skip-conditions` |
| `steps/swap.py` | The cutover and what follows it: repoint the junction, recycle our own pool, warm it, prune. | `junction`, `rollback`, `app-pool`, `service`, `health`, `retention`, `verification`, `site-local` |
| `steps/transfer.py` | Getting one release onto the server: the destination layout, the upload, and the expansion. | `transfer`, `artifact`, `tar`, `retention`, `junction`, `sha256`, `verification` |
| `webconfig.py` | The site's own `web.config`: one wildcard handler, one supervised Node process, one log file. | `web-config`, `httpplatform`, `handler`, `xml`, `nextjs`, `environment`, `build-time`, `node`, `escaping` |

## `src/quayside/core/executor/`

Executor — applying a plan and journaling every mutation.

| Module | Purpose | Tags |
|---|---|---|
| `engine.py` | Applying an approved plan: one step at a time, journaled first, linted at the last possible moment. | `execution`, `apply`, `rollback`, `journal`, `enforcement`, `veto`, `gate`, `banned-operation`, `safety` |
| `health.py` | Asking the deployed site for a page, from the server itself, before calling a deployment done. | `health`, `monitoring`, `verification`, `loopback`, `host-header`, `execution`, `deployment`, `native-command` |
| `journal.py` | The write-ahead journal: what is about to happen, written to disk before it happens. | `journal`, `write-ahead`, `audit-trail`, `record`, `replay`, `rollback`, `execution`, `json`, `serialization` |

## `src/quayside/core/localbuild/`

Local build — producing the Next.js standalone artifact.

| Module | Purpose | Tags |
|---|---|---|
| `nextjs.py` | Detect a Next.js project on the operator's machine and drive its production build. | `build`, `nextjs`, `standalone`, `project`, `package-manager`, `lockfile`, `detection`, `native-command` |
| `package.py` | Assemble the three trees a standalone Next.js deployment needs, and pack them into one archive. | `build`, `artifact`, `standalone`, `nextjs`, `junction`, `windows`, `sha256`, `verification` |

## `src/quayside/core/simulator/`

Simulator — a virtual server so tests need no real VPS.

| Module | Purpose | Tags |
|---|---|---|
| `errors.py` | The three things that can go wrong around a modelled server, and why they are three and not one. | `test-infrastructure`, `errors`, `enforcement`, `veto`, `safety`, `result` |
| `fake_transport.py` | A `Transport` that answers out of a modelled server instead of a wire. | `transport`, `test-infrastructure`, `remoting`, `powershell`, `appcmd`, `netsh`, `tar`, `enforcement` |
| `filesystem.py` | A case-insensitive Windows filesystem held in memory, with junctions that actually resolve. | `filesystem`, `windows`, `path`, `junction`, `tar`, `rollback`, `test-infrastructure` |
| `http_sys.py` | The non-IIS sources of port ownership: HTTP.sys, the listening-socket table, and Node installs. | `http-sys`, `url-group`, `url-acl`, `stale-reservation`, `tcp-listener`, `port-conflict`, `node` |
| `iis_objects.py` | The IIS half of the model: sites, application pools, bindings, and a site's own `web.config`. | `iis`, `site`, `app-pool`, `binding`, `web-config`, `hosting-pattern`, `stopped-site`, `value-object` |
| `scenarios.py` | The named servers tests and the demo mode run against, and the way a test makes one of them fail. | `test-infrastructure`, `fixtures`, `inventory`, `scenario`, `port-conflict`, `arr`, `failure-messages` |
| `virtual_server.py` | A stateful model of one Windows web host: IIS sites and pools, HTTP.sys, sockets, and a filesystem. | `test-infrastructure`, `iis`, `http-sys`, `port-conflict`, `filesystem`, `windows`, `inventory`, `json` |

## `src/quayside/core/`

Core — remaining engine modules.

| Module | Purpose | Tags |
|---|---|---|
| `config/deployments.py` | Saved projects on disk: one JSON file per site, in a directory that is safe to read aloud. | `deployment`, `project`, `configuration`, `serialization`, `json`, `filesystem`, `security`, `windows` |
| `config/profiles.py` | Saved deployment targets on disk, in a file that is safe to read aloud. | `server-profile`, `configuration`, `serialization`, `json`, `filesystem`, `security`, `windows` |
| `credentials/store.py` | Passwords in Windows Credential Manager, and the two things that must never go in beside them. | `credentials`, `keyring`, `security`, `secrets`, `windows`, `error-handling`, `validation` |
| `dns/records.py` | The DNS records a deployment needs, derived from what it asked IIS to bind. | `dns`, `a-record`, `cname`, `host-header`, `deployment-spec`, `presentation`, `side-effect-free` |
| `dns/resolver.py` | Asking the system resolver where a name points, and reporting the answer without judging it. | `dns`, `resolution`, `timeout`, `threading`, `error-handling`, `defensive` |
| `errors.py` | The exception hierarchy the engine raises, and the boundary rule that governs it. | `errors`, `exceptions`, `core`, `boundary`, `error-handling` |
| `util/redaction.py` | Scrubbing credentials out of text that a server said, on its way to a screen or a file. | `security`, `secrets`, `redaction`, `sanitization`, `allowlist`, `defense-in-depth`, `command-line` |

## `src/quayside/controllers/`

Controllers — adapting core callbacks into Qt signals.

| Module | Purpose | Tags |
|---|---|---|
| `app_controller.py` | The service container the whole interface is built around, and the seam that makes it demoable. | `controllers`, `gui`, `transport`, `scenario`, `configuration`, `project` |
| `connection_controller.py` | Choosing a target, opening a channel to it, and saying in five lines what came back. | `controllers`, `gui`, `transport`, `credentials`, `connectivity`, `server-profile`, `safety-check` |
| `dashboard_controller.py` | The deployments stage: what this tool put on a server, and everything an operator may do to it. | `controllers`, `ownership-registry`, `drift-detection`, `rollback`, `health`, `journal`, `gui`, `pyside6` |
| `dashboard_state.py` | The dashboard's Qt-free half: one reading of a server, what it renders to, and what it proposes. | `controllers`, `ownership-registry`, `drift-detection`, `rollback`, `health`, `journal`, `presentation` |
| `deploy_controller.py` | The five deployment stages as one controller: detect, build, check, plan, apply, unwind. | `controllers`, `gui`, `deployment`, `planning`, `preflight`, `execution`, `rollback`, `gate`, `journal` |
| `dns_controller.py` | Looking up where a deployment's host names currently point, and rendering the answer as a table. | `controllers`, `dns`, `resolution`, `gui`, `pyside6`, `execution`, `presentation` |
| `inventory_controller.py` | Reading a server's own account of itself, and turning it into rows a table can draw. | `controllers`, `inventory`, `snapshot`, `port-conflict`, `ownership-registry`, `presentation`, `gui` |
| `logbus.py` | The batching buffer between a chatty deployment and a text widget that cannot keep up. | `controllers`, `gui`, `pyside6`, `aggregation`, `timing`, `redaction`, `secrets` |
| `project_controller.py` | The saved-project list, the one that is open, and the sentences the launch screen shows about them. | `controllers`, `gui`, `project`, `deployment`, `configuration`, `presentation` |
| `workers.py` | Running one core call on a pool thread and republishing its callbacks as Qt signals. | `controllers`, `gui`, `pyside6`, `execution`, `error-handling` |

## `src/quayside/ui/`

UI — views only, no business logic.

| Module | Purpose | Tags |
|---|---|---|
| `branding.py` | The application's identity: its icon, its window title, and the bar that carries them. | `gui`, `branding`, `icon`, `windows`, `presentation`, `title-bar` |
| `main_window.py` | The application shell: a left-hand nav, a stack of pages, and the log everything writes to. | `gui`, `pyside6`, `layout`, `navigation`, `controllers` |
| `pages/connections_page.py` | Pick a target, describe how to reach it, and find out what answered. | `gui`, `pyside6`, `layout`, `server-profile`, `credentials`, `connectivity`, `ux` |
| `pages/deploy/apply_page.py` | Stage five: confirm the gates, run the plan, and unwind it if a step goes wrong. | `gui`, `pyside6`, `execution`, `apply`, `gate`, `confirmation`, `rollback`, `journal`, `step-status`, `layout` |
| `pages/deploy/plan_page.py` | Stage four: build the plan, read every step, and see which of them reach past this site. | `gui`, `pyside6`, `plan`, `planning`, `risk`, `server-global`, `gate`, `command-preview`, `approval`, `layout` |
| `pages/deploy/preflight_page.py` | Stage three: run the eighteen checks against this request, and read every one of them. | `gui`, `pyside6`, `preflight`, `safety-check`, `severity`, `approval`, `veto`, `read-only`, `layout` |
| `pages/deploy/project_page.py` | Stage one: choose the project, look at what it says about itself, and build it. | `gui`, `pyside6`, `build`, `nextjs`, `standalone`, `project`, `package-manager`, `layout`, `ux` |
| `pages/deploy/target_page.py` | Stage two: name the site, the pool, the paths and the ports this deployment is asking for. | `gui`, `pyside6`, `deployment-spec`, `binding`, `sni`, `host-header`, `app-pool`, `validation`, `layout` |
| `pages/deploy/wizard.py` | The deploy wizard: five stages in one direction, and a Next button that is the whole point. | `gui`, `pyside6`, `navigation`, `layout`, `deployment`, `approval`, `veto`, `ux` |
| `pages/deployments_page.py` | Everything this tool has put on the server, and the four things an operator can do about it. | `gui`, `pyside6`, `layout`, `ownership-registry`, `drift-detection`, `rollback`, `health`, `ux` |
| `pages/dns_page.py` | Where the names point now, where they have to point, and the reason the two can disagree for hours. | `gui`, `pyside6`, `dns`, `layout`, `ux`, `navigation`, `presentation` |
| `pages/inventory_page.py` | What is already on the server, laid out so that "we are a guest here" is the first thing you read. | `gui`, `pyside6`, `layout`, `inventory`, `port-conflict`, `ux`, `navigation` |
| `pages/settings_page.py` | The values a deployment starts from, the credentials on this machine, and what the tool refuses. | `gui`, `pyside6`, `layout`, `configuration`, `credentials`, `banned-operation`, `safety`, `ux` |
| `pages/setup/page.py` | The guided walkthrough: eight steps that teach a concept before asking the question it belongs to. | `gui`, `pyside6`, `navigation`, `layout`, `project`, `deployment`, `ux`, `workflow` |
| `pages/setup/servers.py` | Everything step two of the guided flow does: the target list, the editor that fills it, the probe. | `gui`, `pyside6`, `server-profile`, `credentials`, `connectivity`, `transport`, `navigation`, `workflow` |
| `pages/setup/steps.py` | The eight steps of the guided setup: what each one teaches, what it asks, and when it says no. | `gui`, `ux`, `documentation`, `deployment`, `project`, `host-header`, `binding`, `ownership-registry` |
| `pages/welcome_page.py` | The launch screen: start a project, continue the last one, or open one of the saved ones. | `gui`, `pyside6`, `layout`, `project`, `deployment`, `navigation`, `ux` |
| `theme.py` | One dark theme for the whole application: the Fusion style, a palette, and a stylesheet. | `gui`, `pyside6`, `design`, `contrast`, `accessibility`, `presentation` |
| `widgets/check_list.py` | The preflight verdicts, one row each, with the evidence folded away and the warnings acceptable. | `gui`, `pyside6`, `preflight`, `safety-check`, `severity`, `evidence`, `remediation`, `approval`, `layout` |
| `widgets/evidence_table.py` | A read-only table of evidence: columns, rows, a sentence above them, and a colour per cell. | `gui`, `pyside6`, `presentation`, `layout`, `evidence`, `accessibility` |
| `widgets/explainer.py` | Teach, then ask: a heading, a short explanation, an optional consequence, and the input beneath. | `gui`, `pyside6`, `ui-component`, `layout`, `presentation`, `ux`, `accessibility`, `severity` |
| `widgets/gate_dialog.py` | The typed confirmation: read what is about to happen, then type the name of the thing it happens to. | `gui`, `pyside6`, `gate`, `confirmation`, `approval`, `safety`, `server-global`, `ux` |
| `widgets/health_badge.py` | A pill that says whether one deployed site is answering, in the colour that verdict carries. | `gui`, `pyside6`, `presentation`, `health`, `contrast`, `accessibility` |
| `widgets/log_pane.py` | The scrolling output view: read-only, bounded, monospaced, and updated once per batch. | `gui`, `pyside6`, `presentation`, `aggregation`, `layout` |
| `widgets/plan_view.py` | The plan an operator approves: every step in order, with the ones that reach past this site marked. | `gui`, `pyside6`, `plan`, `plan-step`, `risk`, `server-global`, `gate`, `command-preview`, `approval`, `layout` |
| `widgets/server_form.py` | One definition of what a server profile is, for every screen that needs one collected. | `gui`, `pyside6`, `layout`, `server-profile`, `credentials`, `keyring`, `security`, `secrets`, `validation`, `ux` |
| `widgets/snapshot_header.py` | The banner above a snapshot: which server it describes, how old it is, and a button to re-read it. | `gui`, `pyside6`, `presentation`, `layout`, `staleness`, `ux` |

## `src/quayside/`

Application entry points.

| Module | Purpose | Tags |
|---|---|---|
| `__main__.py` | Where the application starts: parse the command line, then hand off to `app.run`. | `entry-point`, `configuration`, `gui`, `scenario` |
| `app.py` | The bootstrap: one QApplication, one theme, one controller, one window, in that order. | `gui`, `pyside6`, `entry-point`, `configuration`, `controllers` |

## `scripts/`

Operator scripts run directly against a server.

| Module | Purpose | Tags |
|---|---|---|
| `collect/00-prologue.ps1` | Read-only inventory of a live Windows web host: IIS sites and pools, TLS bindings, every source of TCP port ownership, Node.js installations and processes, and the handful of system facts a deployment planner needs before it touches anything. | `inventory`, `read-only`, `collector`, `iis`, `http-sys`, `ssl`, `certificate`, `port-conflict` |
| `collect/10-helpers.ps1` | Shared plumbing every collector uses: error recording, JSON coercion, guarded invocation, and thin wrappers over appcmd and native commands. | `inventory`, `collector`, `error-handling`, `json`, `appcmd`, `wow64`, `helpers` |
| `collect/20-ssl.ps1` | TLS inventory: HTTP.sys certificate bindings and the machine certificate store. | `inventory`, `collector`, `ssl`, `certificate`, `http-sys`, `sni` |
| `collect/30-iis.ps1` | IIS inventory: sites, bindings, applications, virtual directories, application pools, global modules, and the per-site web.config classification. | `inventory`, `collector`, `iis`, `sites`, `app-pool`, `hosting-pattern`, `web-config` |
| `collect/40-ports.ps1` | Port ownership from all four independent sources: IIS bindings, HTTP.sys URL groups, URL ACL reservations, and live TCP listeners. | `inventory`, `collector`, `port-conflict`, `http-sys`, `url-acl`, `tcp-listener` |
| `collect/50-node.ps1` | Node.js inventory: interpreters on PATH, MSI installs, nvm-managed versions, tool-owned installs, running processes with their command lines, and service wrappers. | `inventory`, `collector`, `node`, `nvm`, `services`, `processes` |
| `collect/60-system.ps1` | Host facts the planner needs: disk headroom, whether tar.exe is present, and the state of the OpenSSH and WinRM listeners. | `inventory`, `collector`, `disk-space`, `tar`, `openssh`, `winrm` |
| `collect/90-main.ps1` | Serialization and the main flow: the elevation gate, collector call order, and the single JSON document written to stdout. | `inventory`, `collector`, `json`, `elevation`, `stdout`, `entry-point` |
| `fetch-inventory.ps1` | Push the inventory collector to a server over SSH, run it, and bring the JSON back. | `inventory`, `operator`, `ssh`, `scp`, `transport`, `read-only`, `runbook` |
| `inventory.ps1` | Read-only inventory of a live Windows web host: IIS sites and pools, TLS bindings, every source of TCP port ownership, Node.js installations and processes, and the handful of system facts a deployment planner needs before it touches anything. | `inventory`, `read-only`, `collector`, `iis`, `http-sys`, `ssl`, `certificate`, `port-conflict` |

## `tools/`

Repository maintenance tooling.

| Module | Purpose | Tags |
|---|---|---|
| `build_exe.py` | Build a standalone Windows executable, for handing quayside to someone without a Python setup. | `tooling`, `packaging`, `distribution`, `pyinstaller`, `lgpl`, `windows` |
| `bundle_inventory.py` | Concatenate `scripts/collect/*.ps1` into the single shipped `scripts/inventory.ps1`. | `tooling`, `inventory`, `powershell`, `packaging`, `build`, `drift-detection` |
| `codemap.py` | Generate `docs/codemap.md`, the per-module index of the repository. | `documentation`, `codemap`, `module-index`, `tooling`, `cross-links`, `navigation` |
| `sanitize_inventory.py` | Turn a real inventory capture into a committable test fixture. | `tooling`, `fixtures`, `sanitization`, `privacy`, `inventory`, `testing` |

## `tests/meta/`

Meta-tests — the enforcement layer for CODING_RULES.md.

| Module | Purpose | Tags |
|---|---|---|
| `conventions.py` | Shared parsing and discovery engine for the tests that enforce CODING_RULES.md. | `conventions`, `static-analysis`, `ast`, `tokenize`, `meta-tests`, `documentation-rules` |
| `test_codemap.py` | `docs/codemap.md` is generated, so it must match the tree it claims to describe. | `meta-tests`, `codemap`, `module-index`, `documentation`, `drift-detection` |
| `test_docstrings.py` | Rule 3: every public function, method and class carries a docstring with tags. | `meta-tests`, `docstrings`, `documentation`, `rule-3` |
| `test_file_length.py` | Rule 1: no source file carries more than 600 executable lines. | `meta-tests`, `file-length`, `rule-1`, `maintainability` |
| `test_fixture_sanitized.py` | No committed fixture may contain a credential or a real customer identifier. | `meta-tests`, `security`, `secrets`, `fixtures`, `sanitization`, `privacy` |
| `test_folder_readmes.py` | Rule 5: every folder that holds content carries a README.md mapping what is in it. | `meta-tests`, `folder-readmes`, `documentation`, `rule-5` |
| `test_header_blocks.py` | Rule 2: every source file opens with a description, tags, and a LINKS list. | `meta-tests`, `header-blocks`, `documentation`, `rule-2` |
| `test_inventory_bundle.py` | `scripts/inventory.ps1` is generated from `scripts/collect/*.ps1` and must match its parts. | `meta-tests`, `inventory`, `powershell`, `packaging`, `drift-detection`, `rule-1` |
| `test_inventory_packaged.py` | The inventory script is authored once and shipped twice, so the two copies must match. | `meta-tests`, `inventory`, `packaging`, `wheel`, `drift-detection` |
| `test_inventory_readonly.py` | Rule 7: `scripts/inventory.ps1` runs against live production servers and may only read. | `meta-tests`, `inventory`, `powershell`, `read-only`, `safety`, `rule-7` |
| `test_inventory_redaction.py` | The collector must never emit a credential it read off a server. | `meta-tests`, `security`, `redaction`, `secrets`, `inventory`, `collector` |
| `test_layering.py` | Rule 4: the dependency direction is strictly ui to controllers to core. | `meta-tests`, `layering`, `architecture`, `imports`, `rule-4` |
| `test_no_secrets_in_output.py` | Two surfaces carry raw server output off the engine. | `meta-tests`, `security`, `secrets`, `redaction`, `enforcement`, `static-analysis`, `ast` |

## `tests/`

Test suites and fixtures.

| Module | Purpose | Tags |
|---|---|---|
| `conftest.py` | Session-wide pytest setup: headless Qt, repository discovery, and file inventories. | `pytest`, `fixtures`, `headless-qt`, `offscreen`, `test-infrastructure` |
| `gui/setup_support.py` | The project, the resolver, the keyring and the page every guided-flow test is driven against. | `gui-tests`, `fixtures`, `test-infrastructure`, `project`, `deployment`, `credentials`, `dns` |
| `gui/test_connections_page.py` | The connections page: saved targets, the credential boundary, and the five verdicts. | `gui-tests`, `pyside6`, `offscreen`, `credentials`, `server-profile`, `connectivity`, `screenshots` |
| `gui/test_deploy_wizard.py` | The deploy wizard against the modelled estate: what it refuses, and what it will not let past. | `gui-tests`, `pyside6`, `offscreen`, `deployment`, `preflight`, `plan`, `gate`, `rollback`, `screenshots` |
| `gui/test_deployments_page.py` | The deployments dashboard against the modelled estate: what it lists, and what it refuses to do. | `gui-tests`, `pyside6`, `offscreen`, `ownership-registry`, `drift-detection`, `rollback`, `screenshots` |
| `gui/test_dns_page.py` | The DNS stage: what it shows, what it refuses to do on its own, and what it always says. | `gui-tests`, `pyside6`, `offscreen`, `dns`, `resolution`, `screenshots` |
| `gui/test_inventory_page.py` | The inventory page against the modelled nine-site estate: what it shows and what it refuses to. | `gui-tests`, `pyside6`, `offscreen`, `inventory`, `port-conflict`, `screenshots`, `scenario` |
| `gui/test_settings_page.py` | The settings page: what an operator may change, what they may not, and what is never displayed. | `gui-tests`, `pyside6`, `offscreen`, `configuration`, `credentials`, `banned-operation`, `screenshots` |
| `gui/test_setup_page.py` | The guided walkthrough: what each step teaches, what it refuses, and what it finally writes. | `gui-tests`, `pyside6`, `offscreen`, `project`, `deployment`, `navigation`, `screenshots` |
| `gui/test_setup_servers.py` | Step two of the guided flow: choosing a server, and creating one when there is nothing to choose. | `gui-tests`, `pyside6`, `offscreen`, `server-profile`, `credentials`, `keyring`, `security`, `connectivity` |
| `gui/test_shell.py` | The application shell: construction, navigation, batched output, and the simulated seam. | `gui-tests`, `pyside6`, `offscreen`, `screenshots`, `scenario` |
| `gui/test_welcome_page.py` | The launch screen: the empty invitation, continuing, opening, removing, and the nav it unlocks. | `gui-tests`, `pyside6`, `offscreen`, `project`, `deployment`, `navigation`, `screenshots` |
| `unit/test_banned.py` | The banned-operation lint must refuse the operations that break other people's sites. | `unit-tests`, `safety`, `banned-operation`, `veto`, `security` |
| `unit/test_checks_capability.py` | The two checks that ask whether the machinery this deployment depends on is already on the box. | `unit-tests`, `safety`, `preflight`, `httpplatform`, `global-module`, `node`, `nvm`, `gate`, `veto` |
| `unit/test_checks_collision.py` | The six checks that answer "would this deployment take something that already belongs to someone". | `unit-tests`, `safety`, `preflight`, `site`, `binding`, `host-header`, `stopped-site`, `port-conflict`, `sni` |
| `unit/test_checks_currency.py` | The five checks that catch a deployment being correct and still wrong. | `unit-tests`, `safety`, `preflight`, `disk`, `capacity`, `arr`, `standalone`, `snapshot`, `drift-detection` |
| `unit/test_checks_environment.py` | The five checks that decide whether this server can be worked on, and whether it can be believed. | `unit-tests`, `safety`, `preflight`, `elevation`, `powershell`, `transport`, `openssh`, `exit-code`, `tar` |
| `unit/test_checks_registry.py` | The suite itself: that all eighteen run, that they are named consistently, and that none can vanish. | `unit-tests`, `safety`, `preflight`, `safety-check`, `aggregation`, `reporting`, `error-handling`, `ordering` |
| `unit/test_credentials.py` | The credential store and the profile file: what each one holds, and what it refuses. | `unit-tests`, `credentials`, `keyring`, `server-profile`, `security`, `configuration` |
| `unit/test_dns.py` | The DNS package: what records a deployment needs, what resolves today, and the verdict over both. | `unit-tests`, `dns`, `resolution`, `a-record`, `cname`, `severity`, `safety-check` |
| `unit/test_gates.py` | A gate is only worth having if the confirmation cannot be satisfied by reflex. | `unit-tests`, `safety`, `gate`, `confirmation`, `veto` |
| `unit/test_inventory_cache.py` | Snapshot persistence, and the staleness rule that keeps a cached picture from lying. | `unit-tests`, `cache`, `inventory`, `snapshot`, `timestamp`, `elevation`, `filesystem` |
| `unit/test_inventory_classify.py` | Hosting-pattern classification, and the loopback ports a site's configuration implies. | `unit-tests`, `inventory`, `hosting-pattern`, `web-config`, `proxy-target`, `port-conflict` |
| `unit/test_inventory_parser.py` | The collector document reader: the refusal, the schema gate, and the shapes in between. | `unit-tests`, `inventory`, `parsing`, `elevation`, `json`, `partial-data`, `port-conflict` |
| `unit/test_inventory_registry.py` | The port registry: what is free, what collides, and — above all — on what evidence. | `unit-tests`, `port-conflict`, `stale-reservation`, `stopped-site`, `excluded-port-range`, `http-sys` |
| `unit/test_localbuild.py` | The local build pipeline, exercised end to end against a fabricated Next.js project. | `unit-tests`, `build`, `nextjs`, `standalone`, `artifact`, `package-manager` |
| `unit/test_ownership.py` | The ownership registry decides what may be touched, so its "no" must be reliable. | `unit-tests`, `safety`, `ownership-registry`, `drift-detection`, `serialization` |
| `unit/test_project_profiles.py` | Deployment profiles and the directory they live in: what is stored, and what is refused. | `unit-tests`, `project`, `deployment`, `configuration`, `json`, `security`, `filesystem`, `timestamp` |
| `unit/test_redaction.py` | The redactor is the last thing between a stranger's production credentials and a screenshot. | `unit-tests`, `security`, `secrets`, `redaction`, `sanitization`, `regression` |
| `unit/test_simulator.py` | The simulated server: that it remembers, that it refuses, and that it never guesses. | `unit-tests`, `test-infrastructure`, `iis`, `http-sys`, `port-conflict`, `tar`, `rollback`, `enforcement` |
| `unit/test_steps.py` | The step contract, and every deployment step, driven against the modelled server. | `unit-tests`, `step`, `execution`, `rollback`, `verification`, `iis`, `junction`, `safety`, `enforcement` |
| `unit/test_transport_base.py` | The Transport contract: what an implementation must provide, and what callers may rely on. | `unit-tests`, `transport`, `remoting`, `powershell` |
| `unit/test_transport_detect.py` | Choosing a channel: the probe order, the fall-through rules, and what the failure message says. | `unit-tests`, `transport`, `detection`, `ssh`, `winrm` |
| `unit/test_transport_encoded.py` | The -EncodedCommand builder: the payload encoding, the envelope, and the size guard. | `unit-tests`, `transport`, `powershell`, `encoding`, `command-line` |
| `unit/test_transport_ssh.py` | The two SSH channels: the no-PTY rule, fail-closed host keys, streaming, and exit codes. | `unit-tests`, `transport`, `ssh`, `openssh`, `security` |
| `unit/test_transport_winrm.py` | The PSRP over WinRM channel: HTTPS-only, no CredSSP, streaming records, real exit codes. | `unit-tests`, `transport`, `winrm`, `powershell`, `security` |

---

160 modules indexed.

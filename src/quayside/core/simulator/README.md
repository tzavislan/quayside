# `core/simulator/` — a Windows web host that is not there

This package is why the test suite, CI and the tool's demo mode never need a VPS. It holds a model
of one Windows server — IIS sites and pools, HTTP.sys, the socket table, Node installations, a
filesystem with working junctions — and a `Transport` implementation that answers out of that
model instead of a wire. Preflight, planning, apply, journalling and rollback are all exercised end
to end against it.

TAGS: documentation, readme, package-map, test-infrastructure, iis, http-sys, transport, scenario
LINKS:
- [../README.md](../README.md) — the engine this package stands in for a server to
- [../transport/base.py](../transport/base.py) — the contract `SimulatedTransport` implements
- [../../../../tests/fixtures/inventory/README.md](../../../../tests/fixtures/inventory/README.md) — the captures the scenarios are seeded from
- [../../../../docs/inventory-schema.md](../../../../docs/inventory-schema.md) — the document shape the model renders
- [../../../../CODING_RULES.md](../../../../CODING_RULES.md) — rule 4, which keeps this package free of Qt

## What lives here

| File | Purpose |
| --- | --- |
| [`errors.py`](errors.py) | `ServerRefusal` — the server saying no — and `SimulatorError`, `UnknownCommandError`, `ForbiddenCommandError`, which say the harness is wrong |
| [`filesystem.py`](filesystem.py) | `VirtualFilesystem`: case-insensitive Windows paths, junctions that resolve, and the refusals PowerShell really makes |
| [`iis_objects.py`](iis_objects.py) | `VirtualSite`, `VirtualAppPool`, `VirtualBinding`, and the `web.config` scan that classifies a hosting pattern from text |
| [`http_sys.py`](http_sys.py) | `HttpSysState` (URL groups and URL ACLs), `ListeningSocket`, `NodeInstall`, and `url_port` |
| [`virtual_server.py`](virtual_server.py) | `VirtualServer` — the model itself: seeded from a capture, mutated by commands, rendered back as a collector document. Re-exports every value object above |
| [`fake_transport.py`](fake_transport.py) | `SimulatedTransport`: the `Transport` contract, the command vocabulary, and the refusal to guess |
| [`scenarios.py`](scenarios.py) | The named estates (`crowded`, `empty`, `ready`) and `FailureInjector` |
| [`__init__.py`](__init__.py) | The package surface — import from here, not from the modules |

## A model, not a mock

State persists, and a mutation one command makes is visible to every command that follows. That is
the whole reason a rollback test proves anything: a mock answering each call from a canned table
would let a rollback that undid nothing pass, because nothing it did was ever observable. Here the
junction swap really happens, the URL group really disappears when a site stops, and
`to_inventory_document()` afterwards is read by the *real* parser without knowing a server was
never involved.

The model owns what quayside changes and carries everything else through verbatim from the seed
capture. Sites, pools, bindings, global modules, HTTP.sys reservations, the socket table and the
filesystem are modelled because a deployment touches them. Certificates, disks, and the Node
processes already running are passed through, because the tool never mutates them and a
second-rate copy of a real capture is worse than the capture.

## The one rule: an unknown command raises

`SimulatedTransport` dispatches each command through a table of handlers, and a command that
matches none of them raises `UnknownCommandError`. It does not exit zero.

This is the single most important decision in the package. A simulator that quietly succeeds on
everything makes every green test meaningless — a step could stop issuing its command, issue a
malformed one, or target the wrong object, and the run would still pass. When a new step family
needs a command this does not know, there are exactly two sanctioned responses:

1. **Add a handler** to the table in `_register_defaults`, next to the others.
2. **Call `register(pattern, handler)`** on the transport, for a case that belongs to one test.

Adding a permissive fallback is not one of them.

`ForbiddenCommandError` is the neighbouring case: `iisreset`, a W3SVC or WAS restart, `nvm use`, a
write to the live `applicationHost.config`, a change to the machine's HTTP.sys certificate binding.
Those all *work* on a real server, which is exactly why the harness stops rather than modelling
them — a test that executed one would stay green while the modelled estate took an outage nobody
asserted on. This is a second net behind `core/safety/banned.py`, never a replacement for it.

## The command vocabulary

| Command | What it does to the model |
| --- | --- |
| `New-Item -ItemType Directory\|Junction\|File` | Creates it; an unmodelled item type raises |
| `Remove-Item`, `Copy-Item`, `Set-Content`, `Get-Content`, `Test-Path`, `Get-ChildItem` | The obvious filesystem operations, including PowerShell's refusals |
| `tar.exe -xf <archive> -C <dir>` | Expands the member list recorded from the real archive at upload time |
| `msiexec /i …httpplatform….msi` | Registers the `httpPlatformHandler` global module |
| `appcmd list site\|apppool\|module\|config` | Reads back out of the model; the ARR probe fails with "Unknown config section" when ARR is absent, because that error *is* the absence signal |
| `appcmd add\|delete\|start\|stop site\|apppool` | Creates, removes and cycles objects, with `add site` leaving the site stopped as the real one does |
| `appcmd set site /+bindings.[…]` and `/-bindings.[…]` | Adds and removes a binding — the pair a rollback depends on |
| `netsh http add\|delete urlacl`, `netsh http show servicestate\|urlacl`, `netsh int ipv4 show excludedportrange` | The reservation table and the read-only views of it |
| `…\inventory.ps1` | Returns the whole collector document, rendered from the model as it stands right now |
| `$ErrorActionPreference = …`, `Import-Module WebAdministration`, the console preamble, `exit $LASTEXITCODE` | Recognised no-ops, each listed explicitly rather than matched by a wildcard |

Two limits are deliberate. **Multi-line here-strings are not parsed** — a `web.config` crosses the
wire as an uploaded file, which is what the real deploy does, and pretending to understand a
here-string would let a malformed one look like it worked. And **installing Node is model-only**:
`VirtualServer.install_node` exists for scenario setup, but no command maps onto it, because the
step that will do it has not been written and inventing its command shape would be guesswork.

## Scenarios

```python
from quayside.core.simulator import SimulatedTransport

transport = SimulatedTransport.from_scenario("crowded")
```

| Scenario | What it is |
| --- | --- |
| `crowded` | Nine sites captured from a production Windows Server 2025 host and sanitized. Two sites both bind `*:80:api.alpha-example.com`, one `Stopped`; six are ARR-proxied onto loopback ports 3000, 3001, 5000, 5050, 5100 and 41236; one reports its run state as `Unknown`; `httpPlatformHandler` is not registered at all |
| `empty` | A freshly provisioned IIS box: Default Web Site, DefaultAppPool, no HttpPlatformHandler — so a deployment must cross the server-global install gate |
| `ready` | The same box after preparation: HttpPlatformHandler registered and a tool-owned Node 20.11.1 pinned by absolute path |

`crowded` is read from `tests/fixtures/inventory/crowded_server.json`; the other two are
synthesized. Any `<name>_server.json` dropped into that directory becomes a scenario called
`<name>`, and a capture always wins over a synthesized document of the same name. Set
`QUAYSIDE_SCENARIO_DIR` to read captures from somewhere else. A name nothing supplies raises
`ScenarioNotFoundError` rather than falling back to something emptier — a scenario that silently
degraded into a bare server would turn every conflict assertion into a pass.

The captures live under `tests/` because the project is distributed from source. An installed copy
with no checkout beside it still loads the synthesized scenarios.

## Failure injection

A rule says "fail the Nth command matching this pattern", and the counting happens per command as
the transport is about to run it, so it counts the way a reader counts.

```python
from quayside.core.simulator import FailureInjector, SimulatedTransport

failures = FailureInjector()
failures.fail_nth(r"appcmd add site", 2, message="disk full")
transport = SimulatedTransport.from_scenario("empty", failures=failures)
```

Execution stops at the failing command and every mutation before it stays in place. That partial
state is the point — it is what a rollback is asked to unwind.

| Kind | Effect |
| --- | --- |
| `REFUSAL` (default) | The command returns a non-zero `ExecResult` with the message on stderr |
| `CHANNEL` | `TransportUnavailableError`, and the transport goes dead — the connection died mid-apply |
| `TIMEOUT` | `RemoteExecutionError` with `exit_code=None`, which says nothing about whether the mutation happened |

Uploads are considered too, as `put_file <remote path>`, so the payload transfer can be failed on
its own.

Afterwards, `injector.fired` lists the rules that failed something and `injector.pending` lists the
ones that never did — which is how a test asserts both that the failure landed where it was asked
for and that a mistyped pattern did not silently match nothing.

## Extending the model

When a step needs behaviour the model does not have, extend the model rather than declaring the
step untestable. "This can only be tested against a real server" is almost always a missing
`VirtualServer` method. The order to work in:

1. Add or change the state on `VirtualServer` (or the value object that owns it), with the refusal
   a real server would make.
2. Render it into `to_inventory_document()` if an inventory would report it.
3. Add the command handler in `fake_transport.py` that drives it.
4. Cover the refusal as well as the success — the refusals are the half that catches mis-ordered
   plans.

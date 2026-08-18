# scripts/

Scripts that run **on a target server**, as opposed to `tools/`, which only ever runs against
this repository.

There is one of them, and it is the most safety-critical file in the project: the read-only
inventory collector. Everything the deploy tool believes about a server comes from its output.

TAGS: inventory, read-only, collector, powershell, operator, safety
LINKS:
- [inventory.ps1](inventory.ps1) — the generated, shippable collector
- [collect/](collect/) — the collector's source, split by concern
- [../docs/inventory-schema.md](../docs/inventory-schema.md) — the JSON contract it emits
- [../tools/bundle_inventory.py](../tools/bundle_inventory.py) — assembles the parts into `inventory.ps1`
- [../src/quayside/core/inventory/](../src/quayside/core/inventory/) — the Python side that parses the result

---

## What lives here

| Path | What it is |
|---|---|
| [`inventory.ps1`](inventory.ps1) | **Generated — do not edit.** The single-file collector an operator copies to a server. Assembled from `collect/` by `tools/bundle_inventory.py`. |
| [`collect/`](collect/) | The collector's real source, one file per concern. Edit here. |
| [`fetch-inventory.ps1`](fetch-inventory.ps1) | Runs on *your* machine: uploads the collector over SSH, runs it, brings the JSON back, and deletes the copy. The easiest way to collect from a server you can already SSH into. |

## The easy way

From your own machine, with the repository checked out:

```powershell
.\scripts\fetch-inventory.ps1 -Server your.server.com -User Administrator
```

Add `-KeyFile ~\.ssh\id_ed25519` for key auth, `-Port 2222` for a non-standard port, and
`-OutFile somewhere.json` to choose the destination. It validates the JSON before writing, and
refuses with a clear message if the SSH session turned out not to be elevated.

This exists because the collector is 66 KB. Pasting that into a console is not reliable — the
Windows console truncates long pastes and RDP's clipboard has its own limit, and both fail by
dropping the tail silently rather than by erroring, which yields a script that looks complete
and is not.

## Running it by hand

The script requires elevation and Windows PowerShell 5.1. Both requirements are load-bearing —
see below.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\inventory.ps1 -OutFile .\inventory.json
```

| Parameter | Effect |
|---|---|
| `-OutFile <path>` | Also write the JSON to a file. This is the only write the script can perform, and it will not create the containing folder. |
| `-Pretty` | Indent the JSON for reading. The default is one compressed line, which is what the transport wants. |
| `-Verbose` | Progress notes on the warning stream. Never on stdout. |

Exit codes: `0` collected, `2` refused because the session was not elevated.

## The three guarantees

**It only reads.** No service is touched, no site or pool is started or recycled, no
configuration is written, nothing is deleted. `tests/meta/test_inventory_readonly.py` enforces
this by scanning both the generated script and every source part for mutating cmdlet verbs,
`appcmd add|set|delete`, `netsh http add|delete|update`, and IIS restarts. A mutating call
cannot reach `main` without turning the build red.

**It refuses rather than half-answers.** Without elevation, `applicationHost.config`, the
HTTP.sys tables and the machine certificate store are all invisible. A snapshot missing those
sections would read as *this server is empty*, which is the most dangerous possible false
negative — an empty inventory is indistinguishable from "no conflicts". So an unelevated run
emits a refusal envelope carrying `collector.elevated = false`, omits every collection section,
and exits 2. The Python parser hard-fails on that envelope rather than proceeding.

**Its output is exactly one JSON document.** Progress and per-section failures go to the warning
stream, because stdout is piped straight into a parser when this runs over SSH, and one stray
line of host output makes the whole document unparseable. Individual sections are guarded, so a
failure in one is recorded in `errors[]` and the rest still collect.

## Why Windows PowerShell 5.1 and not PowerShell 7

Under PowerShell 7 the `WebAdministration` and `IISAdministration` modules load through the
`WinPSCompatSession` shim. They return deserialized objects, the `IIS:` drive does not work
properly, and `Get-IISSite` / `Get-IISAppPool` fail intermittently. The result is not an error —
it is quietly wrong data, which is worse. Always invoke `powershell.exe`, never `pwsh`.

For the same category of reason the script must run in a 64-bit process: WOW64 redirection hides
`%windir%\System32\inetsrv` from 32-bit callers, so a 32-bit run would report that IIS is not
installed at all.

## Sending the result back

The file contains hostnames, certificate subjects, site names and physical paths. Treat it as
sensitive. Sanitized versions live in `tests/fixtures/inventory/` as test data; raw output is
git-ignored via the `inventory-output/` and `*.local.json` patterns.

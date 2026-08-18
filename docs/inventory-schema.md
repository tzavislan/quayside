# Inventory JSON schema

The contract between [`scripts/inventory.ps1`](../scripts/inventory.ps1) and the Python parser in
`src/quayside/core/inventory/`. The collector produces exactly one JSON document matching this
shape; the parser is written against this document and nothing else.

TAGS: inventory, json-contract, schema, collector, documentation, port-conflict
LINKS:
- [../scripts/collect/](../scripts/collect/) — the collector source that emits this shape
- [../src/quayside/core/models/inventory.py](../src/quayside/core/models/inventory.py) — the typed shapes built from it
- [safety-model.md](safety-model.md) — the preflight checks that consume these fields
- [../scripts/README.md](../scripts/README.md) — how to run the collector and what it guarantees

---

## Envelope

```jsonc
{
  "schemaVersion": "1.0",
  "collectedAt": "2026-08-10T18:42:07Z",   // UTC, second precision
  "collector":   { ... },
  "errors":      [ { "section": "...", "message": "..." } ],
  "iis":    { ... },   // present only on an elevated run
  "ssl":    { ... },   // present only on an elevated run
  "ports":  { ... },   // present only on an elevated run
  "node":   { ... },   // present only on an elevated run
  "system": { ... }    // present only on an elevated run
}
```

### The refusal envelope

An unelevated run emits **only** `schemaVersion`, `collectedAt`, `collector` and `errors`, sets
`collector.elevated` to `false`, and exits `2`.

The collection sections are omitted rather than emitted empty, and that choice is the single most
important decision in this contract. Without elevation, `applicationHost.config`, the HTTP.sys
tables and the machine certificate store are all unreadable — so an unelevated run would report a
server with no sites, no bindings and no ports in use. That is indistinguishable from a genuinely
empty server, and it would turn every conflict check into a pass. **The parser must hard-fail on
`collector.elevated == false`.** Treating a refusal as data is the worst available bug.

### `collector`

| Field | Meaning |
|---|---|
| `scriptVersion` | Collector version, independent of `schemaVersion`. |
| `elevated` | Whether the process held the Administrators role. |
| `psVersion`, `psEdition` | `psEdition` must be `Desktop`. Under PowerShell 7 (`Core`) the IIS modules load through a compatibility shim and return deserialized objects with a broken `IIS:` drive — quietly wrong data rather than an error. |
| `hostName`, `osVersion` | Identification. |
| `is64BitProcess` | Must be `true`. WOW64 redirection hides `%windir%\System32\inetsrv` from 32-bit processes, so a 32-bit run reports that IIS is absent. |

### `errors`

Every section is guarded independently. A section that throws appends
`{section, message}` here and leaves its part of the document at its empty default, so the run
still produces a usable snapshot. A downstream check that depends on a failed section must report
*could not verify* — never *passed*.

Section names are dotted paths matching where the failure happened: `iis.sites`,
`ports.urlAcls`, `node.processes`, `system.winrm`.

## `iis`

| Field | Notes |
|---|---|
| `installed`, `version` | `installed` false means every other field is at its empty default. |
| `sites[]` | See below. **Includes stopped sites.** |
| `appPools[]` | `name`, `state`, `managedRuntimeVersion`, `managedPipelineMode`, `identityType`, `userName`, `enable32BitAppOnWin64`, `siteCount`. |
| `globalModules[]` | `name`, `image`. Look for `httpPlatformHandler`, `AspNetCoreModuleV2`, `iisnode`, `RewriteModule`, `ApplicationRequestRouting`. |
| `arr` | `{installed, proxyEnabled}`. |
| `serverLevelRewrite` | `{allowedServerVariables[], globalRules[]}`. |
| `configBackups[]` | `{name, kind}` where `kind` is `appcmd-backup` or `config-history`. |

`managedRuntimeVersion` distinguishes an empty string (**No Managed Code** — what .NET Core and
Node sites use) from `v4.0`/`v2.0` (classic .NET). IIS omits attributes holding their default
value, so *absent* means `v4.0` while *present and empty* means No Managed Code. Collapsing the
two mislabels every Node and .NET Core pool on the server.

### `iis.sites[]`

`id`, `name`, `state`, `physicalPath`, `appPool`, plus:

- **`bindings[]`** — `protocol`, `bindingInformation` (the raw `IP:port:hostHeader`), the parsed
  `ip` / `port` / `hostHeader`, `sslFlags`, and `certThumbprint` resolved against HTTP.sys.
  `sslFlags`: `0` IP-based, `1` SNI, `2` central certificate store, `3` SNI + CCS.
- **`applications[]`** — `path`, `appPool`, `physicalPath`.
- **`vdirs[]`** — `path`, `physicalPath`.
- **`webConfig`** — `present`, `parseError`, `hostingPattern`, `handlers[]`, `proxyTargets[]`,
  and `httpPlatform` (`processPath`, `arguments`, `envPort`).

**Stopped sites are included deliberately.** A stopped site holds no listener but reclaims its
bound port the moment it starts. Omitting it would report a free port that is not free, and the
resulting deployment would fail at site start with a binding conflict.

### `hostingPattern`

Classified from the site's `web.config`. One of:

| Value | Signature | Meaning for the tool |
|---|---|---|
| `aspnetcore` | `AspNetCoreModule` / `AspNetCoreModuleV2` handler | A .NET Core site. Never touch. |
| `httpplatform` | `httpPlatformHandler` handler | Node hosted the way this tool deploys. |
| `iisnode` | `iisnode` handler | Legacy Node. Unmaintained upstream — detect, never deploy, never "upgrade". |
| `arr-proxy` | a rewrite action with an absolute `http://…` URL | Reverse proxy. Harvest its `localhost` port into `proxyTargets`. |
| `static-managed` | no recognized handler | Static or classic managed content. |
| `unknown` | no `web.config`, or unparseable | Treat conservatively: assume it may own resources. |

`proxyTargets[]` carries the loopback URLs found in rewrite actions and httpPlatform config. Those
ports are already spoken for even though nothing in the IIS binding table mentions them, so the
port registry reserves them.

## `ssl`

- **`httpSysBindings[]`** — `kind` (`ipport`, `hostnameport`, or `ccs`), `value`, `certHash`,
  `appId`, `storeName`. From `netsh http show sslcert`, which is authoritative for what is
  actually presented on the wire.
- **`certificates[]`** — `thumbprint`, `subject`, `dnsNames[]`, `notAfter`, `hasPrivateKey`.

The `ipport` entry for `0.0.0.0:443` is the wildcard binding. Replacing it breaks TLS for every
site on the machine that relies on it, which is why new HTTPS bindings must use SNI
(`hostnameport`) and the `sni-only` preflight check refuses anything else.

## `ports`

Four independent sources, kept **separate on purpose**. No single one is sufficient:

| Source | What it sees | What it misses |
|---|---|---|
| `iisBindingPorts[]` | `port`, `hostHeader`, `siteName`, `siteState` — every IIS binding including stopped sites | Non-IIS listeners |
| `httpSysUrlGroups[]` | `url`, `pid`, `processName` — the only table that attributes an HTTP.sys port to a real process | Plain sockets |
| `urlAcls[]` | `url`, `users` — reservations | Whether anything is actually listening; entries outlive the software that made them |
| `tcpListeners[]` | `address`, `port`, `pid`, `processName`, `commandLine` | Everything behind HTTP.sys shows as PID 4 (System) and cannot be attributed |

`excludedPortRanges[]` (`start`, `end`) carries Hyper-V and Windows dynamic-port reservations,
which claim ranges in the 3000–4000 region that a naive port picker would walk straight into.

The parser unions these into a registry that keeps each claim's source, so the interface can
distinguish a **stale reservation** (a URL ACL with no listener — a warning) from a **live
conflict** (a hard failure). Collapsing the sources into one set of integers destroys exactly the
distinction the operator needs.

## `node`

`onPath` (`{path, version}`), `msiInstalls[]`, `nvm` (`{present, root, versions[], current}`),
`toolOwnedInstalls[]`, `processes[]` (`pid`, `exePath`, `commandLine`, `listeningPorts[]`),
`services[]` (`name`, `state`, `startMode`, `pathName`, `account`, `wrapper`, `nssmParams`), and
`pm2` (`{present, jlist}`).

`wrapper` classifies a service as `nssm`, `winsw`, `pm2`, `node`, or `other`.

This section is read **purely to inform and to warn**. The tool never mutates an existing Node
installation and never runs `nvm use`, because switching the global interpreter silently
re-points every other Node service on the machine. Deployments pin an absolute interpreter path
in their own `web.config` instead.

## `system`

`disks[]` (`drive`, `freeBytes`, `totalBytes`), `tar` (`{present, path}`), `openssh`
(`{sshdState, defaultShell}`), and `winrm` (`{listening, httpsListener}`).

`tar.present` matters more than it looks. Remote extraction uses `tar.exe` rather than
`Expand-Archive`, which is dramatically slower on a tree with thousands of files. Its absence
turns into a failed deploy at the very last step unless preflight catches it first.

## Versioning

`schemaVersion` is major.minor. The parser accepts a matching major version and rejects anything
else rather than guessing at an unfamiliar shape.

- **Minor bump** — a field is added, or an enum gains a value. Existing consumers keep working;
  an unrecognized `hostingPattern` degrades to `unknown`.
- **Major bump** — a field is removed, renamed, or changes meaning or type.

Because the collector and the parser ship together in one repository, a mismatch means the
operator is running an inventory script from a different version of the tool. The parser says so
explicitly rather than failing on a missing key twenty frames deeper.

## Shape guarantees

Every `[]` in this document is a JSON array in every case, including zero and one element.
PowerShell's `ConvertTo-Json` renders a bare object as an object and `$null` as `null`, so a
server with exactly one site would otherwise emit `sites` as a dictionary and a server with none
would emit `null` — both of which break a parser written against a list. The collector routes
every list through a normalizing helper to prevent it.

The inverse mistake is equally real and shipped once: normalizing *twice* nests the array, so
`[{...}, {...}]` becomes `[[{...}, {...}]]` and every per-item property reads back as an array.
That defect made the port table report a single listener. Fixture-based parser tests cover zero,
one, and many elements for each list for this reason.

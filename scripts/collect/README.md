# scripts/collect/

The inventory collector's source, split by concern. **Edit these files, not
[`../inventory.ps1`](../inventory.ps1)** — that one is generated from these and any hand-edit is
lost on the next rebuild.

TAGS: inventory, read-only, collector, powershell, packaging, build
LINKS:
- [../inventory.ps1](../inventory.ps1) — the generated single-file collector
- [../../tools/bundle_inventory.py](../../tools/bundle_inventory.py) — the bundler
- [../../tests/meta/test_inventory_bundle.py](../../tests/meta/test_inventory_bundle.py) — fails when the bundle drifts
- [../../docs/inventory-schema.md](../../docs/inventory-schema.md) — the JSON contract these parts satisfy

---

## Why the collector is split at all

Two requirements pull against each other. An operator has to copy **one** file onto a server and
run it — no module install, no folder to keep together, and the wheel force-includes that exact
path. But no hand-maintained file in this repository may exceed 600 executable lines
([CODING_RULES.md](../../CODING_RULES.md) rule 1), and a complete IIS collector is comfortably
over that.

So the source is split by concern here, and `tools/bundle_inventory.py` concatenates it into the
single shipped script. The generated file is committed, so the repository stays usable without a
build step, and it claims rule 1's *generated* exemption — an exemption that is only honest
because `test_every_part_fits_the_line_budget` holds every file in this folder to the budget the
bundle escapes.

## The parts

Bundle order is filename order, and the numeric prefixes are load-bearing.

| Part | Contents |
|---|---|
| `00-prologue.ps1` | Documentation header, `param()`, encoding setup, script-scoped state. **Must be first** — `param()` is only valid as a script's first statement, and the console encoding has to be fixed before anything writes a character. |
| `10-helpers.ps1` | Error recording, JSON coercion, guarded invocation, `appcmd` and native-command wrappers. |
| `20-ssl.ps1` | HTTP.sys certificate bindings and the machine certificate store. Runs before IIS so site bindings can be resolved to the thumbprint actually served. |
| `30-iis.ps1` | Sites, bindings, applications, virtual directories, app pools, global modules, per-site `web.config` classification. |
| `40-ports.ps1` | Port ownership from all four independent sources. |
| `50-node.ps1` | Node interpreters, nvm, processes, service wrappers. |
| `60-system.ps1` | Disk headroom, `tar.exe`, OpenSSH and WinRM listener state. |
| `90-main.ps1` | Serialization and the main flow, including the elevation gate. **Must be last** — it calls everything defined above it. |

To add a section, create a new numbered part with its own header block, then run the bundler.
Leave gaps in the numbering so a part can be inserted without renaming its neighbours.

## Rebuilding

```bash
python tools/bundle_inventory.py --write
```

`--check` exits non-zero when the committed bundle is stale, which is what CI asserts. The
bundler strips each part's own header block from the output — every part needs one to satisfy
rule 2, but eight of them stacked inside the shipped script would bury the documentation that
matters under bookkeeping. The prologue's header is kept, because it *is* the script's
documentation.

## The rule that governs everything here

These files run against live production servers. **They may only read.** No mutating cmdlet
verbs, no `appcmd add|set|delete`, no `netsh http add|delete|update`, no service control.
`tests/meta/test_inventory_readonly.py` scans every part in this folder directly, not just the
assembled bundle — so a mutating call added here is caught even before it is bundled.

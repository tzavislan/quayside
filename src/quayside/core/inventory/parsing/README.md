# `core/inventory/parsing/` — one module per section of the collector's document

The collector emits a single JSON document with five collection sections inside an envelope.
This package holds one module per section, so the file you open is decided by the part of the
document you are looking at rather than by where a function happened to fit.

[`../parser.py`](../parser.py) is the only intended caller: it performs the checks that must
happen before any section is read, hands each section to the module that owns it, and assembles
the result into an `InventorySnapshot`.

TAGS: documentation, readme, package-map, inventory, parsing, json
LINKS:
- [../README.md](../README.md) — the package this is the inside of
- [../parser.py](../parser.py) — the composer and the public entry point
- [../../../../../docs/inventory-schema.md](../../../../../docs/inventory-schema.md) — the document contract, section by section
- [../../../../../scripts/collect/](../../../../../scripts/collect/) — the collector modules that emit each section

## What lives here

| File | Section | Purpose |
| --- | --- | --- |
| [`envelope.py`](envelope.py) | `schemaVersion`, `collector`, `errors[]` | The version check, the elevation refusal, the provenance record — and the shape helpers every other module reads through |
| [`iis.py`](iis.py) | `iis` | Sites, bindings, applications, virtual directories, `web.config`, pools, global modules, ARR |
| [`ssl.py`](ssl.py) | `ssl` | HTTP.sys certificate bindings and the machine certificate store |
| [`ports.py`](ports.py) | `ports` | The union of the four independent port tables, plus the HTTP.sys URL parser |
| [`node.py`](node.py) | `node`, `system` | Interpreters, running processes, supervised services, disks, host facts |
| [`__init__.py`](__init__.py) | — | The package surface `parser.py` imports |

## Why the shape helpers live in `envelope.py`

`text`, `integer`, `flag`, `mapping`, `objects` and the rest are how "missing is tolerated,
malformed is not" stays one rule instead of five copies of one. They sit beside the envelope
because they answer the same question at a smaller scale: the envelope decides whether this
document may be read at all, and these decide whether each value inside it may be. Every section
module imports them; none of them touches raw JSON directly.

The helpers are also where the double-normalisation defect is absorbed. A PowerShell list run
through the normalising helper twice arrives as `[[a, b]]` instead of `[a, b]`, which makes every
per-item property read back as an array. That shipped once and made the port table report a single
listener, so `objects`, `strings` and `integers` unwrap it — and only that. Anything else that is
not an array raises, because the collector routes every list through a normaliser precisely so
zero, one and many elements all arrive as arrays, and a value that is not one means the guarantee
is broken on that server.

## Why sites and port claims come back together

`parse_sites` returns `(sites, claims)`. A reverse-proxied site's loopback target exists only in
the raw `webConfig` block — `WebConfigInfo` has no field for one — so the claim has to be built
while that node is still in hand. Dropping it would lose the only record of a port that appears in
no IIS binding, no socket table and no HTTP.sys table, which is precisely the port a naive
deployment lands on top of.

## Adding a field

1. Add it to [`docs/inventory-schema.md`](../../../../../docs/inventory-schema.md) first — that
   document is the contract, and the collector and the parser are both written against it.
2. Emit it from the right module under `scripts/collect/`.
3. Read it in the section module here, through the helpers in `envelope.py` and never around
   them.
4. Cover zero, one and many elements if it is a list. That is not a formality: the one-element
   case is where this contract has actually broken before.

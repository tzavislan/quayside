# `core/inventory/` — what the server says about itself

One collector run produces one JSON document. This package turns that document into an
`InventorySnapshot`, works out what is already running on the machine, indexes every claim on
every port, and remembers the result with its age attached. Everything downstream reads the
snapshot and never re-queries the server, so a whole deployment is planned against one consistent
picture rather than against a machine that may change between two questions.

TAGS: documentation, readme, package-map, inventory, snapshot, port-conflict, cache
LINKS:
- [../README.md](../README.md) — the engine this package feeds
- [../../../../docs/inventory-schema.md](../../../../docs/inventory-schema.md) — the contract with the collector
- [../../../../scripts/collect/](../../../../scripts/collect/) — the read-only collector that produces the document
- [../../../../CODING_RULES.md](../../../../CODING_RULES.md) — rule 7, which keeps that collector read-only

## What lives here

| File | Purpose |
| --- | --- |
| [`parser.py`](parser.py) | The entry point. Holds the elevation refusal and the envelope checks, then composes the section parsers into one snapshot |
| [`parsing/`](parsing/) | One module per section of the document — envelope, IIS, TLS, ports, Node and system |
| [`classify.py`](classify.py) | Decides how an existing site is hosted, and harvests the loopback ports its configuration implies |
| [`registry.py`](registry.py) | The queryable view over the port claims: is this port free, what collides with this binding, what port should we use |
| [`cache.py`](cache.py) | Keeps the last snapshot per server on disk and is explicit about how old it is |
| [`__init__.py`](__init__.py) | The package surface. Import from here, not from the modules |

## The two rules the parser is built around

**A refusal is never data.** An unelevated collector cannot read `applicationHost.config`, the
HTTP.sys tables, or the machine certificate store. Its output therefore describes a server with no
sites, no bindings and no ports in use — indistinguishable from a genuinely empty machine, and
every conflict check downstream would pass. `parse_inventory` raises `InventoryRefusedError`
before it looks at anything else, and no path through this package returns an empty snapshot for a
refusal.

**Missing is tolerated; malformed is not.** Each section is guarded on the server, so a section
that failed is absent and its failure is recorded in `errors[]`. The snapshot keeps its default
for that section and carries the error along, which is what lets a check say *could not verify*
rather than *passed*. A section that is present but the wrong *type* means the script on that
server is not the one this build was written against, so it raises and names the JSON path.

One shape deviation is absorbed rather than rejected: a list normalised twice on the PowerShell
side arrives as `[[a, b]]`, which makes every per-item property read back as an array. That defect
shipped once and made the port table report a single listener, so `parsing/envelope.py` unwraps
it — and every list is exercised with zero, one and many elements for the same reason.

## Ports: four sources, one registry, no flattening

`registry.py` is where the safety story is actually told, and its central rule is that a claim
keeps its provenance all the way to the answer:

| What the snapshot shows | Status | What it means for a deployment |
| --- | --- | --- |
| A live socket that is not HTTP.sys | `IN_USE` | Another service owns the port. Hard conflict |
| An IIS binding whose site is started | `IN_USE` | The site is serving on it now |
| An IIS binding whose site is **stopped** | `RESERVED` | Free this second, gone the moment somebody starts that site |
| A loopback port a site proxies to | `RESERVED` | Appears in no binding, socket, or HTTP.sys table. Invisible to a naive scan |
| A URL ACL with nothing behind it | `RESERVED` | Stale paperwork. One `netsh` command clears it — a warning, never a failure |
| A port inside `excludedPortRanges` | `EXCLUDED` | Hyper-V or WSL reserved it; the bind fails with nothing to point at |
| Nothing at all | `FREE` | Available |

Two facts a naive check gets wrong are handled explicitly. HTTP.sys holds 80 and 443 on behalf of
every IIS site on the box, so an HTTP.sys claim is **not** a conflict for a new IIS binding — that
is how nine sites share one port — while any other live listener on the same port is fatal. And
Windows lists a port HTTP.sys already holds among its excluded ranges, so an excluded range is
only reported as a barrier where HTTP.sys is not already fronting the port; otherwise every
ordinary deployment onto 80 or 443 would be refused.

`conflicts_for(BindingRequest)` answers the binding-shaped question, which is different again: two
bindings collide when they share a port, their addresses overlap and their **host headers match**,
and that collision blocks whatever state the owning site is in. The crowded-server fixture carries
the real case — two sites both bound to `*:80:api.alpha-example.com`, one started and one stopped,
where the stopped one can no longer be started.

## Staleness is a safety property, not a cache detail

`cache.py` measures age from `collected_at` — when the collector ran — never from the file's write
time. The thresholds live in a `FreshnessPolicy` so a caller states what it needs and gets
`SnapshotStaleError` when the store cannot supply it, instead of quietly planning against whatever
was on disk. On a server somebody else also administers, an hour is long enough for a site to
appear, a binding to move, or a port to change hands.

Entries hold the collector's own document and are re-parsed on load, so the cached artifact is
exactly what the server said and a parser fix reaches everything already stored. `save` parses
before it writes, which gives the refusal rule one more place to hold: an unelevated capture can
never become a cache entry that later reads as an empty server.

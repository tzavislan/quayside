"""
Turns the collector's JSON document into an `InventorySnapshot`.

This module is the composition point. It holds the two rules that govern the whole package,
performs the checks that must happen before any section is read, and assembles what the section
parsers under `parsing/` return; the field-by-field work lives in those modules.

**A refusal is never data.** An unelevated collector cannot read `applicationHost.config`, the
HTTP.sys tables, or the machine certificate store, so its output describes a server with no
sites, no bindings and no ports in use — which is indistinguishable from a genuinely empty
machine and would turn every conflict check into a pass. `parse_inventory` refuses on
`collector.elevated == false` before it looks at anything else. There is no code path in this
package that returns an empty snapshot for a refusal.

**Missing is tolerated; malformed is not.** Every collection section is guarded on the server, so
a section that threw is absent and its failure is recorded in `errors[]` — that is the contract
working as designed, and the snapshot keeps its default for that section while the recorded error
travels with it so a downstream check can say *could not verify* rather than *passed*. A section
that is present but the wrong *type* means the script on that server is not the one this build
was written against, so a wrong type raises and names the path.

TAGS: inventory, parsing, json, snapshot, elevation, partial-data, port-conflict, defensive
LINKS:
- docs/inventory-schema.md — the contract this file is written against, field by field
- src/quayside/core/inventory/parsing/README.md — the section parsers this composes
- src/quayside/core/inventory/classify.py — decides each site's hosting pattern and its targets
- src/quayside/core/inventory/registry.py — consumes the port claims built here
- src/quayside/core/models/inventory.py — the typed shapes produced
- scripts/collect/90-main.ps1 — emits the envelope, including the refusal form
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from quayside.core.inventory.parsing import (
    FATAL_ERROR_SECTIONS,
    HTTP_SYS_OWNER,
    HTTP_SYS_PID,
    SUPPORTED_SCHEMA_MAJOR,
    SUPPORTED_SCHEMA_VERSION,
    HttpSysUrl,
    check_schema_version,
    fail,
    integer,
    mapping,
    objects,
    parse_app_pool,
    parse_arr,
    parse_certificates,
    parse_collector,
    parse_disks,
    parse_errors,
    parse_global_modules,
    parse_http_sys_url,
    parse_node_processes,
    parse_node_runtime,
    parse_node_services,
    parse_port_claims,
    parse_sites,
    parse_ssl_bindings,
    parse_system,
    refuse_when_unelevated,
    timestamp,
)
from quayside.core.models import InventorySnapshot

__all__ = [
    "FATAL_ERROR_SECTIONS",
    "HTTP_SYS_OWNER",
    "HTTP_SYS_PID",
    "SUPPORTED_SCHEMA_MAJOR",
    "SUPPORTED_SCHEMA_VERSION",
    "HttpSysUrl",
    "parse_excluded_port_ranges",
    "parse_http_sys_url",
    "parse_inventory",
]


def parse_excluded_port_ranges(raw: Mapping[str, Any]) -> tuple[tuple[int, int], ...]:
    """
    Read `ports.excludedPortRanges` out of a raw inventory document as `(start, end)` pairs.

    This is read separately from `parse_inventory` rather than folded into it because
    `InventorySnapshot` has no field to carry an excluded range: the ranges are a property of
    Windows, not of IIS, and the model predates them. A caller that still holds the raw document
    passes the result to `build_port_registry`; without it, a proposed port can land inside a
    Hyper-V reservation and fail to bind with nothing in any conflict table to point at.

    TAGS: port-conflict, excluded-port-range, hyper-v, parsing
    LINKS:
    - src/quayside/core/inventory/registry.py — the consumer, which refuses a port inside a range
    """
    if not isinstance(raw, Mapping):
        fail("the inventory document", "an object", raw)
    ports_raw = mapping(raw, "ports", context="")
    ranges: list[tuple[int, int]] = []
    for index, entry in enumerate(objects(ports_raw, "excludedPortRanges", context="ports")):
        context = f"ports.excludedPortRanges[{index}]"
        start = integer(entry, "start", context=context)
        end = integer(entry, "end", context=context, default=start)
        if start <= 0:
            continue
        ranges.append((start, max(start, end)))
    return tuple(ranges)


def parse_inventory(
    raw: Mapping[str, Any],
    *,
    server_profile_id: str = "",
    transport: str = "",
) -> InventorySnapshot:
    """
    Turn one collector document into an immutable snapshot, or refuse to produce one at all.

    The elevation check is first and is not negotiable — see the module docstring. After it, the
    envelope's own keys (`schemaVersion`, `collectedAt`, `collector`) are required, because a
    snapshot with an invented collection time would let a stale picture pass a freshness check;
    the five *collection* sections are all optional, and any of them may be absent because the
    server-side guard caught a failure and recorded it in `errors[]`.

    `server_profile_id` and `transport` are provenance the document cannot know: they describe
    which saved target this run was aimed at and how it was reached.

    TAGS: inventory, parsing, snapshot, elevation, json, provenance
    LINKS:
    - docs/inventory-schema.md — the envelope and the refusal form
    """
    if not isinstance(raw, Mapping):
        fail("the inventory document", "an object", raw)
    document = dict(raw)

    check_schema_version(document)
    collector_raw = mapping(document, "collector", context="")
    refuse_when_unelevated(collector_raw, document)

    collected_at = timestamp(document.get("collectedAt"), context="collectedAt")
    if collected_at is None:
        fail("collectedAt", "an ISO-8601 timestamp", document.get("collectedAt"))

    iis_raw = mapping(document, "iis", context="")
    ports_raw = mapping(document, "ports", context="")
    ssl_raw = mapping(document, "ssl", context="")
    node_raw = mapping(document, "node", context="")
    system_raw = mapping(document, "system", context="")

    sites, proxy_claims = parse_sites(iis_raw)
    claims = parse_port_claims(ports_raw, sites, proxy_claims)

    return InventorySnapshot(
        server_profile_id=server_profile_id,
        collected_at=collected_at,
        system=parse_system(collector_raw, iis_raw, system_raw),
        collector=parse_collector(collector_raw, document, collected_at, transport),
        sites=sites,
        app_pools=tuple(
            parse_app_pool(pool) for pool in objects(iis_raw, "appPools", context="iis")
        ),
        global_modules=parse_global_modules(iis_raw),
        arr=parse_arr(iis_raw),
        certificates=parse_certificates(ssl_raw),
        ssl_bindings=parse_ssl_bindings(ssl_raw),
        port_claims=claims,
        node_runtime=parse_node_runtime(node_raw),
        node_processes=parse_node_processes(node_raw),
        node_services=parse_node_services(node_raw),
        disks=parse_disks(system_raw),
        errors=parse_errors(document, collector_raw),
    )

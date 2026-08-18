"""
The inventory package: read a server's own account of itself, and answer questions about it.

Everything downstream — every preflight check, the planner, the conflict tables in the interface —
works from an `InventorySnapshot` and never re-queries the server, so a decision made anywhere in
a deployment is a decision made against one consistent picture. This package produces that
picture, classifies what is already running on the machine, indexes the port claims, and remembers
the result with its age attached.

Import from this package rather than from its modules. The internal split — a parser that composes
per-section modules, a classifier, a registry, a cache — is an implementation detail that has
already moved once.

TAGS: inventory, snapshot, parsing, hosting-pattern, port-conflict, cache, package, re-export
LINKS:
- src/quayside/core/inventory/README.md — what each module here is for and how they relate
- src/quayside/core/inventory/parser.py — the entry point: one JSON document in, one snapshot out
- src/quayside/core/inventory/registry.py — the port registry the safety checks question
- src/quayside/core/models/inventory.py — the typed shapes everything here produces
- docs/inventory-schema.md — the contract with the collector
"""

from quayside.core.inventory.cache import (
    DEFAULT_FRESHNESS_POLICY,
    FRESH_WITHIN,
    SNAPSHOT_CACHE_VERSION,
    USABLE_WITHIN,
    CachedSnapshot,
    Freshness,
    FreshnessPolicy,
    SnapshotCache,
    default_cache_root,
)
from quayside.core.inventory.classify import (
    ADOPTABLE_PATTERNS,
    CLASSIFICATION_ORDER,
    HostingFacts,
    ProxyTarget,
    adoption_blocker,
    classify_hosting_pattern,
    describe_pattern,
    is_adoptable,
    is_proxy_target_claim,
    pattern_from_reported,
    proxy_target_detail,
)
from quayside.core.inventory.parser import (
    FATAL_ERROR_SECTIONS,
    SUPPORTED_SCHEMA_VERSION,
    HttpSysUrl,
    parse_excluded_port_ranges,
    parse_http_sys_url,
    parse_inventory,
)
from quayside.core.inventory.registry import (
    DEFAULT_PROPOSAL_RANGE,
    EPHEMERAL_PORT_FLOOR,
    BindingConflict,
    ConflictKind,
    PortAssessment,
    PortRegistry,
    PortStatus,
    build_port_registry,
)

__all__ = [
    # parsing the collector's document
    "FATAL_ERROR_SECTIONS",
    "SUPPORTED_SCHEMA_VERSION",
    "HttpSysUrl",
    "parse_excluded_port_ranges",
    "parse_http_sys_url",
    "parse_inventory",
    # classifying what is already on the server
    "ADOPTABLE_PATTERNS",
    "CLASSIFICATION_ORDER",
    "HostingFacts",
    "ProxyTarget",
    "adoption_blocker",
    "classify_hosting_pattern",
    "describe_pattern",
    "is_adoptable",
    "is_proxy_target_claim",
    "pattern_from_reported",
    "proxy_target_detail",
    # port ownership
    "DEFAULT_PROPOSAL_RANGE",
    "EPHEMERAL_PORT_FLOOR",
    "BindingConflict",
    "ConflictKind",
    "PortAssessment",
    "PortRegistry",
    "PortStatus",
    "build_port_registry",
    # remembering a snapshot, and how old it is
    "DEFAULT_FRESHNESS_POLICY",
    "FRESH_WITHIN",
    "SNAPSHOT_CACHE_VERSION",
    "USABLE_WITHIN",
    "CachedSnapshot",
    "Freshness",
    "FreshnessPolicy",
    "SnapshotCache",
    "default_cache_root",
]

"""
The section parsers, one module per section of the collector's JSON document.

`parser.py` composes this package and is the only intended caller: it performs the checks that
must happen before any section is read, then hands each section to the module that owns it. The
split is by section rather than by size, so the module you open is decided by the part of the
document you are looking at.

Every module here reads its section through the shape helpers in `envelope.py`, which is what
makes "missing is tolerated, malformed is not" one rule rather than five copies of one.

TAGS: inventory, parsing, package, re-export, json
LINKS:
- src/quayside/core/inventory/parsing/README.md — what each module in this package covers
- src/quayside/core/inventory/parser.py — the composer, and the public entry point
- docs/inventory-schema.md — the document contract these modules are written against
"""

from quayside.core.inventory.parsing.envelope import (
    FATAL_ERROR_SECTIONS,
    SUPPORTED_SCHEMA_MAJOR,
    SUPPORTED_SCHEMA_VERSION,
    check_schema_version,
    fail,
    flag,
    integer,
    integers,
    json_path,
    mapping,
    objects,
    parse_collector,
    parse_errors,
    refuse_when_unelevated,
    run_state,
    strings,
    text,
    timestamp,
)
from quayside.core.inventory.parsing.iis import (
    parse_app_pool,
    parse_arr,
    parse_global_modules,
    parse_sites,
)
from quayside.core.inventory.parsing.node import (
    parse_disks,
    parse_node_processes,
    parse_node_runtime,
    parse_node_services,
    parse_system,
)
from quayside.core.inventory.parsing.ports import (
    HTTP_SYS_OWNER,
    HTTP_SYS_PID,
    HttpSysUrl,
    parse_http_sys_url,
    parse_port_claims,
)
from quayside.core.inventory.parsing.ssl import parse_certificates, parse_ssl_bindings

__all__ = [
    # envelope — the outer shell and the shape rules every section is read through
    "FATAL_ERROR_SECTIONS",
    "SUPPORTED_SCHEMA_MAJOR",
    "SUPPORTED_SCHEMA_VERSION",
    "check_schema_version",
    "fail",
    "flag",
    "integer",
    "integers",
    "json_path",
    "mapping",
    "objects",
    "parse_collector",
    "parse_errors",
    "refuse_when_unelevated",
    "run_state",
    "strings",
    "text",
    "timestamp",
    # iis
    "parse_app_pool",
    "parse_arr",
    "parse_global_modules",
    "parse_sites",
    # ssl
    "parse_certificates",
    "parse_ssl_bindings",
    # ports
    "HTTP_SYS_OWNER",
    "HTTP_SYS_PID",
    "HttpSysUrl",
    "parse_http_sys_url",
    "parse_port_claims",
    # node and system
    "parse_disks",
    "parse_node_processes",
    "parse_node_runtime",
    "parse_node_services",
    "parse_system",
]

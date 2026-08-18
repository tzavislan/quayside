from quayside.core.dns.records import (
    APEX_LABEL,
    DEFAULT_TTL_SECONDS,
    TABLE_COLUMNS,
    WWW_PREFIX,
    DnsRecord,
    RecordType,
    RequiredRecords,
    ServerAddresses,
    host_headers,
    records_for_hosts,
    required_records,
)
from quayside.core.dns.resolver import (
    DEFAULT_TIMEOUT_SECONDS,
    HostResolution,
    Resolver,
    by_host,
    resolve_host,
    resolve_required,
    resolve_server_addresses,
)

__all__ = [
    # what a deployment needs DNS to say
    "APEX_LABEL",
    "DEFAULT_TTL_SECONDS",
    "TABLE_COLUMNS",
    "WWW_PREFIX",
    "DnsRecord",
    "RecordType",
    "RequiredRecords",
    "ServerAddresses",
    "host_headers",
    "records_for_hosts",
    "required_records",
    # what it currently says
    "DEFAULT_TIMEOUT_SECONDS",
    "HostResolution",
    "Resolver",
    "by_host",
    "resolve_host",
    "resolve_required",
    "resolve_server_addresses",
]

"""
The `ports` section: the union of four independent tables, with every provenance preserved.

No single table is sufficient, and the reason differs for each. IIS bindings include stopped
sites, which hold no socket but reclaim their port the moment somebody starts them. HTTP.sys URL
groups are the only table that attributes a port to a real process. URL ACLs are permissions that
outlive whatever created them, so they can be stale. TCP listeners see every socket but credit
everything HTTP.sys fronts to the System process.

The claims are kept separate rather than collapsed into a set of integers, because the remedies
differ: a stale URL ACL is deleted with one command, a live listener means another service owns
the port, and an IIS binding on a stopped site means the port is free right now and spoken for
again the moment that site starts.

TAGS: inventory, parsing, port-conflict, union, http-sys, url-acl, tcp-listener, iis-binding
LINKS:
- docs/inventory-schema.md — the four port tables and what each one misses
- src/quayside/core/inventory/registry.py — builds the queryable registry over these claims
- src/quayside/core/inventory/parsing/envelope.py — the shape helpers every read here goes through
- src/quayside/core/models/inventory.py — PortClaim.is_live_conflict, the distinction this feeds
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from quayside.core.inventory.parsing.envelope import integer, objects, run_state, strings, text
from quayside.core.models import IisSite, PortClaim, PortSource, RunState

__all__ = [
    "HTTP_SYS_OWNER",
    "HTTP_SYS_PID",
    "HttpSysUrl",
    "parse_http_sys_url",
    "parse_port_claims",
]

# netstat credits every HTTP.sys-fronted socket to the System process, so a listener on port 80
# looks like a stray service holding the port IIS needs. Claims from that process are relabelled
# when the URL group table confirms HTTP.sys really is fronting that port — PID 4 also owns SMB
# on 445 and NetBIOS on 139, which have nothing to do with HTTP.sys.
HTTP_SYS_PID = 4
HTTP_SYS_OWNER = "HTTP.sys"

_HTTP_SYS_URL_RE = re.compile(
    r"^(?P<scheme>https?)://(?P<host>\[[^\]]+\]|[^:/]+)(?::(?P<port>\d+))?(?P<path>/.*)?$",
    re.IGNORECASE,
)


class HttpSysUrl:
    """
    One HTTP.sys URL prefix, split into the parts the port union needs.

    Not a dataclass because it is constructed in exactly one place and read in two; the class
    exists to keep `parse_http_sys_url` from returning an anonymous tuple.

    TAGS: http-sys, url-group, url-acl, parsing, value-object
    """

    __slots__ = ("host", "path", "port", "scheme")

    def __init__(self, scheme: str, host: str, port: int, path: str) -> None:
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path

    def __repr__(self) -> str:
        return f"HttpSysUrl({self.scheme}://{self.host}:{self.port}{self.path})"


def parse_http_sys_url(url: str) -> HttpSysUrl | None:
    """
    Split an HTTP.sys prefix such as `HTTP://+:5985/WSMAN/` into scheme, host, port and path.

    `urllib` is not used: HTTP.sys prefixes are not URLs. `+` and `*` are legal hosts there and
    mean "strong wildcard" and "weak wildcard", and a standard URL parser either rejects them or
    silently returns None for the hostname, which would drop the port claim entirely.

    Returns None for a prefix that does not match, because a line this parser cannot read is not
    evidence about any port — inventing one would be worse than reporting nothing.

    TAGS: http-sys, url-group, url-acl, parsing, defensive
    """
    match = _HTTP_SYS_URL_RE.match(url.strip())
    if match is None:
        return None
    scheme = match.group("scheme").lower()
    port_text = match.group("port")
    port = int(port_text) if port_text else (443 if scheme == "https" else 80)
    return HttpSysUrl(scheme, match.group("host"), port, match.group("path") or "/")


def parse_port_claims(
    ports_raw: Mapping[str, Any],
    sites: Sequence[IisSite],
    proxy_claims: Sequence[PortClaim],
) -> tuple[PortClaim, ...]:
    """
    Union the four port sources plus the harvested proxy targets, keeping every provenance.

    The sources are kept as separate claims rather than collapsed into a set of integers,
    because the remedies differ: a stale URL ACL is deleted with one command, a live listener
    means another service owns the port, and an IIS binding on a stopped site means the port
    frees up now and comes back the moment somebody starts that site.

    TAGS: port-conflict, union, http-sys, url-acl, tcp-listener, iis-binding
    """
    url_groups = _url_group_claims(ports_raw)
    http_sys_ports = {claim.port for claim in url_groups}
    return (
        *_iis_binding_claims(ports_raw, sites),
        *proxy_claims,
        *url_groups,
        *_url_acl_claims(ports_raw),
        *_tcp_listener_claims(ports_raw, http_sys_ports),
    )


def _iis_binding_claims(
    ports_raw: Mapping[str, Any], sites: Sequence[IisSite]
) -> tuple[PortClaim, ...]:
    """
    Claims from IIS bindings, stopped sites included, with the site's protocol recovered.

    The `ports.iisBindingPorts` table is the designated source, but it carries no protocol, so
    each entry is matched back to the binding it came from. When that table is missing entirely —
    its section failed — the claims are rebuilt from the sites themselves rather than reporting
    a server with no IIS ports in use, which is the false negative this whole module exists to
    avoid.

    TAGS: iis-binding, port-conflict, stopped-site, partial-data
    """
    protocols = {
        (site.name.lower(), binding.port, binding.host_header.lower()): binding.protocol
        for site in sites
        for binding in site.bindings
    }
    entries = objects(ports_raw, "iisBindingPorts", context="ports")
    if not entries:
        return tuple(
            _binding_claim(
                site.name, site.state, binding.port, binding.host_header, binding.protocol
            )
            for site in sites
            for binding in site.bindings
            if binding.port > 0
        )

    claims: list[PortClaim] = []
    for entry in entries:
        context = "ports.iisBindingPorts"
        port = integer(entry, "port", context=context)
        if port <= 0:
            continue
        site_name = text(entry, "siteName", context=context)
        host_header = text(entry, "hostHeader", context=context)
        protocol = protocols.get((site_name.lower(), port, host_header.lower()), "http")
        state = run_state(text(entry, "siteState", context=context, default="unknown"))
        claims.append(_binding_claim(site_name, state, port, host_header, protocol))
    return tuple(claims)


def _binding_claim(
    site_name: str, state: RunState, port: int, host_header: str, protocol: str
) -> PortClaim:
    """
    Build one IIS-binding claim, naming the host header that shares the port.

    TAGS: iis-binding, port-conflict, host-header
    """
    detail = f"binding {host_header}" if host_header else "binding with no host header"
    return PortClaim(
        port=port,
        source=PortSource.IIS_BINDING,
        ip="*",
        protocol=protocol,
        owner=site_name,
        owner_state=state,
        detail=detail,
    )


def _url_group_claims(ports_raw: Mapping[str, Any]) -> tuple[PortClaim, ...]:
    """
    Claims from HTTP.sys URL groups — the only table that attributes a port to a real process.

    A PID of zero means netsh did not state the owner, not that process zero owns it. Resolving
    it through the process map yields "System Idle Process", which is a confident-sounding lie,
    so the owner is recorded as unattributed instead. The URL itself is correct either way, and
    the URL is what the union needs.

    TAGS: http-sys, url-group, port-conflict, process
    """
    claims: list[PortClaim] = []
    for entry in objects(ports_raw, "httpSysUrlGroups", context="ports"):
        context = "ports.httpSysUrlGroups"
        url = text(entry, "url", context=context)
        parsed = parse_http_sys_url(url)
        if parsed is None:
            continue
        pid = integer(entry, "pid", context=context)
        name = text(entry, "processName", context=context)
        claims.append(
            PortClaim(
                port=parsed.port,
                source=PortSource.HTTP_SYS_URL_GROUP,
                ip=parsed.host,
                protocol=parsed.scheme,
                owner=name if pid > 0 else "unattributed",
                owner_state=RunState.STARTED,
                detail=url,
            )
        )
    return tuple(claims)


def _url_acl_claims(ports_raw: Mapping[str, Any]) -> tuple[PortClaim, ...]:
    """
    Claims from URL ACL reservations, which grant the right to listen without listening.

    A reservation outlives the software that created it, so these are the claims that can be
    stale. They are recorded with an unknown owner state, which is what makes
    `PortClaim.is_live_conflict` report them as reservations rather than conflicts.

    TAGS: url-acl, http-sys, stale-reservation, port-conflict
    """
    claims: list[PortClaim] = []
    for entry in objects(ports_raw, "urlAcls", context="ports"):
        context = "ports.urlAcls"
        url = text(entry, "url", context=context)
        parsed = parse_http_sys_url(url)
        if parsed is None:
            continue
        users = strings(entry, "users", context=context)
        granted = f" (granted to {', '.join(users)})" if users else ""
        claims.append(
            PortClaim(
                port=parsed.port,
                source=PortSource.URL_ACL,
                ip=parsed.host,
                protocol=parsed.scheme,
                owner=users[0] if users else "",
                owner_state=RunState.UNKNOWN,
                detail=f"{url}{granted}",
            )
        )
    return tuple(claims)


def _tcp_listener_claims(
    ports_raw: Mapping[str, Any], http_sys_ports: frozenset[int] | set[int]
) -> tuple[PortClaim, ...]:
    """
    Claims from live listening sockets, with HTTP.sys named where it really is HTTP.sys.

    Everything fronted by HTTP.sys appears here as PID 4 (System), which would otherwise read as
    a stray service squatting on the port IIS needs. The relabelling is conditional on the URL
    group table agreeing that HTTP.sys fronts that port, because PID 4 also owns SMB on 445 and
    NetBIOS on 139 — calling those HTTP.sys would be a different lie.

    TAGS: tcp-listener, port-conflict, http-sys, process
    """
    claims: list[PortClaim] = []
    for entry in objects(ports_raw, "tcpListeners", context="ports"):
        context = "ports.tcpListeners"
        port = integer(entry, "port", context=context)
        if port <= 0:
            continue
        pid = integer(entry, "pid", context=context)
        name = text(entry, "processName", context=context)
        command = text(entry, "commandLine", context=context)
        owner = HTTP_SYS_OWNER if pid == HTTP_SYS_PID and port in http_sys_ports else name
        claims.append(
            PortClaim(
                port=port,
                source=PortSource.TCP_LISTENER,
                ip=text(entry, "address", context=context, default="*"),
                protocol="tcp",
                owner=owner or f"pid {pid}",
                owner_state=RunState.STARTED,
                detail=f"pid {pid} {command}".strip(),
            )
        )
    return tuple(claims)

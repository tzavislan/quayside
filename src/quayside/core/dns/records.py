"""
The DNS records a deployment needs, derived from what it asked IIS to bind.

A deployment can succeed in every respect the server can see and still be unreachable, because
the hostname in the binding does not point at this machine. Nothing in the inventory catches
that: preflight reads the server, and the record deciding where a browser goes lives with a
registrar somewhere else entirely.

This module is the "what should be true" half of that story, and it performs no I/O whatsoever.
It turns a spec's host headers plus the target's addresses into the rows an operator will be
typing into a registrar's control panel, and renders them as a table meant to be read beside that
panel rather than parsed.

Two derivations are worth knowing before reading the code.

**`www` follows the apex through a CNAME rather than a second address record.** When a deployment
binds both `example.com` and `www.example.com`, writing the address into two places means that
the next time the server moves, one of them is forgotten. The pair is detected from the requested
host headers alone, so no public-suffix knowledge is needed — the apex is already in the spec.

**The zone is a hint; the fully qualified name is the truth.** Registrar panels ask for a label
rather than the whole name, so a zone is derived from the common suffix of the requested hosts.
That derivation is right for `example.com` and wrong for a multi-part suffix such as `co.uk`,
which is why the table leads with the fully qualified name and offers the label second.

TAGS: dns, a-record, cname, host-header, deployment-spec, presentation, side-effect-free
LINKS:
- src/quayside/core/dns/resolver.py — the only module in this package that performs a lookup
- src/quayside/core/models/deployment.py — DeploymentSpec, whose bindings carry the host headers
- src/quayside/core/safety/checks/dns.py — compares these records against what actually resolves
- src/quayside/core/dns/README.md — why a DNS verdict is a warning and never a refusal
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum

from quayside.core.models import DeploymentSpec

__all__ = [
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
]

# Five minutes. Long enough that a browser is not re-resolving on every navigation, short enough
# that a mistake made during a cutover is corrected in coffee-break time rather than a working
# day. The operator is free to raise it once the move has settled.
DEFAULT_TTL_SECONDS = 300

# What registrars call the zone itself in their "Host" column.
APEX_LABEL = "@"

WWW_PREFIX = "www."

TABLE_COLUMNS: tuple[str, ...] = ("Type", "Name", "Value", "TTL")


class RecordType(Enum):
    """
    The three record kinds a deployment of this shape can require.

    No MX, TXT or NS: quayside puts a site on a port, and touching mail or delegation records
    would be reaching well outside what it can claim to know about a domain.

    TAGS: dns, a-record, cname, enum
    """

    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"

    @property
    def is_address(self) -> bool:
        """
        True for the record kinds whose value is a literal IP address.

        TAGS: dns, a-record
        """
        return self in (RecordType.A, RecordType.AAAA)


def _normalized_host(value: str) -> str:
    """
    A host header reduced to its comparison form: trimmed, lowercased, no trailing dot.

    A trailing dot makes a name absolute and is legal in a zone file, but IIS host headers and
    resolver answers are both written without one, so leaving it in place would make two
    spellings of the same name compare unequal.

    TAGS: dns, host-header, normalization
    """
    return value.strip().rstrip(".").casefold()


def host_headers(spec: DeploymentSpec) -> tuple[str, ...]:
    """
    Every distinct host header this deployment binds, in the order it first asks for one.

    Bindings with no host header are skipped rather than reported: a binding on `*:80:` answers
    whatever arrives on the port, so there is no name for DNS to be wrong about.

    TAGS: dns, host-header, deployment-spec, normalization
    """
    seen: list[str] = []
    for binding in spec.bindings or ():
        host = _normalized_host(binding.host_header)
        if host and host not in seen:
            seen.append(host)
    return tuple(seen)


@dataclass(frozen=True, slots=True)
class ServerAddresses:
    """
    Where this deployment target actually is, as addresses a record can point at.

    `source` says how the addresses were arrived at — a literal in the server profile, or a
    lookup of the profile's hostname — because "the record should say 203.0.113.10" is only
    trustworthy to somebody who knows where that number came from.

    TAGS: dns, server-profile, value-object, provenance
    """

    ipv4: tuple[str, ...] = ()
    ipv6: tuple[str, ...] = ()
    source: str = ""

    @property
    def all_addresses(self) -> tuple[str, ...]:
        """
        Every address of either family, IPv4 first.

        TAGS: dns, summary
        """
        return (*self.ipv4, *self.ipv6)

    @property
    def is_known(self) -> bool:
        """
        True when at least one address is known, so a record has a value to carry.

        TAGS: dns
        """
        return bool(self.ipv4 or self.ipv6)

    @classmethod
    def from_values(cls, values: Iterable[str], source: str = "") -> ServerAddresses:
        """
        Sort a mixed iterable of address literals into the two families, discarding non-addresses.

        Anything that is not a valid IP is dropped rather than raising. The two callers are a
        profile field a human typed and a resolver answer, and neither is worth an exception when
        the honest outcome is "no address is known for this target".

        TAGS: dns, factory, normalization, defensive
        """
        four: list[str] = []
        six: list[str] = []
        for value in values:
            text = value.strip()
            if not text:
                continue
            try:
                parsed = ipaddress.ip_address(text)
            except ValueError:
                continue
            bucket = four if parsed.version == 4 else six
            compact = str(parsed)
            if compact not in bucket:
                bucket.append(compact)
        return cls(ipv4=tuple(four), ipv6=tuple(six), source=source)


@dataclass(frozen=True, slots=True)
class DnsRecord:
    """
    One record the operator has to create, phrased the way a registrar's form asks for it.

    `reason` travels alongside because a table of four records with no explanation is a list of
    chores, while the same table saying which binding each row serves is something a person can
    check against what they meant to deploy.

    TAGS: dns, a-record, cname, value-object, presentation
    """

    name: str
    type: RecordType
    value: str
    reason: str = ""
    ttl_seconds: int = DEFAULT_TTL_SECONDS

    def host_label(self, zone: str) -> str:
        """
        The name as a registrar's "Host" box wants it: a label within the zone, or `@` for the zone.

        Falls back to the fully qualified name when the zone does not contain it, which is the
        honest answer for a record that belongs in a different zone entirely.

        TAGS: dns, presentation, host-header
        """
        target = _normalized_host(self.name)
        suffix = _normalized_host(zone)
        if not suffix:
            return target
        if target == suffix:
            return APEX_LABEL
        if target.endswith("." + suffix):
            return target[: -(len(suffix) + 1)]
        return target

    def as_row(self) -> tuple[str, str, str, str]:
        """
        The record as the four cells of a table row, in `TABLE_COLUMNS` order.

        TAGS: dns, presentation
        """
        return (self.type.value, self.name, self.value, str(self.ttl_seconds))


def _common_zone(hosts: Sequence[str]) -> str:
    """
    A best-effort zone for a set of host names, used only to shorten what is displayed.

    With more than one host the longest shared suffix is taken, which gets `example.com` right for
    `example.com` plus `www.example.com` and for any pair of subdomains. With a single host the
    last two labels are used.

    Both rules are wrong on a multi-part public suffix — `shop.example.co.uk` yields `co.uk` — and
    that is tolerable precisely because nothing depends on the answer. Records are created and
    compared by fully qualified name; the zone decides only whether a table shows `www` or
    `www.example.com`.

    TAGS: dns, normalization, presentation
    """
    cleaned = [host for host in (_normalized_host(item) for item in hosts) if host]
    if not cleaned:
        return ""
    if len(cleaned) > 1:
        shared: list[str] = []
        reversed_labels = [list(reversed(host.split("."))) for host in cleaned]
        # Not strict: the point is to stop at the shortest name, which is where the shared
        # suffix necessarily ends.
        for group in zip(*reversed_labels, strict=False):
            if len(set(group)) != 1:
                break
            shared.append(group[0])
        if len(shared) >= 2:
            return ".".join(reversed(shared))
        cleaned = [min(cleaned, key=lambda host: len(host.split(".")))]
    labels = cleaned[0].split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else cleaned[0]


@dataclass(frozen=True, slots=True)
class RequiredRecords:
    """
    Every record one deployment needs, plus the zone and the hosts nothing could be written for.

    `unaddressed` is not an error state. It is what this looks like before anybody has said where
    the server is — a profile holding a hostname nobody has resolved yet — and the page says so
    rather than printing a table of records with an empty Value column.

    TAGS: dns, aggregation, value-object, presentation
    """

    records: tuple[DnsRecord, ...] = ()
    zone: str = ""
    server: ServerAddresses = ServerAddresses()
    unaddressed: tuple[str, ...] = ()

    @property
    def hosts(self) -> tuple[str, ...]:
        """
        Every host this deployment needs DNS for, whether or not a record could be written.

        TAGS: dns, host-header, summary
        """
        named: list[str] = []
        for record in self.records:
            if record.name not in named:
                named.append(record.name)
        return (*named, *(host for host in self.unaddressed if host not in named))

    def records_for(self, host: str) -> tuple[DnsRecord, ...]:
        """
        Every record whose name is this host — an A and an AAAA are two records for one name.

        TAGS: dns, lookup
        """
        needle = _normalized_host(host)
        return tuple(record for record in self.records if _normalized_host(record.name) == needle)

    def expected_addresses(self, host: str) -> tuple[str, ...]:
        """
        The addresses this host should end up at, following a CNAME to whatever it points at.

        The alias is chased here because that is what a lookup of the name returns: the resolver
        follows the CNAME and answers with addresses, so comparing a CNAME's target hostname
        against a resolver answer would never match.

        TAGS: dns, cname, a-record, comparison
        """
        addresses: list[str] = []
        for record in self.records_for(host):
            if record.type.is_address:
                if record.value not in addresses:
                    addresses.append(record.value)
                continue
            for inherited in self.expected_addresses(record.value):
                if inherited not in addresses:
                    addresses.append(inherited)
        return tuple(addresses)

    def as_rows(self) -> tuple[tuple[str, str, str, str], ...]:
        """
        Every record as a table row, in `TABLE_COLUMNS` order.

        TAGS: dns, presentation
        """
        return tuple(record.as_row() for record in self.records)

    def as_table(self) -> str:
        """
        The records as a fixed-width block an operator can read beside a registrar's form.

        Column widths follow the content rather than a constant, because a table whose Value
        column is padded to forty characters wraps in the pane it is displayed in and stops being
        the thing it exists to be.

        TAGS: dns, presentation, ux
        """
        if not self.records:
            return ""
        rows = (TABLE_COLUMNS, *self.as_rows())
        widths = [max(len(row[index]) for row in rows) for index in range(len(TABLE_COLUMNS))]
        lines = []
        for row in rows:
            cells = [cell.ljust(widths[index]) for index, cell in enumerate(row)]
            lines.append("  ".join(cells).rstrip())
        return "\n".join(lines)


def _address_records(host: str, server: ServerAddresses, reason: str) -> list[DnsRecord]:
    """
    One A record per IPv4 address the server has, and one AAAA per IPv6 address.

    TAGS: dns, a-record, factory
    """
    records = [
        DnsRecord(name=host, type=RecordType.A, value=address, reason=reason)
        for address in server.ipv4
    ]
    records += [
        DnsRecord(name=host, type=RecordType.AAAA, value=address, reason=reason)
        for address in server.ipv6
    ]
    return records


def records_for_hosts(hosts: Sequence[str], server: ServerAddresses) -> RequiredRecords:
    """
    Work out every record a set of host names needs, given where the server is.

    A `www` host whose apex is also in the set becomes a CNAME onto that apex; every other host
    becomes an address record per family the server has. When the server's address is unknown no
    records are produced at all and every host is reported as unaddressed — a table of rows with
    an empty Value column reads as a tool that failed rather than as a question nobody has
    answered yet.

    Takes bare names rather than a spec so the DNS stage can answer for hosts an operator typed
    before any deployment has been described. Inventing a `DeploymentSpec` around two hostnames,
    with a site name and a deploy root nobody asked for, would put fictional values somewhere a
    later reader could mistake for a request.

    TAGS: dns, a-record, cname, side-effect-free
    """
    hosts = tuple(dict.fromkeys(filter(None, (_normalized_host(host) for host in hosts))))
    zone = _common_zone(hosts)
    if not hosts:
        return RequiredRecords(zone=zone, server=server)
    if not server.is_known:
        return RequiredRecords(zone=zone, server=server, unaddressed=hosts)

    known = set(hosts)
    records: list[DnsRecord] = []
    for host in hosts:
        apex = host[len(WWW_PREFIX) :] if host.startswith(WWW_PREFIX) else ""
        if apex and apex in known:
            records.append(
                DnsRecord(
                    name=host,
                    type=RecordType.CNAME,
                    value=apex,
                    reason=(
                        f"{host} follows {apex}; an alias keeps the address written in one place"
                    ),
                )
            )
            continue
        records.extend(_address_records(host, server, f"{host} answers on this server"))
    return RequiredRecords(records=tuple(records), zone=zone, server=server)


def required_records(spec: DeploymentSpec, server: ServerAddresses) -> RequiredRecords:
    """
    Every record one deployment needs, taken from the host headers it asks IIS to bind.

    TAGS: dns, deployment-spec, side-effect-free
    """
    return records_for_hosts(host_headers(spec), server)

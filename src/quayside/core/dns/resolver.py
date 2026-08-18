"""
Asking the system resolver where a name points, and reporting the answer without judging it.

The only module in this package that performs I/O, and the only one in the engine that talks to
anything other than the deployment target. Everything it learns is returned as data; the verdict
is somebody else's job.

**"Does not resolve" is an answer, not an error.** A name with no address record is the normal
state of a hostname the operator has not cut over yet, and it is the single most common thing
this code will see. Raising for it would force every caller into a try/except whose except branch
means "fine, actually", and the first caller to write `except Exception: pass` would also swallow
the case that matters — a resolver that is broken or unreachable, where the honest report is
"unknown" rather than "not pointed here". Those two outcomes are `unresolved` and `error`, and
they are kept apart all the way to the interface.

The timeout is enforced by abandoning the lookup rather than cancelling it. `getaddrinfo` is a
blocking call into Winsock with no cancellation and no timeout argument, and
`socket.setdefaulttimeout` does not reach it — that setting applies to socket operations, not to
name resolution. So the call runs on a daemon thread and the caller stops waiting; the thread
holds no lock, writes nothing a caller can see once the deadline passes, and is not joined at
interpreter exit. A resolver wedged behind an unreachable DNS server therefore costs one
abandoned thread rather than a frozen interface.

TAGS: dns, resolution, timeout, threading, error-handling, defensive
LINKS:
- src/quayside/core/dns/records.py — RequiredRecords, holding the addresses these are compared to
- src/quayside/core/safety/checks/dns.py — turns these results into a verdict, looking nothing up
- src/quayside/controllers/dns_controller.py — the one caller, which runs this off the GUI thread
- src/quayside/core/dns/README.md — why resolution happens in a controller and not inside a check
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from quayside.core.dns.records import RequiredRecords, ServerAddresses

__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "HostResolution",
    "Resolver",
    "by_host",
    "resolve_host",
    "resolve_required",
    "resolve_server_addresses",
]

# Long enough for a cold cache and a distant authoritative server, short enough that an operator
# who clicked a button gets an answer rather than wondering whether it registered.
DEFAULT_TIMEOUT_SECONDS = 5.0

# The getaddrinfo error codes that mean "the resolver worked and the name has no address". Read
# through getattr because the set is platform-dependent: Windows defines both, glibc defines
# EAI_NODATA only on some builds, and a missing constant must not turn a clean answer into an
# error. The negative values are the glibc spellings; the five-digit ones are Winsock's.
_NO_ADDRESS_CODES = frozenset(
    code
    for code in (
        getattr(socket, "EAI_NONAME", None),
        getattr(socket, "EAI_NODATA", None),
        getattr(socket, "EAI_ADDRFAMILY", None),
        -2,
        -5,
        11001,
        11004,
    )
    if code is not None
)


class Resolver(Protocol):
    """
    The shape of a single-name lookup, so the two aggregate helpers can be driven by a stand-in.

    `resolve_host` is the implementation. The protocol exists because everything above this
    module — the controller, the page, the tests behind both — has to be exercisable without
    reaching a real name server, and a suite whose result depends on the state of the internet is
    a suite that fails for reasons nobody can act on.

    TAGS: dns, resolution, protocol, test-infrastructure
    """

    def __call__(
        self,
        host: str,
        *,
        expected: Iterable[str] = (),
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> HostResolution:
        """
        Resolve one name and report what was found, without raising.

        TAGS: dns, resolution
        """
        ...


@dataclass(frozen=True, slots=True)
class HostResolution:
    """
    What one lookup found, kept as facts rather than as a conclusion.

    Three outcomes are distinguishable and must stay that way. `addresses` non-empty means the
    name resolves and the caller can compare. `unresolved` means the resolver answered and the
    name has nothing — the ordinary pre-cutover state. `error` non-empty means the lookup itself
    did not complete, so nothing at all is known; treating that as "not pointed here" would report
    a broken resolver as a DNS misconfiguration on a domain that may be perfectly correct.

    TAGS: dns, resolution, value-object, result
    """

    host: str
    addresses: tuple[str, ...] = ()
    expected: tuple[str, ...] = ()
    unresolved: bool = False
    error: str = ""
    elapsed_seconds: float = 0.0

    @property
    def lookup_failed(self) -> bool:
        """
        True when the lookup did not complete, so the answer is unknown rather than negative.

        TAGS: dns, resolution, error-handling
        """
        return bool(self.error)

    @property
    def resolves(self) -> bool:
        """
        True when the name has at least one address.

        TAGS: dns, resolution
        """
        return bool(self.addresses)

    @property
    def points_here(self) -> bool:
        """
        True when at least one address this name resolves to is one the deployment expects.

        Any overlap counts rather than an exact match, because a name may legitimately carry
        several address records — a second server, or an IPv6 address the profile does not know
        about — and demanding equality would report a working round-robin as misconfigured.

        TAGS: dns, resolution, comparison
        """
        return bool(self.expected) and bool(set(self.addresses) & set(self.expected))

    @property
    def points_elsewhere(self) -> bool:
        """
        True when the name resolves and none of what it resolves to is this server.

        TAGS: dns, resolution, comparison
        """
        return self.resolves and bool(self.expected) and not self.points_here

    @property
    def extra_addresses(self) -> tuple[str, ...]:
        """
        Addresses this name carries that the deployment did not expect, if any.

        TAGS: dns, resolution, comparison, summary
        """
        return tuple(address for address in self.addresses if address not in set(self.expected))

    @property
    def summary(self) -> str:
        """
        One phrase describing where this name currently points, for a table cell or a log line.

        TAGS: dns, resolution, presentation, summary
        """
        if self.lookup_failed:
            return f"lookup failed: {self.error}"
        if self.unresolved or not self.addresses:
            return "does not resolve"
        return ", ".join(self.addresses)


def _lookup(host: str) -> tuple[tuple[str, ...], bool, str]:
    """
    One blocking `getaddrinfo`, reduced to addresses, a not-found flag, and an error string.

    Ordering is preserved from the resolver's own answer rather than sorted: the order it returns
    is the order a client will try them in, and reordering here would misreport which address a
    browser actually reaches first.

    TAGS: dns, resolution, error-handling, defensive
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        if error.errno in _NO_ADDRESS_CODES:
            return (), True, ""
        return (), False, str(error).strip() or f"resolver error {error.errno}"
    except (OSError, UnicodeError) as error:
        # UnicodeError is what an over-long or non-encodable label raises before any query is
        # sent. It is a malformed name, not a missing one, so it belongs with the errors.
        return (), False, str(error).strip() or type(error).__name__

    found: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address and address not in found:
            found.append(address)
    return tuple(found), not found, ""


def resolve_host(
    host: str,
    *,
    expected: Iterable[str] = (),
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> HostResolution:
    """
    Resolve one name, never raising, and report what the deployment expected alongside it.

    The lookup runs on a daemon thread so the deadline can be honoured; see the module docstring
    for why abandoning it is the only option `getaddrinfo` leaves. A timeout is reported as an
    error rather than as "does not resolve", because a slow resolver says nothing whatsoever about
    where the name points.

    TAGS: dns, resolution, timeout, threading, defensive
    """
    wanted = tuple(dict.fromkeys(address for address in expected if address))
    name = host.strip().rstrip(".")
    if not name:
        return HostResolution(host=host, expected=wanted, error="no hostname was supplied")

    outcome: list[tuple[tuple[str, ...], bool, str]] = []
    worker = threading.Thread(
        target=lambda: outcome.append(_lookup(name)),
        name=f"quayside-dns-{name}",
        daemon=True,
    )
    started = time.monotonic()
    worker.start()
    worker.join(max(timeout, 0.0))
    elapsed = time.monotonic() - started

    if not outcome:
        return HostResolution(
            host=name,
            expected=wanted,
            error=f"the lookup did not answer within {timeout:g}s",
            elapsed_seconds=elapsed,
        )

    addresses, unresolved, error = outcome[0]
    return HostResolution(
        host=name,
        addresses=addresses,
        expected=wanted,
        unresolved=unresolved,
        error=error,
        elapsed_seconds=elapsed,
    )


def resolve_server_addresses(
    host: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    resolve: Resolver | None = None,
) -> ServerAddresses:
    """
    Work out the addresses a record for this deployment should point at.

    A profile whose host is already an address literal needs no lookup at all, and taking one
    would introduce a way for the tool to disagree with the thing the operator typed. Otherwise
    the profile's hostname is resolved, and its provenance is recorded so the page can say where
    the number came from.

    TAGS: dns, resolution, server-profile, provenance
    """
    name = host.strip().rstrip(".")
    if not name:
        return ServerAddresses(source="no server address is configured")

    literal = ServerAddresses.from_values([name], source=f"the server profile address {name}")
    if literal.is_known:
        return literal

    lookup = resolve if resolve is not None else resolve_host
    found = lookup(name, timeout=timeout)
    if found.lookup_failed:
        return ServerAddresses(source=f"{name} could not be resolved: {found.error}")
    if not found.resolves:
        return ServerAddresses(source=f"{name} does not resolve to an address")
    return ServerAddresses.from_values(found.addresses, source=f"a lookup of {name}")


def resolve_required(
    required: RequiredRecords,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    resolve: Resolver | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> tuple[HostResolution, ...]:
    """
    Resolve every host a deployment needs, in the order the records name them.

    Sequential rather than concurrent. There are rarely more than a handful of hosts, they are
    usually in the same zone and therefore behind one cache lookup after the first, and a progress
    line per name is more useful to somebody watching than a burst of parallel work that finishes
    in an order nobody can predict.

    TAGS: dns, resolution, aggregation, reporting
    """
    report = on_progress if on_progress is not None else _discard
    lookup = resolve if resolve is not None else resolve_host
    results: list[HostResolution] = []
    for host in required.hosts:
        report(f"Resolving {host} ...")
        found = lookup(host, expected=required.expected_addresses(host), timeout=timeout)
        report(f"{host}: {found.summary}")
        results.append(found)
    return tuple(results)


def _discard(line: str) -> None:
    """
    Swallow a progress line when the caller asked for no reporting.

    TAGS: dns, defaults
    """
    del line


def by_host(resolutions: Sequence[HostResolution]) -> dict[str, HostResolution]:
    """
    Index resolutions by their host name, which is the shape `CheckContext` carries them in.

    TAGS: dns, lookup, normalization
    """
    return {found.host.strip().rstrip(".").casefold(): found for found in resolutions}

"""
The queryable view over a snapshot's port claims: what is free, what collides, and on what evidence.

The parser produces one `PortClaim` per piece of evidence — a real server yields well over a
hundred — and this module is what turns that pile into answers. The one thing it must never do is
flatten the pile into a set of integers. Four mechanisms can spell for a port, and the operator's
next action is different for each of them:

- a **live listener** means another service owns the port right now, and the deployment needs a
  different one;
- a **stale URL ACL** is a permission entry that outlived whatever created it — one `netsh`
  command deletes it, and it never blocked anything;
- an **IIS binding on a stopped site** means the port is free this second and spoken for the
  moment somebody starts that site, which is one click away;
- a **proxy target** is a loopback port a site forwards to, and it appears in no binding table, no
  socket table and no HTTP.sys table at all.

So a claim keeps its provenance all the way to the answer. `PortStatus.IN_USE` is a hard failure;
`PortStatus.RESERVED` is a warning with a remedy attached. Collapsing the two would either block
deployments that are perfectly safe or, far worse, wave through one that is not.

Two further facts a naive check gets wrong are handled here. HTTP.sys fronts port 80 and 443 for
every IIS site on the box, so a live claim owned by HTTP.sys is *not* a conflict for a new IIS
binding — that is how nine sites share one port — while any other live listener on the same port
is fatal. And a port inside an `excludedPortRanges` block, which Hyper-V and WSL reserve in
bulk, refuses to bind with no error anybody can trace; that range is honoured even though nothing
in the snapshot claims those ports.

TAGS: port-conflict, union, stale-reservation, stopped-site, excluded-port-range, hyper-v, http-sys
LINKS:
- src/quayside/core/inventory/parsing/ports.py — builds the claims this reasons over
- src/quayside/core/inventory/parser.py — parse_excluded_port_ranges, the other input
- src/quayside/core/models/inventory.py — PortClaim.is_live_conflict and Binding.conflicts_with
- src/quayside/core/inventory/classify.py — is_proxy_target_claim, the proxy-target marker
- docs/inventory-schema.md — the four port tables and what each one misses
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum

from quayside.core import errors
from quayside.core.inventory.classify import is_proxy_target_claim
from quayside.core.inventory.parsing import HTTP_SYS_OWNER
from quayside.core.models import (
    Binding,
    BindingRequest,
    IisSite,
    InventorySnapshot,
    PortClaim,
    PortSource,
    RunState,
)

__all__ = [
    "DEFAULT_PROPOSAL_RANGE",
    "EPHEMERAL_PORT_FLOOR",
    "HIGHEST_PORT",
    "LOWEST_PORT",
    "BindingConflict",
    "ConflictKind",
    "PortAssessment",
    "PortRegistry",
    "PortStatus",
    "build_port_registry",
]

LOWEST_PORT = 1
HIGHEST_PORT = 65535

# Windows hands out dynamic client ports from 49152 upward, and it does so without consulting
# anything in this snapshot. A server port picked from that range works until the day an outbound
# connection gets there first, so nothing above this floor is ever proposed.
EPHEMERAL_PORT_FLOOR = 49152

# Where a loopback port for a new deployment is looked for. Above the 3000-4000 region, which is
# both the busiest neighbourhood on a Node-hosting server and the range Hyper-V reserves most
# often, and well below the ephemeral floor.
DEFAULT_PROPOSAL_RANGE = (8000, 8999)


class PortStatus(Enum):
    """
    What a snapshot says about one port, in the order of severity an operator cares about.

    `RESERVED` is the value that earns this enum its existence. A reserved port is claimed on
    paper with nothing behind it, so a deployment onto it is a warning with a remedy, not a
    refusal — and a registry that reported it as in use would send the operator hunting for a
    process that does not exist.

    TAGS: port-conflict, stale-reservation, severity, enum
    """

    FREE = "free"
    RESERVED = "reserved"
    IN_USE = "in_use"
    EXCLUDED = "excluded"

    @property
    def blocks_binding(self) -> bool:
        """
        True when a deployment must not take this port.

        TAGS: port-conflict, safety-check
        """
        return self in (PortStatus.IN_USE, PortStatus.EXCLUDED)

    @property
    def label(self) -> str:
        """
        A short phrase for the conflict table.

        TAGS: port-conflict, presentation
        """
        return {
            PortStatus.FREE: "free",
            PortStatus.RESERVED: "reserved, nothing listening",
            PortStatus.IN_USE: "in use",
            PortStatus.EXCLUDED: "inside a Windows reserved range",
        }[self]


class ConflictKind(Enum):
    """
    Why a proposed binding cannot be created, or what about it deserves a second look.

    TAGS: port-conflict, binding, safety-check, enum
    """

    DUPLICATE_BINDING = "duplicate_binding"
    FOREIGN_LISTENER = "foreign_listener"
    PROXY_TARGET = "proxy_target"
    EXCLUDED_RANGE = "excluded_range"
    RESERVATION = "reservation"

    @property
    def blocks_binding(self) -> bool:
        """
        True for the kinds that make the binding fail rather than merely warrant a warning.

        TAGS: port-conflict, severity
        """
        return self is not ConflictKind.RESERVATION


@dataclass(frozen=True, slots=True)
class PortAssessment:
    """
    Everything the snapshot knows about one port, with each piece of evidence still separable.

    The claims are split at construction rather than filtered on demand so that a caller cannot
    accidentally ask the shorter question. `live_conflicts` decides whether the port can be
    taken; `reservations` decides what the operator is told about it afterwards.

    TAGS: port-conflict, stale-reservation, evidence, value-object
    """

    port: int
    live_conflicts: tuple[PortClaim, ...] = ()
    reservations: tuple[PortClaim, ...] = ()
    excluded_range: tuple[int, int] | None = None

    @property
    def status(self) -> PortStatus:
        """
        The single verdict for this port, severity first.

        A live conflict outranks an excluded range because it names something an operator can go
        and look at, while an excluded range only says Windows will refuse the bind.

        TAGS: port-conflict, severity
        """
        if self.live_conflicts:
            return PortStatus.IN_USE
        if self.excluded_range is not None:
            return PortStatus.EXCLUDED
        if self.reservations:
            return PortStatus.RESERVED
        return PortStatus.FREE

    @property
    def is_free(self) -> bool:
        """
        True when nothing in the snapshot claims this port and Windows has not reserved it.

        TAGS: port-conflict
        """
        return self.status is PortStatus.FREE

    @property
    def stale_reservations(self) -> tuple[PortClaim, ...]:
        """
        The URL ACL entries on this port that nothing is listening behind.

        These are the claims with a one-command remedy, which is why they are separable from the
        rest: `netsh http delete urlacl` clears them, and nothing else in the estate changes.

        TAGS: url-acl, stale-reservation, remediation
        """
        if self.live_conflicts:
            return ()
        return tuple(claim for claim in self.reservations if claim.source is PortSource.URL_ACL)

    @property
    def configured_claims(self) -> tuple[PortClaim, ...]:
        """
        The claims that come from configuration rather than from a socket: stopped sites, proxies.

        A stopped site's binding and a reverse proxy's loopback target both describe a port that
        is free at this instant and spoken for again as soon as somebody starts the thing that
        owns it. Deploying onto one produces a conflict later, at the worst possible moment.

        TAGS: stopped-site, proxy-target, port-conflict
        """
        return tuple(
            claim for claim in self.reservations if claim.source is PortSource.IIS_BINDING
        )

    @property
    def summary(self) -> str:
        """
        One line naming the verdict and the evidence behind it.

        TAGS: port-conflict, presentation
        """
        holders = [claim.label for claim in (*self.live_conflicts, *self.reservations)]
        if self.excluded_range is not None:
            start, end = self.excluded_range
            holders.append(f"Windows reserves ports {start}-{end}")
        detail = "; ".join(holders) if holders else "no claim recorded"
        return f"port {self.port}: {self.status.label} ({detail})"


@dataclass(frozen=True, slots=True)
class BindingConflict:
    """
    One reason a proposed IIS binding would fail, or one thing about it worth reporting.

    The claim and the binding that produced the finding travel with it. A conflict table that
    says only "port 80 is taken" on a server where nine sites legitimately share port 80 is worse
    than no table at all.

    TAGS: port-conflict, binding, host-header, evidence, value-object
    """

    kind: ConflictKind
    port: int
    detail: str
    site_name: str = ""
    site_state: RunState = RunState.UNKNOWN
    claim: PortClaim | None = None
    binding: Binding | None = None

    @property
    def blocks_binding(self) -> bool:
        """
        True when this finding makes the binding impossible rather than merely notable.

        TAGS: port-conflict, severity
        """
        return self.kind.blocks_binding

    @property
    def label(self) -> str:
        """
        One line for the conflict table: what was found, and who owns it.

        TAGS: port-conflict, presentation
        """
        owner = f" — {self.site_name}" if self.site_name else ""
        state = f" ({self.site_state.value})" if self.site_name else ""
        return f"{self.detail}{owner}{state}"


class PortRegistry:
    """
    Every port claim in one snapshot, indexed by port and answerable without re-reading it.

    Built by `build_port_registry`; constructed directly only by a test that wants a specific
    shape. The registry is immutable and performs no I/O — it is a view over data the collector
    already returned, which is what lets a preflight check ask it a hundred questions without
    touching the server again.

    TAGS: port-conflict, union, lookup, snapshot, side-effect-free
    LINKS:
    - src/quayside/core/models/inventory.py — the PortClaim and Binding shapes it indexes
    """

    __slots__ = ("_by_port", "_claims", "_excluded", "_sites")

    def __init__(
        self,
        claims: Iterable[PortClaim],
        *,
        sites: Iterable[IisSite] = (),
        excluded_ranges: Iterable[tuple[int, int]] = (),
    ) -> None:
        self._claims = tuple(claims)
        self._sites = tuple(sites)
        self._excluded = _normalize_ranges(excluded_ranges)
        by_port: dict[int, list[PortClaim]] = {}
        for claim in self._claims:
            if LOWEST_PORT <= claim.port <= HIGHEST_PORT:
                by_port.setdefault(claim.port, []).append(claim)
        self._by_port = {port: tuple(items) for port, items in by_port.items()}

    def __repr__(self) -> str:
        return (
            f"PortRegistry({len(self._claims)} claims on {len(self._by_port)} ports, "
            f"{len(self._excluded)} excluded ranges)"
        )

    @property
    def claims(self) -> tuple[PortClaim, ...]:
        """
        Every claim the registry was built from, in the order the parser produced them.

        TAGS: port-conflict, lookup
        """
        return self._claims

    @property
    def excluded_ranges(self) -> tuple[tuple[int, int], ...]:
        """
        The Windows reserved port ranges this registry honours, normalised and sorted.

        TAGS: excluded-port-range, hyper-v
        """
        return self._excluded

    @property
    def claimed_ports(self) -> tuple[int, ...]:
        """
        Every port with at least one claim on it, ascending.

        TAGS: port-conflict, lookup
        """
        return tuple(sorted(self._by_port))

    def claims_for(self, port: int) -> tuple[PortClaim, ...]:
        """
        Every claim recorded on one port, live and reserved alike.

        TAGS: port-conflict, lookup
        """
        return self._by_port.get(port, ())

    def excluded_range_for(self, port: int) -> tuple[int, int] | None:
        """
        The Windows reserved range containing this port, or None when it is in none of them.

        A port inside one of these ranges refuses to bind and reports nothing an operator can act
        on, so the range is reported by name rather than as a bare refusal.

        TAGS: excluded-port-range, hyper-v, failure-messages
        """
        for start, end in self._excluded:
            if start <= port <= end:
                return (start, end)
        return None

    def assess(self, port: int) -> PortAssessment:
        """
        Judge one port: who holds it right now, who has it reserved, and what Windows thinks.

        This is the question a backend port is chosen by — the loopback port a Node process will
        listen on — as opposed to `conflicts_for`, which judges a public IIS binding.

        TAGS: port-conflict, stale-reservation, safety-check
        """
        _check_port(port)
        claims = self.claims_for(port)
        return PortAssessment(
            port=port,
            live_conflicts=tuple(claim for claim in claims if _holds_a_socket(claim)),
            reservations=tuple(claim for claim in claims if not _holds_a_socket(claim)),
            excluded_range=self.excluded_range_for(port),
        )

    def is_free(self, port: int) -> bool:
        """
        True when nothing claims this port and Windows has not reserved the range around it.

        TAGS: port-conflict
        """
        return self.assess(port).is_free

    def stale_reservations(self) -> tuple[PortClaim, ...]:
        """
        Every URL ACL in the snapshot with nothing listening behind it, across all ports.

        This is the list an operator can act on in bulk, and it is a warning rather than a
        finding against any particular deployment: the reservations were there before this tool
        arrived and blocking on them would refuse work that is perfectly safe.

        TAGS: url-acl, stale-reservation, reporting, remediation
        """
        stale: list[PortClaim] = []
        for port in self.claimed_ports:
            stale.extend(self.assess(port).stale_reservations)
        return tuple(stale)

    def conflicts_for(self, request: BindingRequest) -> tuple[BindingConflict, ...]:
        """
        Everything that stands between a proposed IIS binding and its creation.

        The findings are deliberately not the same as "is the port free". A duplicate binding is
        one IIS refuses outright, **whatever state its owner is in** — a stopped site keeps its
        bindings, so a duplicate created while it is down turns into a failure to start it later,
        blamed on whoever pressed the button. A live listener that is not HTTP.sys owns the port
        exclusively. A proxy target belongs to a neighbour that will come back for it. An excluded
        range refuses the bind invisibly. And everything left over is reported without blocking,
        because sharing port 80 across sites with distinct host headers is not a conflict — it is
        how IIS works, and a table that flagged it would be ignored within a day.

        TAGS: port-conflict, binding, host-header, stopped-site, safety-check
        LINKS:
        - src/quayside/core/models/inventory.py — Binding.conflicts_with, the IIS collision rule
        """
        _check_port(request.port)
        proposed = Binding(
            protocol=request.protocol,
            ip=request.ip,
            port=request.port,
            host_header=request.host_header,
            ssl_flags=request.ssl_flags,
        )
        duplicates = self._duplicate_bindings(proposed)
        found: list[BindingConflict] = [
            *self._excluded_conflict(request.port),
            *duplicates,
        ]
        already_named = {conflict.site_name.strip().lower() for conflict in duplicates}
        claims = self.claims_for(request.port)
        anything_live = any(claim.is_live_conflict for claim in claims)
        for claim in claims:
            if _names_a_reported_site(claim, already_named):
                continue
            conflict = _claim_conflict(claim, port_is_live=anything_live)
            if conflict is not None:
                found.append(conflict)
        return tuple(found)

    def is_http_sys_fronted(self, port: int) -> bool:
        """
        True when HTTP.sys itself holds this port, which is what lets IIS sites share it.

        TAGS: http-sys, port-conflict, url-group
        """
        return any(_is_http_sys(claim) for claim in self.claims_for(port))

    def propose_port(
        self,
        *,
        preferred: int = 0,
        start: int = DEFAULT_PROPOSAL_RANGE[0],
        end: int = DEFAULT_PROPOSAL_RANGE[1],
    ) -> int:
        """
        Pick a port nothing in the snapshot claims and Windows has not reserved.

        `preferred` is honoured when it is genuinely free, so a redeploy keeps the port it had
        last time; otherwise the search walks the range in order, which makes the result
        reproducible for the same snapshot. Ports at or above the ephemeral floor are never
        returned even when the range asks for them — Windows allocates from there without
        reference to anything this snapshot can see.

        Raises `PlanError` rather than returning a sentinel when the whole range is spoken for: a
        caller that treated a zero as a port would produce a `web.config` that binds every port.

        TAGS: port-conflict, planning, excluded-port-range, defaults
        """
        if preferred and self._is_proposable(preferred):
            return preferred
        for port in range(max(start, LOWEST_PORT), min(end, EPHEMERAL_PORT_FLOOR - 1) + 1):
            if self._is_proposable(port):
                return port
        raise errors.PlanError(
            f"No free port between {start} and {end}: every port in that range is claimed by an "
            "existing site, a live listener, a reservation, or a Windows excluded range. Widen "
            "the range or clear a stale reservation first."
        )

    def _is_proposable(self, port: int) -> bool:
        """
        True when a port may be handed out: free, in range, and below the ephemeral floor.

        Reserved ports are refused here even though they block nothing today, because proposing
        one would hand the operator a warning they did not have to accept.

        TAGS: port-conflict, defaults
        """
        if not LOWEST_PORT <= port < EPHEMERAL_PORT_FLOOR:
            return False
        return self.assess(port).is_free

    def _excluded_conflict(self, port: int) -> tuple[BindingConflict, ...]:
        """
        The excluded-range finding for a port, or nothing when it cannot be one.

        Windows lists a port as excluded for two unrelated reasons, and only one of them is a
        barrier. Hyper-V and WinNAT reserve blocks nothing may bind into — the case this finding
        exists for. But a port HTTP.sys already holds is *also* listed there, which on a web
        server means 80 and 443 are excluded on every machine this tool will ever touch. Treating
        that as a barrier would refuse the most ordinary deployment there is, so the exclusion is
        reported only where HTTP.sys is not already fronting the port.

        TAGS: excluded-port-range, hyper-v, http-sys, defensive
        """
        window = self.excluded_range_for(port)
        if window is None or self.is_http_sys_fronted(port):
            return ()
        start, end = window
        return (
            BindingConflict(
                kind=ConflictKind.EXCLUDED_RANGE,
                port=port,
                detail=(
                    f"Windows reserves ports {start}-{end}; a bind inside that range fails with "
                    "no error that names a cause"
                ),
            ),
        )

    def _duplicate_bindings(self, proposed: Binding) -> tuple[BindingConflict, ...]:
        """
        The existing bindings IIS would refuse to hold alongside the proposed one.

        Stopped sites are included on purpose. This is the failure the crowded-server fixture was
        kept for: two sites both bound to `*:80:api.example.com`, one started and one stopped, and
        the stopped one cannot be started again while the other holds it.

        TAGS: binding, host-header, stopped-site, port-conflict
        """
        found: list[BindingConflict] = []
        for site in self._sites:
            for binding in site.bindings:
                if not binding.conflicts_with(proposed):
                    continue
                where = binding.host_header or "no host header"
                found.append(
                    BindingConflict(
                        kind=ConflictKind.DUPLICATE_BINDING,
                        port=binding.port,
                        detail=f"an existing binding already claims {binding.binding_information}"
                        f" ({where})",
                        site_name=site.name,
                        site_state=site.state,
                        binding=binding,
                    )
                )
        return tuple(found)


def build_port_registry(
    snapshot: InventorySnapshot,
    *,
    excluded_ranges: Sequence[tuple[int, int]] = (),
) -> PortRegistry:
    """
    Build the registry for one snapshot, optionally honouring the Windows reserved ranges.

    The ranges are passed separately because `InventorySnapshot` has no field for them: they are
    a property of Windows rather than of IIS, and the model predates them. A caller that still
    holds the raw collector document reads them with `parse_excluded_port_ranges` and hands them
    over here; one that does not gets a registry that is correct about everything else and silent
    about Hyper-V.

    TAGS: port-conflict, union, factory, excluded-port-range
    LINKS:
    - src/quayside/core/inventory/parser.py — parse_excluded_port_ranges produces the ranges
    """
    return PortRegistry(
        snapshot.port_claims,
        sites=snapshot.sites,
        excluded_ranges=excluded_ranges,
    )


def _normalize_ranges(ranges: Iterable[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    """
    Clamp, order and sort the excluded ranges so a lookup can trust their shape.

    A range reported backwards or partly outside the port space is repaired rather than dropped:
    the reservation is real, and discarding it would report a port as free that will not bind.

    TAGS: excluded-port-range, normalization, defensive
    """
    cleaned: list[tuple[int, int]] = []
    for first, second in ranges:
        start, end = (first, second) if first <= second else (second, first)
        start = max(start, LOWEST_PORT)
        end = min(end, HIGHEST_PORT)
        if start <= end:
            cleaned.append((start, end))
    return tuple(sorted(set(cleaned)))


def _check_port(port: int) -> None:
    """
    Reject a port outside the TCP range before it can be silently treated as free.

    TAGS: port-conflict, validation
    """
    if not LOWEST_PORT <= port <= HIGHEST_PORT:
        raise ValueError(f"port must be between {LOWEST_PORT} and {HIGHEST_PORT}, got {port}")


def _holds_a_socket(claim: PortClaim) -> bool:
    """
    True when this claim means something is bound to the port at this instant.

    `PortClaim.is_live_conflict` answers almost this question and is used for everything except
    one case. A proxy target rides on the IIS-binding source, so a *running* site that forwards to
    a loopback port reads as live there — yet the site holds no socket on that port at all; its
    backend does, and the backend appears separately in the listener table. Counting the forward
    as a socket would report the port as in use on a server where nothing is listening, and hide
    the fact that what really claims it is a piece of configuration.

    TAGS: port-conflict, proxy-target, stopped-site, evidence
    """
    if is_proxy_target_claim(claim):
        return False
    return claim.is_live_conflict


def _names_a_reported_site(claim: PortClaim, already_named: set[str]) -> bool:
    """
    True when a claim only repeats a site already reported as a duplicate binding.

    The IIS binding table and the site table describe the same binding from two directions, so
    without this the same stopped site appears twice in one conflict list — once as the blocking
    duplicate and once as a reservation, which reads as two separate problems.

    TAGS: port-conflict, binding, reporting
    """
    if claim.source is not PortSource.IIS_BINDING or is_proxy_target_claim(claim):
        return False
    return claim.owner.strip().lower() in already_named


def _is_http_sys(claim: PortClaim) -> bool:
    """
    True when a claim is HTTP.sys itself rather than an independent process.

    HTTP.sys holds 80 and 443 on behalf of every IIS site on the machine, so its claim is not a
    conflict for a new IIS binding — it is the mechanism that makes shared ports work. The socket
    table credits it to the System process, and the parser relabels it only where the URL group
    table agrees HTTP.sys really is fronting that port; this reads the result of that decision.

    TAGS: http-sys, port-conflict, url-group
    """
    if claim.source is PortSource.HTTP_SYS_URL_GROUP:
        return True
    return claim.source is PortSource.TCP_LISTENER and claim.owner.strip() == HTTP_SYS_OWNER


def _claim_conflict(claim: PortClaim, *, port_is_live: bool) -> BindingConflict | None:
    """
    Turn one claim on the requested port into a finding, or into nothing at all.

    Nothing is the interesting case. An HTTP.sys claim and another site's binding on a different
    host header are both expected on a busy server, and reporting them would bury the one finding
    that matters under a page of noise.

    `port_is_live` decides how a reservation is worded, and it is the whole stale-versus-live
    distinction in one flag: a URL ACL on a port nothing is listening on is dead paperwork with a
    one-command remedy, while the identical entry on WinRM's port is simply how that service
    declares itself.

    TAGS: port-conflict, http-sys, host-header, stale-reservation, reporting
    """
    if _is_http_sys(claim):
        return None
    if is_proxy_target_claim(claim):
        return BindingConflict(
            kind=ConflictKind.PROXY_TARGET,
            port=claim.port,
            detail=(
                f"a site forwards requests to this port; taking it breaks that site the next "
                f"time its backend restarts ({claim.detail})"
            ),
            site_name=claim.owner,
            site_state=claim.owner_state,
            claim=claim,
        )
    if claim.is_live_conflict:
        if claim.source is PortSource.IIS_BINDING:
            return None
        return BindingConflict(
            kind=ConflictKind.FOREIGN_LISTENER,
            port=claim.port,
            detail=f"{claim.owner or 'an unnamed process'} is listening on this port right now",
            claim=claim,
        )
    return BindingConflict(
        kind=ConflictKind.RESERVATION,
        port=claim.port,
        detail=_reservation_detail(claim, port_is_live=port_is_live),
        site_name=claim.owner if claim.source is PortSource.IIS_BINDING else "",
        site_state=claim.owner_state,
        claim=claim,
    )


def _reservation_detail(claim: PortClaim, *, port_is_live: bool) -> str:
    """
    Phrase a non-live claim as the thing an operator would have to deal with.

    A URL ACL is worded two ways for one reason: on an idle port it is dead paperwork that one
    `netsh http delete urlacl` removes, and on a port something is serving from it is that
    service declaring itself. The same row of the same table means opposite things depending on
    what else is on the port, and an operator told the wrong one goes looking for a process that
    is not there.

    TAGS: port-conflict, url-acl, stale-reservation, presentation, failure-messages
    """
    if claim.source is PortSource.URL_ACL:
        if port_is_live:
            return f"an HTTP.sys URL ACL also reserves this port ({claim.detail})"
        return (
            f"an HTTP.sys URL ACL reserves this port with nothing listening behind it "
            f"({claim.detail})"
        )
    return f"configuration claims this port but nothing holds it now ({claim.detail})"

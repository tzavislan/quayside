"""
Reading a server's own account of itself, and turning it into rows a table can draw.

This module owns both halves of the inventory stage: it runs the read-only collector on a pool
thread, and it decides what every cell of every table says. Neither of those belongs in a widget.
The page below it receives `TableModel` objects made of plain strings and severity names, so the
question "is this site somebody else's?" is answered here, once, where it can be tested with no
display — and the widget that draws the answer cannot get it wrong.

Three decisions are load-bearing.

**The collector's stdout is never logged.** `Transport.run_ps` will stream output line by line, and
the collector's output is one JSON document thousands of lines long. Wiring the progress callback
into the transport would push that whole document through the log pane on every refresh. The
callback carries status lines written here instead.

**Provenance survives into the table.** A port row is built per `PortClaim`, not per port, and its
status column distinguishes a live listener from a URL ACL nothing is behind, from a binding a
stopped site will reclaim, from the loopback port a reverse proxy forwards to. Those four have four
different remedies, and a table that collapsed them would destroy the only information the operator
came to this page for.

**Age is shown, not assumed.** A snapshot older than `STALE_AFTER` says so in the header, because a
plan built from a stale picture describes a server that may no longer exist. That window is tighter
than the engine's one-hour cache bound on purpose: the cache is deciding whether a stored document
may be reused, and this is deciding whether a person should trust the table in front of them.

TAGS: controllers, inventory, snapshot, port-conflict, ownership-registry, presentation, gui
LINKS:
- src/quayside/controllers/app_controller.py — supplies the transport, the worker pool and the log
- src/quayside/controllers/workers.py — the signals a refresh reports through
- src/quayside/core/inventory/__init__.py — parse_inventory, build_port_registry, the classifier
- src/quayside/core/models/inventory.py — the shapes every row here is rendered from
- src/quayside/core/safety/ownership.py — the registry the ownership badge is read from
- src/quayside/ui/pages/inventory_page.py — the page that draws these tables
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from PySide6.QtCore import QObject, Qt, QTimer, Signal

from quayside.controllers.app_controller import AppController
from quayside.controllers.workers import WorkerSignals
from quayside.core import errors
from quayside.core.inventory import (
    FRESH_WITHIN,
    Freshness,
    FreshnessPolicy,
    PortRegistry,
    adoption_blocker,
    build_port_registry,
    describe_pattern,
    is_adoptable,
    is_proxy_target_claim,
    parse_excluded_port_ranges,
    parse_inventory,
)
from quayside.core.models import (
    AppPool,
    Certificate,
    IisSite,
    InventorySnapshot,
    PortClaim,
    PortSource,
    RunState,
    normalize_windows_path,
)
from quayside.core.safety import OwnershipRegistry
from quayside.core.transport import Transport

__all__ = [
    "AGE_TICK_MS",
    "CERT_CRITICAL_DAYS",
    "CERT_WATCH_DAYS",
    "COLLECTOR_COMMAND",
    "COLLECTOR_TIMEOUT_S",
    "DISPLAY_FRESHNESS",
    "REMOTE_COLLECTOR_PATH",
    "STALE_AFTER",
    "TABLE_KEYS",
    "TABLE_SPECS",
    "TIPS",
    "Cell",
    "CollectedInventory",
    "InventoryController",
    "TableModel",
    "build_tables",
    "certificate_table",
    "collect_snapshot",
    "describe_age",
    "empty_tables",
    "expiry_severity",
    "node_table",
    "pool_table",
    "port_table",
    "site_table",
    "snapshot_age",
    "staleness_note",
]

# Where the collector is staged on a prepared server. `docs/server-prep.md` and
# `scripts/fetch-inventory.ps1` put it there; the simulated transport recognises any command naming
# `inventory.ps1`, so the modelled estate answers this exact string too.
REMOTE_COLLECTOR_PATH = r"C:\quayside\tools\inventory.ps1"
COLLECTOR_COMMAND = f"& '{REMOTE_COLLECTOR_PATH}'"

# The collector walks IIS, HTTP.sys, the certificate store and the process table on a box that is
# serving live traffic. It is the one command in the tool routinely slower than the transport's own
# five-minute default, so it carries its own budget.
COLLECTOR_TIMEOUT_S = 600.0

# Past this, the header stops describing the snapshot's age and starts calling it stale.
STALE_AFTER = timedelta(minutes=15)

DISPLAY_FRESHNESS = FreshnessPolicy(fresh_within=FRESH_WITHIN, usable_within=STALE_AFTER)

# How often the age line is recomputed. A snapshot does not change, but its age does, and an
# operator who left this page open for twenty minutes must not still be told it is current.
AGE_TICK_MS = 30_000

# Mirrors CERT_EXPIRY_WARN_DAYS in core/safety/checks/collision.py: what preflight would warn
# about, this page has already coloured. The second threshold has no engine counterpart — it is
# here so a certificate two months out is visible while there is still time to renew it calmly.
CERT_CRITICAL_DAYS = 30
CERT_WATCH_DAYS = 60

# Severity names, matching the keys `ui.theme.severity_color` understands. Strings rather than the
# engine's `Severity` enum, so no widget has to import the engine in order to colour a cell.
OK = "pass"
WARN = "warn"
FAIL = "fail"
INFO = "info"
PLAIN = ""

# Title and columns per tab, in one place: the builders and the empty-state models both read them,
# so a renamed column cannot appear in the populated table and not in the empty one.
TABLE_SPECS: dict[str, tuple[str, tuple[str, ...]]] = {
    "sites": ("Sites", ("Site", "State", "Bindings", "Hosting pattern", "Ownership")),
    "pools": ("App pools", ("Pool", "State", "Runtime", "Identity", "Sites")),
    "certificates": ("Certificates", ("Subject", "Expires", "Remaining", "HTTP.sys binding")),
    "ports": ("Ports", ("Port", "Source", "Status", "Owner", "Address")),
    "node": ("Node", ("Kind", "Name", "State", "Path or command line")),
}

TABLE_KEYS = tuple(TABLE_SPECS)

# The owner the parser credits an HTTP.sys-fronted socket to. Spelled out here rather than
# imported: `core/inventory/parsing/` states that `parser.py` is its only intended caller, and
# reaching into it from the controller layer would cost more than one string in two places.
HTTP_SYS_OWNER = "HTTP.sys"

# Every fixed tooltip on the page, gathered so the prose an operator reads under the cursor can be
# reviewed as one voice rather than found a sentence at a time across nine builders. Tooltips that
# quote a specific object — a path, a blocker, a list of sites — are composed where they are used.
TIPS: dict[str, str] = {
    "stopped": "A stopped site keeps its bindings and reclaims its ports the moment it is started.",
    "unknown_state": "IIS reported no run state for this object. Treat it as running.",
    "no_binding": "This site answers on no binding at all.",
    "owned": "Created or adopted by this tool, and recorded in the ownership registry.",
    "adoptable": "Hosted by HttpPlatformHandler, so adoptable — by explicit typed confirmation.",
    "no_managed": "An empty managedRuntimeVersion: what .NET Core and Node sites both use.",
    "classic": "Classic .NET. Not a pool a Node site can run in.",
    "shared_pool": "Recycling it restarts every one of them: a server-global act, not a local one.",
    "no_expiry": "The collector read no expiry date for this certificate.",
    "unbound_cert": "In the machine store, but no HTTP.sys binding uses it.",
    "catch_all": "Includes the machine-wide binding, which serves every HTTPS site without SNI.",
    "live_port": "Something other than HTTP.sys holds this port right now.",
    "http_sys": "HTTP.sys fronts this port for every IIS site: how they share it, not a conflict.",
    "stale_acl": "A stale URL ACL. `netsh http delete urlacl` clears it; nothing else changes.",
    "stopped_port": "Free this second, and taken again the moment somebody starts that site.",
    "proxy_port": "A loopback port a reverse proxy forwards to. No other table on the box has it.",
    "node_path": "What `node` resolves to through PATH. A deployment pins an absolute path.",
    "nvm": "`nvm use` swaps the interpreter for every service on this box, so it is banned here.",
}

_MINUTE = 60
_HOUR = 3600
_DAY = 86400

# Larger than any plausible certificate lifetime, so a missing expiry sorts last rather than first.
_NO_EXPIRY_SORT = 10**6


@dataclass(frozen=True, slots=True)
class Cell:
    """
    One table cell: what it says, how alarming it is, and what its tooltip explains.

    `severity` is a name the theme resolves to a colour, and an empty one means ordinary body
    text. `sort_key` exists because a column of ports sorted as text puts 443 after 3000; when it
    is None the cell sorts by its own text.

    TAGS: controllers, presentation, value-object
    """

    text: str
    severity: str = PLAIN
    tooltip: str = ""
    sort_key: Any = None


@dataclass(frozen=True, slots=True)
class TableModel:
    """
    One tab's worth of evidence: its columns, its rows, and the sentence above them.

    `note` is the summary an operator reads before any individual row — "120 claims across 41
    ports, 23 of them reservations nothing is behind" — and `empty_note` is what the tab says when
    there is nothing to show, which is never the same sentence as silence.

    TAGS: controllers, presentation, aggregation, value-object
    """

    key: str
    title: str
    columns: tuple[str, ...]
    rows: tuple[tuple[Cell, ...], ...] = ()
    note: str = ""
    empty_note: str = ""

    @property
    def row_count(self) -> int:
        """
        How many rows this table holds.

        TAGS: controllers, summary
        """
        return len(self.rows)


@dataclass(frozen=True, slots=True)
class CollectedInventory:
    """
    What one collector run produced: the snapshot, and the Windows reserved ranges beside it.

    The ranges travel separately because `InventorySnapshot` has no field for them — they are a
    property of Windows rather than of IIS — and they are read out of the same document rather
    than from a second command, so they cannot describe a different moment than the snapshot does.

    TAGS: controllers, inventory, excluded-port-range, value-object
    """

    snapshot: InventorySnapshot
    excluded_ranges: tuple[tuple[int, int], ...] = ()


def _discard(line: str) -> None:
    """
    Swallow a progress line when the caller asked for no reporting.

    TAGS: controllers, defaults
    """
    del line


def _model(key: str, rows: Sequence[tuple[Cell, ...]], note: str, empty: str) -> TableModel:
    """
    Assemble one tab's model, taking its title and columns from `TABLE_SPECS`.

    TAGS: controllers, presentation, factory
    """
    title, columns = TABLE_SPECS[key]
    return TableModel(key, title, columns, tuple(rows), note, empty)


def collect_snapshot(
    transport: Transport,
    *,
    server_profile_id: str = "",
    on_progress: Callable[[str], None] | None = None,
) -> CollectedInventory:
    """
    Run the read-only collector on a server and parse what it returned.

    This is the whole of the inventory stage's work, written as a plain call so that it runs on a
    pool thread knowing nothing about Qt. It mutates nothing: the command it sends is the
    collector, which a meta test proves calls no mutating verb.

    `on_progress` receives status lines only. It is deliberately *not* handed to `run_ps` — see the
    module docstring; the collector's stdout is the document itself.

    Raises `RemoteExecutionError` when the collector could not run, and `InventoryError` when it
    ran and returned something that is not a document. Neither is answered with an empty snapshot,
    which would read as a server with nothing on it.

    TAGS: controllers, inventory, collector, read-only, execution
    LINKS:
    - src/quayside/core/inventory/parser.py — the parser this hands the document to
    """
    report = on_progress if on_progress is not None else _discard
    report(f"Running the read-only collector at {REMOTE_COLLECTOR_PATH} ...")

    result = transport.run_ps(COLLECTOR_COMMAND, timeout=COLLECTOR_TIMEOUT_S)
    result.raise_for_status("collect the server inventory")

    try:
        document = json.loads(result.stdout)
    except ValueError as exc:
        head = result.stdout.strip().splitlines()[:1]
        raise errors.InventoryError(
            "The collector ran but did not return a JSON document. Its output began: "
            f"{head[0] if head else '(nothing at all)'}"
        ) from exc

    snapshot = parse_inventory(document, server_profile_id=server_profile_id,
                               transport=transport.name)
    report(
        f"Collected {len(snapshot.sites)} sites, {len(snapshot.app_pools)} application pools, "
        f"{len(snapshot.certificates)} certificates and {len(snapshot.port_claims)} port claims "
        f"in {result.duration_s:.1f}s."
    )
    for failure in snapshot.errors:
        report(f"  section not collected — {failure.label}")
    return CollectedInventory(snapshot, parse_excluded_port_ranges(document))


# --------------------------------------------------------------------------------------
# Age and staleness
# --------------------------------------------------------------------------------------


def snapshot_age(snapshot: InventorySnapshot, now: datetime | None = None) -> timedelta:
    """
    How long ago the collector ran, measured from `collected_at` and never from a file's mtime.

    A snapshot collected an hour ago and read out of a cache one second ago is an hour old.

    TAGS: controllers, inventory, timestamp
    """
    moment = now if now is not None else datetime.now(timezone.utc)
    collected = snapshot.collected_at
    if collected.tzinfo is None:
        collected = collected.replace(tzinfo=timezone.utc)
    return moment - collected


def describe_age(age: timedelta) -> str:
    """
    Phrase an age the way a person says it: "just now", "12 minutes ago", "3 hours ago".

    A future timestamp reads as "just now" rather than as a negative duration. Clock skew between
    a workstation and a server is ordinary and is not something to alarm an operator about.

    TAGS: controllers, presentation, timestamp
    """
    seconds = age.total_seconds()
    if seconds < _MINUTE:
        return "just now"
    for ceiling, size, unit in ((_HOUR, _MINUTE, "minute"), (_DAY, _HOUR, "hour")):
        if seconds < ceiling:
            count = int(seconds // size)
            return f"{count} {unit}{'s' if count != 1 else ''} ago"
    days = int(seconds // _DAY)
    return f"{days} day{'s' if days != 1 else ''} ago"


def staleness_note(
    snapshot: InventorySnapshot | None, now: datetime | None = None
) -> tuple[str, str]:
    """
    The header's age sentence, and the severity it should be drawn in.

    A stale snapshot says the word rather than only its age, because "collected 42 minutes ago" is
    a fact an operator can read straight past and "stale" is one they cannot.

    TAGS: controllers, inventory, presentation, staleness
    """
    if snapshot is None:
        return ("No inventory collected yet.", INFO)

    age = snapshot_age(snapshot, now)
    freshness = DISPLAY_FRESHNESS.classify(age)
    phrase = describe_age(age)
    if freshness is Freshness.STALE:
        return (f"Collected {phrase} — stale. Read the server again before planning.", FAIL)
    if freshness is Freshness.AGING:
        return (f"Collected {phrase} — confirm it is current before applying anything.", WARN)
    return (f"Collected {phrase}.", OK)


# --------------------------------------------------------------------------------------
# Sites
# --------------------------------------------------------------------------------------


def _state_cell(state: RunState) -> Cell:
    """
    Render a start/stop state, saying what a stopped or unreported one actually implies.

    TAGS: controllers, run-state, stopped-site, presentation
    """
    if state is RunState.STOPPED:
        return Cell("Stopped", WARN, TIPS["stopped"], sort_key=1)
    if state is RunState.UNKNOWN:
        return Cell("Unknown", INFO, TIPS["unknown_state"], sort_key=2)
    return Cell(state.value.capitalize(), PLAIN, sort_key=0 if state.is_running else 3)


def _bindings_cell(site: IisSite) -> Cell:
    """
    Every binding on one line, with the TLS detail moved into the tooltip.

    TAGS: controllers, binding, sni, presentation
    """
    if not site.bindings:
        return Cell("none", INFO, TIPS["no_binding"])

    short = "; ".join(f"{b.protocol} {b.binding_information}" for b in site.bindings)
    detail: list[str] = []
    for binding in site.bindings:
        scope = ""
        if binding.is_https:
            scope = " — SNI" if binding.is_sni_secured else " — IP-based, not scoped to a host"
        detail.append(f"{binding.protocol} {binding.binding_information}{scope}")
    return Cell(short, PLAIN, "\n".join(detail))


def _pattern_cell(site: IisSite, proxy_ports: Sequence[int]) -> Cell:
    """
    How the site is hosted, with a reverse proxy's loopback port named rather than implied.

    The loopback port is the point of this column. It appears in no binding table, no socket table
    and no HTTP.sys table, so a deployment that had not read it here would happily land on it.

    TAGS: controllers, hosting-pattern, proxy-target, presentation
    """
    text = describe_pattern(site.hosting_pattern)
    if proxy_ports:
        ports = ", ".join(str(port) for port in sorted(proxy_ports))
        tip = f"Forwards to loopback port {ports}, harvested from this site's rewrite rules."
        return Cell(f"{text} -> {ports}", INFO, tip)
    return Cell(text, INFO if site.hosting_pattern.hosts_node else PLAIN, text)


def _ownership_cell(site: IisSite, ownership: OwnershipRegistry) -> Cell:
    """
    The badge saying whether this tool may touch the site, and why not when it may not.

    Everything this tool did not create reads as read-only. That is the conservative answer and
    the only safe one: the estate belongs to somebody whose business is running on it.

    TAGS: controllers, ownership-registry, safety, presentation
    """
    if ownership.owns_site(site.name):
        return Cell("quayside", OK, TIPS["owned"], sort_key=0)
    if is_adoptable(site.hosting_pattern):
        return Cell("read-only — adoptable", WARN, TIPS["adoptable"], sort_key=1)
    blocker = adoption_blocker(site.hosting_pattern)
    return Cell("read-only", WARN, f"Not adoptable: {blocker}", sort_key=2)


def _proxy_ports_by_site(snapshot: InventorySnapshot) -> dict[str, list[int]]:
    """
    Map each site to the loopback ports its own configuration forwards to.

    TAGS: controllers, proxy-target, port-conflict, lookup
    """
    found: dict[str, list[int]] = {}
    for claim in snapshot.port_claims:
        if is_proxy_target_claim(claim) and claim.owner:
            found.setdefault(claim.owner, []).append(claim.port)
    return found


def site_table(snapshot: InventorySnapshot, ownership: OwnershipRegistry) -> TableModel:
    """
    The Sites tab: what is on this server, how each site is hosted, and whose it is.

    TAGS: controllers, site, iis, hosting-pattern, ownership-registry, presentation
    """
    proxy_ports = _proxy_ports_by_site(snapshot)
    rows: list[tuple[Cell, ...]] = []
    owned = 0
    for site in snapshot.sites:
        badge = _ownership_cell(site, ownership)
        owned += 1 if badge.severity == OK else 0
        rows.append((
            Cell(site.name, PLAIN, f"Physical path: {site.physical_path or 'not reported'}"),
            _state_cell(site.state),
            _bindings_cell(site),
            _pattern_cell(site, proxy_ports.get(site.name, ())),
            badge,
        ))

    stopped = sum(1 for site in snapshot.sites if site.state is RunState.STOPPED)
    note = (
        f"{len(snapshot.sites)} sites — {owned} owned by quayside, "
        f"{len(snapshot.sites) - owned} read-only"
    )
    note += f", {stopped} stopped but still holding their bindings." if stopped else "."
    return _model("sites", rows, note, "This server reports no IIS sites.")


# --------------------------------------------------------------------------------------
# Application pools
# --------------------------------------------------------------------------------------


def _runtime_cell(pool: AppPool) -> Cell:
    """
    The managed runtime, with the empty string spelled out as what IIS means by it.

    TAGS: controllers, app-pool, no-managed-code, presentation
    """
    if pool.is_no_managed_code:
        return Cell("No Managed Code", INFO, TIPS["no_managed"])
    return Cell(pool.managed_runtime_version, PLAIN, TIPS["classic"])


def _pool_sites_cell(snapshot: InventorySnapshot, pool: AppPool) -> Cell:
    """
    How many sites a pool carries, and why more than one changes the blast radius.

    TAGS: controllers, app-pool, risk, server-global, presentation
    """
    users = snapshot.sites_using_pool(pool.name)
    names = ", ".join(site.name for site in users) or "no site in this snapshot"
    severity = WARN if len(users) > 1 else PLAIN
    tip = f"{TIPS['shared_pool']} {names}." if len(users) > 1 else names
    return Cell(str(len(users)), severity, tip, sort_key=len(users))


def pool_table(snapshot: InventorySnapshot) -> TableModel:
    """
    The App pools tab, including how many sites each pool would take down if it were recycled.

    TAGS: controllers, app-pool, identity, no-managed-code, presentation
    """
    rows = [
        (
            Cell(pool.name),
            _state_cell(pool.state),
            _runtime_cell(pool),
            Cell(pool.identity_label, PLAIN, f"identityType: {pool.identity_type or 'unreported'}"),
            _pool_sites_cell(snapshot, pool),
        )
        for pool in snapshot.app_pools
    ]
    no_managed = sum(1 for pool in snapshot.app_pools if pool.is_no_managed_code)
    note = (
        f"{len(snapshot.app_pools)} application pools — {no_managed} run No Managed Code, "
        "which is what a Node site behind HttpPlatformHandler requires."
    )
    return _model("pools", rows, note, "This server reports no application pools.")


# --------------------------------------------------------------------------------------
# Certificates
# --------------------------------------------------------------------------------------


def expiry_severity(days: int | None) -> str:
    """
    How alarming a certificate's remaining life is.

    An unknown expiry is `info` rather than `pass`: a certificate whose date could not be read has
    not been shown to be healthy, and colouring it green would claim that it had.

    TAGS: controllers, certificate, expiry, severity
    """
    if days is None:
        return INFO
    if days <= CERT_CRITICAL_DAYS:
        return FAIL
    if days <= CERT_WATCH_DAYS:
        return WARN
    return PLAIN


def _remaining_days(certificate: Certificate) -> int:
    """
    Days left on a certificate, with an unreadable date sorted last rather than first.

    TAGS: controllers, certificate, expiry, ordering
    """
    days = certificate.days_until_expiry
    return days if days is not None else _NO_EXPIRY_SORT


def _expiry_cells(certificate: Certificate) -> tuple[Cell, Cell]:
    """
    The expiry date and the countdown, coloured together so the two can never disagree.

    TAGS: controllers, certificate, expiry, presentation
    """
    if certificate.not_after is None:
        return (
            Cell("not reported", INFO, TIPS["no_expiry"]),
            Cell("unknown", INFO, sort_key=_NO_EXPIRY_SORT),
        )
    days = certificate.days_until_expiry
    severity = expiry_severity(days)
    if days is None:
        countdown = "unknown"
    else:
        countdown = f"expired {abs(days)} days ago" if days < 0 else f"{days} days"
    when = certificate.not_after
    return (
        Cell(when.date().isoformat(), severity, f"Valid until {when.isoformat()}"),
        Cell(countdown, severity, sort_key=days if days is not None else _NO_EXPIRY_SORT),
    )


def _certificate_binding_cell(certificate: Certificate, snapshot: InventorySnapshot) -> Cell:
    """
    Where HTTP.sys uses this certificate, and whether by hostname or by address.

    The catch-all binding is called out by name. It serves every HTTPS site on the machine that
    has no SNI binding of its own, so replacing it changes TLS for all of them at once.

    TAGS: controllers, certificate, sni, http-sys, catch-all, presentation
    """
    thumb = certificate.thumbprint.replace(" ", "").lower()
    bound = [
        binding
        for binding in snapshot.ssl_bindings
        if binding.certificate_thumbprint.replace(" ", "").lower() == thumb
    ]
    if not bound:
        return Cell("not bound", INFO, TIPS["unbound_cert"])

    text = ", ".join(
        f"{'SNI' if b.uses_sni else 'IP-based'} {b.host_name or b.ip_port}" for b in bound
    )
    detail = "\n".join(f"{b.ip_port} (store {b.certificate_store})" for b in bound)
    if any(binding.is_catch_all for binding in bound):
        return Cell(text, WARN, f"{TIPS['catch_all']}\n{detail}")
    return Cell(text, PLAIN, detail)


def certificate_table(snapshot: InventorySnapshot) -> TableModel:
    """
    The Certificates tab, ordered by how soon each one stops working.

    TAGS: controllers, certificate, expiry, sni, presentation
    """
    rows = [
        (
            Cell(
                certificate.subject or certificate.display_name,
                PLAIN,
                f"Thumbprint {certificate.thumbprint}\nSAN: "
                f"{', '.join(certificate.dns_names) or 'none reported'}",
            ),
            *_expiry_cells(certificate),
            _certificate_binding_cell(certificate, snapshot),
        )
        for certificate in sorted(snapshot.certificates, key=_remaining_days)
    ]
    soon = sum(
        1 for cert in snapshot.certificates if expiry_severity(cert.days_until_expiry) != PLAIN
    )
    note = (
        f"{len(snapshot.certificates)} certificates in the machine store — {soon} within "
        f"{CERT_WATCH_DAYS} days of expiry or with no readable date."
    )
    empty = "No certificate was readable. An unelevated collector cannot see the machine store."
    return _model("certificates", rows, note, empty)


# --------------------------------------------------------------------------------------
# Ports
# --------------------------------------------------------------------------------------


def _is_http_sys(claim: PortClaim) -> bool:
    """
    True when the claim is HTTP.sys itself rather than an independent process.

    Mirrors the rule the port registry applies: HTTP.sys holds 80 and 443 on behalf of every IIS
    site on the machine, and the socket table credits it to the System process until the parser
    relabels it where the URL group table agrees.

    TAGS: controllers, http-sys, url-group, port-conflict
    LINKS:
    - src/quayside/core/inventory/registry.py — the same rule, applied to conflict detection
    """
    if claim.source is PortSource.HTTP_SYS_URL_GROUP:
        return True
    return claim.source is PortSource.TCP_LISTENER and claim.owner.strip() == HTTP_SYS_OWNER


def _claim_status(claim: PortClaim) -> Cell:
    """
    What one piece of port evidence actually proves, which differs by source.

    A foreign live socket blocks a deployment. HTTP.sys holding 80 does not — that is the
    mechanism nine sites share the port through, and colouring it as a conflict would make the
    only two ports that matter look permanently unusable. A URL ACL with nothing behind it is one
    `netsh` command from gone and never blocked anything. A stopped site's binding is free this
    second and spoken for the moment somebody starts it. A proxy target is a neighbour's loopback
    port no other table on the server mentions.

    TAGS: controllers, port-conflict, http-sys, stale-reservation, stopped-site, proxy-target
    """
    if is_proxy_target_claim(claim):
        return Cell("proxy target", WARN, TIPS["proxy_port"], sort_key=2)
    if _is_http_sys(claim):
        return Cell("HTTP.sys, shared", INFO, TIPS["http_sys"], sort_key=5)
    if claim.is_live_conflict:
        return Cell("in use", FAIL, TIPS["live_port"], sort_key=0)
    if claim.source is PortSource.URL_ACL:
        return Cell("reserved, nothing listening", WARN, TIPS["stale_acl"], sort_key=3)
    if claim.source is PortSource.IIS_BINDING:
        return Cell("held by a stopped site", WARN, TIPS["stopped_port"], sort_key=1)
    return Cell("reserved", WARN, claim.detail, sort_key=4)


def _port_cell(claim: PortClaim, registry: PortRegistry | None) -> Cell:
    """
    The port number, carrying the Windows reserved range it falls inside when it falls in one.

    TAGS: controllers, port-conflict, excluded-port-range, hyper-v, presentation
    """
    excluded = registry.excluded_range_for(claim.port) if registry is not None else None
    tip = ""
    if excluded is not None:
        tip = (
            f"Windows reserves ports {excluded[0]}-{excluded[1]}; a bind inside that range "
            "fails with nothing an operator can trace."
        )
    return Cell(str(claim.port), PLAIN, tip, sort_key=claim.port)


def port_table(snapshot: InventorySnapshot, registry: PortRegistry | None = None) -> TableModel:
    """
    The Ports tab: one row per piece of evidence, with the source it came from beside it.

    Rows are per claim rather than per port on purpose. Nine sites legitimately share port 80 on
    this estate, and a single row reading "80: taken" would be worse than no table at all.

    TAGS: controllers, port-conflict, union, http-sys, url-acl, tcp-listener, presentation
    """
    claims = sorted(snapshot.port_claims, key=lambda claim: (claim.port, claim.source.value))
    rows: list[tuple[Cell, ...]] = []
    counts = {FAIL: 0, INFO: 0, WARN: 0}
    for claim in claims:
        status = _claim_status(claim)
        counts[status.severity] = counts.get(status.severity, 0) + 1
        rows.append((
            _port_cell(claim, registry),
            Cell(claim.source.label, PLAIN, claim.detail),
            status,
            Cell(claim.owner or "unattributed", PLAIN, claim.label),
            Cell(f"{claim.ip}:{claim.port}", PLAIN, claim.protocol),
        ))
    ports = len({claim.port for claim in claims})
    note = (
        f"{len(claims)} claims across {ports} ports — {counts[FAIL]} in use by another process, "
        f"{counts[INFO]} shared through HTTP.sys, {counts[WARN]} reserved"
    )
    if registry is not None and registry.excluded_ranges:
        ranges = ", ".join(
            f"{start}-{end}" if start != end else str(start)
            for start, end in registry.excluded_ranges
        )
        note += f". Windows reserves {ranges}"
    empty = "No port claim was reported, which is implausible on a live server."
    return _model("ports", rows, note + ".", empty)


# --------------------------------------------------------------------------------------
# Node
# --------------------------------------------------------------------------------------


def _node_install_rows(snapshot: InventorySnapshot) -> list[tuple[Cell, ...]]:
    """
    The interpreter on PATH, every other installation found, and nvm if it is present.

    An installation whose directory is the one PATH already resolves to is folded into the first
    row rather than repeated, because two identical rows read as a defect in the table.

    TAGS: controllers, node, runtime, nvm, presentation
    """
    runtime = snapshot.node_runtime
    rows: list[tuple[Cell, ...]] = []
    primary = ""
    if runtime.is_installed:
        primary = normalize_windows_path(runtime.node_path.rsplit("\\", 1)[0])
        rows.append((
            Cell("installation"),
            Cell("node"),
            Cell(runtime.version or "unknown"),
            Cell(runtime.node_path, PLAIN, TIPS["node_path"]),
        ))
    for path, version in runtime.installations:
        if primary and normalize_windows_path(path) == primary:
            continue
        rows.append((Cell("installation"), Cell("node"), Cell(version), Cell(path)))
    if runtime.nvm_present:
        rows.append((
            Cell("nvm", WARN),
            Cell("nvm"),
            Cell("present", WARN),
            Cell("nvm owns the global node symlink", WARN, TIPS["nvm"]),
        ))
    return rows


def _node_rows(snapshot: InventorySnapshot) -> list[tuple[Cell, ...]]:
    """
    Installations first, then running processes, then the services supervising them.

    TAGS: controllers, node, process, service, presentation
    """
    rows = _node_install_rows(snapshot)
    for process in snapshot.node_processes:
        ports = ", ".join(str(port) for port in process.listening_ports)
        state = f"listening on {ports}" if ports else "no listening port"
        rows.append((
            Cell("process"),
            Cell(f"pid {process.pid}", PLAIN, process.executable_path, sort_key=process.pid),
            Cell(state, INFO if ports else PLAIN),
            Cell(process.command_line or process.executable_path, PLAIN, process.command_line),
        ))
    for service in snapshot.node_services:
        rows.append((
            Cell("service"),
            Cell(service.name, PLAIN, service.display_name),
            Cell(
                f"{service.state.value} ({service.manager.value})",
                PLAIN,
                f"start mode: {service.start_mode or 'not reported'}",
            ),
            Cell(service.binary_path, PLAIN, service.working_directory),
        ))
    return rows


def node_table(snapshot: InventorySnapshot) -> TableModel:
    """
    The Node tab: what is installed, what is running, and what supervises it.

    TAGS: controllers, node, runtime, process, service, presentation
    """
    runtime = snapshot.node_runtime
    installed = (
        f"Node {runtime.version} at {runtime.node_path}"
        if runtime.is_installed
        else "No Node interpreter was found on PATH"
    )
    note = (
        f"{installed} — {len(snapshot.node_processes)} running processes, "
        f"{len(snapshot.node_services)} supervised services."
    )
    empty = "No Node runtime, process or service was found on this server."
    return _model("node", _node_rows(snapshot), note, empty)


# --------------------------------------------------------------------------------------
# All five tabs
# --------------------------------------------------------------------------------------


def build_tables(
    snapshot: InventorySnapshot,
    ownership: OwnershipRegistry,
    registry: PortRegistry | None = None,
) -> dict[str, TableModel]:
    """
    Every tab's model for one snapshot, keyed by `TABLE_KEYS`.

    TAGS: controllers, inventory, aggregation, presentation
    """
    return {
        "sites": site_table(snapshot, ownership),
        "pools": pool_table(snapshot),
        "certificates": certificate_table(snapshot),
        "ports": port_table(snapshot, registry),
        "node": node_table(snapshot),
    }


def empty_tables(note: str) -> dict[str, TableModel]:
    """
    The five tabs before anything has been collected, each saying so in its own words.

    A tab that is simply blank reads as a broken interface. One that states it has read nothing
    yet reads as an interface waiting to be told to go and look.

    TAGS: controllers, presentation, ux
    """
    return {key: _model(key, (), "", note) for key in TABLE_SPECS}


class InventoryController(QObject):
    """
    Owns one server's snapshot: collecting it, ageing it, and rendering it into tables.

    Constructed with the session's `AppController`, from which it takes the transport, the worker
    pool and the log. It holds no widget and starts no thread of its own, so a test can drive the
    whole stage — refresh, parse, tables, staleness — without building a window.

    TAGS: controllers, inventory, gui, pyside6, execution
    LINKS:
    - src/quayside/ui/pages/inventory_page.py — the only widget that consumes these signals
    """

    started = Signal()
    loaded = Signal(object)
    failed = Signal(str, object)
    age_changed = Signal()

    def __init__(self, app: AppController, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._app = app
        self._snapshot: InventorySnapshot | None = None
        self._registry: PortRegistry | None = None
        self._ownership = OwnershipRegistry(self._profile_id())
        self._busy = False
        self._age_timer = QTimer(self)
        self._age_timer.setInterval(AGE_TICK_MS)
        # Coarse: the age line moves in minutes, and a precise timer would wake the process twice
        # a minute to redraw a sentence nobody would see change.
        self._age_timer.setTimerType(Qt.TimerType.CoarseTimer)
        self._age_timer.timeout.connect(self.age_changed)

    # ----------------------------------------------------------------------------------
    # What the page reads
    # ----------------------------------------------------------------------------------

    @property
    def snapshot(self) -> InventorySnapshot | None:
        """
        The current picture of the server, or None before anything has been collected.

        TAGS: controllers, inventory, snapshot
        """
        return self._snapshot

    @property
    def port_registry(self) -> PortRegistry | None:
        """
        The indexed port claims for the current snapshot, or None before one exists.

        TAGS: controllers, port-conflict, lookup
        """
        return self._registry

    @property
    def ownership(self) -> OwnershipRegistry:
        """
        The registry the ownership badge is read from; empty until one is installed.

        TAGS: controllers, ownership-registry
        """
        return self._ownership

    @property
    def is_busy(self) -> bool:
        """
        True while a collection is in flight.

        TAGS: controllers, execution
        """
        return self._busy

    def set_ownership(self, registry: OwnershipRegistry) -> None:
        """
        Install the ownership registry and re-badge the sites already on screen.

        TAGS: controllers, ownership-registry, gui
        """
        self._ownership = registry
        if self._snapshot is not None:
            self.loaded.emit(self._snapshot)

    def age_line(self) -> tuple[str, str]:
        """
        The header's age sentence and the severity to draw it in.

        TAGS: controllers, inventory, staleness, presentation
        """
        return staleness_note(self._snapshot)

    def target_line(self) -> str:
        """
        One line naming the server this page is showing, for the header.

        TAGS: controllers, presentation, summary
        """
        if self._snapshot is None:
            return self._app.describe_target()
        system = self._snapshot.system
        parts = [system.hostname or self._app.describe_target()]
        if system.os_caption:
            parts.append(system.os_caption)
        if system.iis_version:
            parts.append(f"IIS {system.iis_version}")
        return "  ·  ".join(parts)

    def summary_line(self) -> str:
        """
        The second header line: what was collected, and whether any of it is missing.

        A partial snapshot says so. A section that failed to collect means "not visible", never
        "not there", and a reader who took the gap for an absence would trust it for the wrong
        reason.

        TAGS: controllers, inventory, partial-data, presentation
        """
        snapshot = self._snapshot
        if snapshot is None:
            return "Press Refresh to read this server. The collector changes nothing."
        text = (
            f"{len(snapshot.sites)} sites · {len(snapshot.app_pools)} pools · "
            f"{len(snapshot.certificates)} certificates · {len(snapshot.port_claims)} port claims"
        )
        if snapshot.is_partial:
            stages = ", ".join(sorted({failure.stage for failure in snapshot.errors}))
            text += f" — {len(snapshot.errors)} section(s) could not be read: {stages}"
        return text

    def tables(self) -> dict[str, TableModel]:
        """
        Every tab's model, for the snapshot in hand or for the absence of one.

        TAGS: controllers, inventory, presentation, aggregation
        """
        if self._snapshot is None:
            waiting = "No inventory yet. Press Refresh to read this server; nothing is changed."
            return empty_tables("Reading the server..." if self._busy else waiting)
        return build_tables(self._snapshot, self._ownership, self._registry)

    # ----------------------------------------------------------------------------------
    # Collecting
    # ----------------------------------------------------------------------------------

    def refresh(self) -> WorkerSignals | None:
        """
        Collect a fresh inventory on a pool thread, or explain why it cannot be collected.

        Returns the worker's signals so a caller can wait on them, and None when the request was
        refused — a collection already running, or no channel open. Refusing a second concurrent
        run matters: two collectors racing would leave whichever finished last on screen, which is
        not necessarily the newer of the two.

        TAGS: controllers, inventory, execution, gui
        """
        if self._busy:
            return None
        transport = self._app.transport
        if transport is None or not transport.is_alive():
            message = (
                "No server is connected. Open a channel on the Connections page, or start the "
                "application with --simulated to read the modelled estate."
            )
            self._app.set_status(message)
            self.failed.emit(message, errors.ConfigurationError(message))
            return None

        self._busy = True
        self.started.emit()
        self._app.set_status("Reading the server inventory (read-only) ...")
        signals = self._app.submit(collect_snapshot, transport,
                                   server_profile_id=self._profile_id())
        signals.finished.connect(self._on_finished)
        signals.failed.connect(self._on_failed)
        signals.completed.connect(self._on_completed)
        return signals

    def apply_snapshot(
        self,
        snapshot: InventorySnapshot,
        excluded_ranges: Iterable[tuple[int, int]] = (),
    ) -> None:
        """
        Install a snapshot as the current picture, whatever produced it.

        Public because a collector run is not the only source: a snapshot restored from the cache
        arrives the same way and has to be aged, indexed and rendered by the same code.

        TAGS: controllers, inventory, snapshot, cache
        """
        self._snapshot = snapshot
        self._registry = build_port_registry(snapshot, excluded_ranges=tuple(excluded_ranges))
        self._age_timer.start()
        self.loaded.emit(snapshot)

    def stop(self) -> None:
        """
        Stop the age timer, for a page being torn down.

        TAGS: controllers, gui
        """
        self._age_timer.stop()

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _profile_id(self) -> str:
        """
        The id of the profile this session is pointed at, for stamping onto a snapshot.

        TAGS: controllers, provenance
        """
        return self._app.simulated_profile().id if self._app.options.simulated else ""

    def _on_finished(self, result: object) -> None:
        """
        Adopt a completed collection and report what it contained.

        The busy flag is cleared here and not left to `completed`. The two arrive as separate
        queued events, so a caller that resumed the instant a result was delivered would find the
        controller still claiming to be busy, and would have its next refresh refused on behalf of
        a collection that had already finished.

        A result of the wrong type is ignored rather than unpacked. `finished` carries `object`,
        and a page that connected the wrong worker here should show nothing rather than an
        inventory built out of whatever that worker returned.

        TAGS: controllers, inventory, gui, defensive
        """
        self._busy = False
        if not isinstance(result, CollectedInventory):
            return
        self.apply_snapshot(result.snapshot, result.excluded_ranges)
        host = result.snapshot.system.hostname or "the target server"
        self._app.set_status(f"Inventory: {len(result.snapshot.sites)} sites on {host}.")

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Republish a collection failure; its traceback is already in the log.

        TAGS: controllers, error-handling
        """
        self._busy = False
        self.failed.emit(message, exc)

    def _on_completed(self) -> None:
        """
        Clear the busy flag whichever way the collection ended.

        Both result slots clear it too, so this is the guarantee rather than the mechanism: a
        worker that somehow reported neither a result nor a failure must not leave the stage
        permanently refusing to read the server again.

        TAGS: controllers, execution, defensive
        """
        self._busy = False

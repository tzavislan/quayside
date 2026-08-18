"""
Looking up where a deployment's host names currently point, and rendering the answer as a table.

This controller owns the one piece of I/O in the DNS stage. A preflight check is a pure function
of its context and performs no lookups, so resolution happens here, on a pool thread, and the
result travels onward as data — into `CheckContext.dns_resolution` for the check, and into a
`TableModel` for the page. It is the same division `transport-health` uses for its probe, for the
same reason: the judgement stays testable with no network and no display.

Three decisions are load-bearing.

**Nothing resolves until somebody asks.** There is no lookup on construction and none on a timer.
The stage is opened by people who are mid-deployment, and a page that quietly queried a name
server every time it was shown would make a record's state look like it was changing on its own.

**The page can answer for hosts that are not in a spec yet.** DNS is most useful *before* a
deployment — that is the whole point of checking it — so `set_hosts` takes bare names alongside
`set_deployment`, which takes the request. Neither invents a `DeploymentSpec`.

**A lookup is real in simulated mode too.** The simulated estate models a Windows server; it does
not model the internet, and pretending to would produce a page that agreed with itself and with
nothing else. DNS queries are read-only and touch no customer's machine, so they are the one thing
this tool does identically in a demo and in earnest.

TAGS: controllers, dns, resolution, gui, pyside6, execution, presentation
LINKS:
- src/quayside/core/dns/resolver.py — the lookup this submits, and the Resolver seam tests inject at
- src/quayside/core/dns/records.py — what the records ought to say, derived with no I/O
- src/quayside/core/safety/checks/dns.py — dns_verdict, the judgement shared with preflight
- src/quayside/controllers/inventory_controller.py — Cell and TableModel, the shapes the grid draws
- src/quayside/ui/pages/dns_page.py — the only widget that consumes these signals
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from PySide6.QtCore import QObject, Signal

from quayside.controllers.app_controller import AppController
from quayside.controllers.inventory_controller import FAIL, OK, PLAIN, WARN, Cell, TableModel
from quayside.controllers.workers import WorkerSignals
from quayside.core.dns import (
    DEFAULT_TIMEOUT_SECONDS,
    HostResolution,
    RequiredRecords,
    Resolver,
    ServerAddresses,
    by_host,
    host_headers,
    records_for_hosts,
    resolve_host,
    resolve_required,
    resolve_server_addresses,
)
from quayside.core.models import CheckResult, DeploymentSpec
from quayside.core.safety.checks import dns_verdict

__all__ = [
    "DNS_TABLE",
    "PROPAGATION_NOTE",
    "DnsController",
    "DnsOutcome",
    "check_dns",
    "split_hosts",
]

DNS_TABLE: tuple[str, tuple[str, ...]] = (
    "Host names",
    ("Host", "Record required", "Currently resolves to", "Verdict"),
)

# Shown whatever the verdict, including a clean one. The failure mode it guards against is an
# operator concluding from one stale answer that the deployment broke, and going to look for a
# fault in the one place it is not.
PROPAGATION_NOTE = (
    "A record you have just changed can take minutes, sometimes hours, to reach every resolver — "
    "how long depends on the TTL the previous record carried and on the caches between you and "
    "the authority. A stale answer here does not mean the deployment failed, and a correct answer "
    "here does not mean everyone else is seeing it yet."
)

# What each verdict is called in the table, beside the severity name the theme colours it with.
_VERDICTS: dict[str, tuple[str, str]] = {
    "here": ("Points here", OK),
    "elsewhere": ("Points elsewhere", WARN),
    "missing": ("Does not resolve", WARN),
    "failed": ("Lookup failed", FAIL),
    "unchecked": ("Not checked", PLAIN),
}


def split_hosts(text: str) -> tuple[str, ...]:
    """
    Turn a line an operator typed into host names, accepting the separators people actually use.

    Commas, whitespace and semicolons all separate. Nobody types a canonical list into a text
    box, and refusing `example.com, www.example.com` because of the space after the comma would
    be a rule invented for the parser's convenience.

    TAGS: controllers, dns, host-header, normalization, ux
    """
    separated = text.replace(",", " ").replace(";", " ").replace("\n", " ")
    parts = (part.strip().rstrip(".").casefold() for part in separated.split())
    return tuple(dict.fromkeys(part for part in parts if part))


@dataclass(frozen=True, slots=True)
class DnsOutcome:
    """
    One DNS pass: what the records should say, what they do say, and the verdict over both.

    The three travel together because a verdict read apart from the records it judged is not
    checkable. An operator disputing "points elsewhere" needs to see which address was expected in
    the same breath as the one that came back.

    TAGS: controllers, dns, resolution, result, value-object
    """

    required: RequiredRecords
    resolutions: tuple[HostResolution, ...]
    verdict: CheckResult

    @property
    def server(self) -> ServerAddresses:
        """
        Where the records were told the server is, and how that was established.

        TAGS: controllers, dns, provenance
        """
        return self.required.server

    @property
    def by_host(self) -> dict[str, HostResolution]:
        """
        The resolutions keyed by lowercased host name, the shape `CheckContext` carries.

        TAGS: controllers, dns, lookup
        """
        return by_host(self.resolutions)

    def resolution_for(self, host: str) -> HostResolution | None:
        """
        What one host resolved to, or None when it was never looked up.

        TAGS: controllers, dns, lookup
        """
        return self.by_host.get(host.strip().rstrip(".").casefold())


def check_dns(
    hosts: Sequence[str],
    server_host: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    resolve: Resolver | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> DnsOutcome:
    """
    Establish where the server is, work out the records, resolve each host, and judge the result.

    The server's own address is settled first because every expected value depends on it: a
    profile holding a literal is taken at its word, and a profile holding a hostname is resolved
    once so the whole table can be compared against the same answer.

    Runs on a pool thread. The worker injects `WorkerSignals.progress.emit` as `on_progress`,
    which is why the parameter carries that exact name.

    TAGS: controllers, dns, resolution, execution, aggregation
    """
    report = on_progress
    lookup = resolve if resolve is not None else resolve_host

    if report is not None:
        report(f"Establishing the address of {server_host or '(no server address given)'} ...")
    server = resolve_server_addresses(server_host, timeout=timeout, resolve=lookup)
    if report is not None:
        report(f"Server address: {', '.join(server.all_addresses) or 'unknown'} ({server.source})")

    required = records_for_hosts(hosts, server)
    resolutions = resolve_required(
        required, timeout=timeout, resolve=lookup, on_progress=report
    )
    verdict = dns_verdict(required.hosts, by_host(resolutions))
    if report is not None:
        report(verdict.headline)
    return DnsOutcome(required=required, resolutions=resolutions, verdict=verdict)


def _verdict_cell(found: HostResolution | None) -> Cell:
    """
    The verdict column for one host: a word, a colour name, and a tooltip that expands it.

    A failed lookup is drawn as a failure rather than a warning even though the check as a whole
    can only warn. The row is saying something narrower than the check does — this question was
    not answered — and an operator scanning a column needs the unanswered ones to stand out from
    the ones that were answered unfavourably.

    TAGS: controllers, dns, presentation, severity
    """
    if found is None:
        label, severity = _VERDICTS["unchecked"]
        return Cell(label, severity, "This host has not been looked up in this session.")
    if found.lookup_failed:
        label, severity = _VERDICTS["failed"]
        return Cell(label, severity, f"The lookup did not complete: {found.error}")
    if not found.resolves:
        label, severity = _VERDICTS["missing"]
        return Cell(
            label,
            severity,
            "The resolver answered and the name has no address record. Normal before a cutover.",
        )
    if found.points_here:
        label, severity = _VERDICTS["here"]
        extra = found.extra_addresses
        tip = "This name already reaches this server."
        if extra:
            tip += " It also carries " + ", ".join(extra) + "."
        return Cell(label, severity, tip)
    label, severity = _VERDICTS["elsewhere"]
    wanted = ", ".join(found.expected) or "an address nobody has established"
    return Cell(label, severity, f"Expected {wanted}; the name answers with {found.summary}.")


def _required_cell(required: RequiredRecords, host: str) -> Cell:
    """
    The "record required" column: every record for one host, or why there is none to show.

    TAGS: controllers, dns, presentation, a-record, cname
    """
    records = required.records_for(host)
    if not records:
        return Cell(
            "unknown",
            WARN,
            "No record can be written until this server's address is known. "
            f"{required.server.source or 'Nothing has established it.'}",
        )
    text = "; ".join(f"{record.type.value} -> {record.value}" for record in records)
    label = records[0].host_label(required.zone)
    tip = "  ".join(record.reason for record in records if record.reason)
    if required.zone:
        tip = f"In the {required.zone} zone, the Host field is {label!r}. {tip}".strip()
    return Cell(text, PLAIN, tip)


def _resolution_cell(found: HostResolution | None) -> Cell:
    """
    The "currently resolves to" column, which is a fact and therefore never coloured.

    TAGS: controllers, dns, presentation
    """
    if found is None:
        return Cell("-", PLAIN, "Press Check now to look this name up.")
    tip = f"Answered in {found.elapsed_seconds:.2f}s." if found.elapsed_seconds else ""
    return Cell(found.summary, PLAIN, tip)


def build_table(outcome: DnsOutcome | None, empty_note: str) -> TableModel:
    """
    One row per host: the record it needs, what it resolves to now, and the verdict over the pair.

    `Cell` and `TableModel` are borrowed from the inventory controller rather than redefined. They
    are the shapes `EvidenceTable` is written against, and a second pair with the same fields would
    be two definitions of one thing that could drift apart a field at a time.

    TAGS: controllers, dns, presentation, aggregation
    """
    title, columns = DNS_TABLE
    if outcome is None:
        return TableModel("dns", title, columns, (), "", empty_note)

    required = outcome.required
    rows: list[tuple[Cell, ...]] = []
    for host in required.hosts:
        found = outcome.resolution_for(host)
        rows.append(
            (
                Cell(host, PLAIN, f"Host header on this deployment's bindings: {host}"),
                _required_cell(required, host),
                _resolution_cell(found),
                _verdict_cell(found),
            )
        )
    return TableModel("dns", title, columns, tuple(rows), outcome.verdict.message, empty_note)


class DnsController(QObject):
    """
    Holds the host names in question, runs the lookup off the GUI thread, and keeps the last pass.

    Constructed with the session's `AppController`, from which it takes only the worker pool and
    the log — there is no transport involved, because the server has nothing to say about this.
    `resolve` is the seam a test injects a stand-in at, so the whole stage can be driven with no
    network.

    TAGS: controllers, dns, gui, pyside6, execution
    LINKS:
    - src/quayside/ui/pages/dns_page.py — the only widget that connects to these signals
    """

    started = Signal()
    checked = Signal(object)
    failed = Signal(str, object)

    def __init__(
        self,
        app: AppController,
        *,
        resolve: Resolver | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._app = app
        self._resolve = resolve
        self._timeout = timeout
        self._hosts: tuple[str, ...] = ()
        self._server_host = ""
        self._outcome: DnsOutcome | None = None
        self._busy = False

    # ----------------------------------------------------------------------------------
    # What the page reads
    # ----------------------------------------------------------------------------------

    @property
    def hosts(self) -> tuple[str, ...]:
        """
        The host names this stage is checking.

        TAGS: controllers, dns, host-header
        """
        return self._hosts

    @property
    def server_host(self) -> str:
        """
        The address or hostname records should point at, as it was supplied.

        TAGS: controllers, dns, server-profile
        """
        return self._server_host

    @property
    def outcome(self) -> DnsOutcome | None:
        """
        The last completed pass, or None before anything has been looked up.

        TAGS: controllers, dns, result
        """
        return self._outcome

    @property
    def is_busy(self) -> bool:
        """
        True while a lookup is in flight.

        TAGS: controllers, execution
        """
        return self._busy

    @property
    def verdict(self) -> CheckResult | None:
        """
        The `dns-resolves` verdict from the last pass, or None before one has run.

        TAGS: controllers, dns, safety-check
        """
        return self._outcome.verdict if self._outcome is not None else None

    def records_table(self) -> str:
        """
        The records as a fixed-width block, ready to be read beside a registrar's form.

        TAGS: controllers, dns, presentation
        """
        return self._outcome.required.as_table() if self._outcome is not None else ""

    def table(self) -> TableModel:
        """
        The per-host grid the page draws, including its empty-state sentence.

        TAGS: controllers, dns, presentation
        """
        return build_table(self._outcome, self._empty_note())

    def _empty_note(self) -> str:
        """
        What the grid says when it holds nothing, which is never the same as saying nothing.

        TAGS: controllers, dns, presentation, ux
        """
        if not self._hosts:
            return (
                "No host names yet. Type the names this deployment will answer on, or describe "
                "the deployment on the Deploy stage and return here."
            )
        return f"{len(self._hosts)} host name(s) ready. Press Check now to look them up."

    # ----------------------------------------------------------------------------------
    # What the page sets
    # ----------------------------------------------------------------------------------

    def set_hosts(self, hosts: Sequence[str], server_host: str) -> None:
        """
        Set the names to check and where they should point, discarding any earlier result.

        The previous outcome is dropped rather than kept beside the new names. A table showing
        yesterday's verdicts under today's hosts is worse than an empty one, because it looks
        like an answer.

        TAGS: controllers, dns, host-header, staleness
        """
        cleaned = tuple(
            dict.fromkeys(host.strip().rstrip(".").casefold() for host in hosts if host.strip())
        )
        changed = cleaned != self._hosts or server_host.strip() != self._server_host
        self._hosts = cleaned
        self._server_host = server_host.strip()
        if changed:
            self._outcome = None

    def set_deployment(self, spec: DeploymentSpec, server_host: str) -> None:
        """
        Take the host names from a deployment request rather than from what somebody typed.

        TAGS: controllers, dns, deployment-spec
        """
        self.set_hosts(host_headers(spec), server_host)

    # ----------------------------------------------------------------------------------
    # Work
    # ----------------------------------------------------------------------------------

    def refresh(self) -> WorkerSignals | None:
        """
        Look every host up again, returning the signals to connect to, or None if it was refused.

        Refuses with a status line rather than raising when there is nothing to check or a pass is
        already running. Both are ordinary consequences of a button being available, and a page
        should not have to guard a control to keep the controller consistent.

        TAGS: controllers, dns, execution, gui
        """
        if self._busy:
            self._app.set_status("A DNS check is already running.")
            return None
        if not self._hosts:
            self._app.set_status("There are no host names to check.")
            return None

        self._busy = True
        self.started.emit()
        self._app.set_status(f"Resolving {len(self._hosts)} host name(s) ...")
        signals = self._app.submit(
            check_dns,
            self._hosts,
            self._server_host,
            timeout=self._timeout,
            resolve=self._resolve,
        )
        signals.finished.connect(self._on_checked)
        signals.failed.connect(self._on_failed)
        signals.completed.connect(self._on_completed)
        return signals

    def _on_checked(self, result: object) -> None:
        """
        Adopt a completed pass and republish it.

        TAGS: controllers, dns, result, gui
        """
        if not isinstance(result, DnsOutcome):
            return
        self._outcome = result
        self._app.set_status(result.verdict.message)
        self.checked.emit(result)

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Republish a failure of the lookup machinery itself, which is not a DNS answer.

        `resolve_host` does not raise for a name that will not resolve, so anything arriving here
        is a defect in this code or an exhausted machine — never a verdict about a hostname.

        TAGS: controllers, dns, error-handling
        """
        self.failed.emit(message, exc)

    def _on_completed(self) -> None:
        """
        Clear the busy flag on both the success and the failure path.

        TAGS: controllers, execution
        """
        self._busy = False

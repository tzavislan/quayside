"""
The deployments stage: what this tool put on a server, and everything an operator may do to it.

One controller over the reading built in `dashboard_state.py`. It owns the worker submissions, the
signals a page connects to, and the refusals — nothing else. Every judgement it appears to make is
made a layer down: which release a rollback lands on, what a health verdict is coloured, whether a
typed phrase counts. That is what keeps the stage testable with no display.

Four of the five actions are small. A health check issues one loopback request and records the
answer in memory. A log tail reads the newest stdout file into the session log. A journal read
opens local JSONL. A redeploy is not performed here at all — it is announced through
`redeploy_requested`, because the deploy wizard already asks every question a redeployment needs
and a second, shorter path through the same decisions is how the two come to disagree.

The fifth is a rollback, and it is deliberately not a button. `prepare_rollback` builds a real plan
and hands it back for review; `apply_rollback` refuses until every phrase the proposal carries has
been typed. Planning happens on the calling thread because `plan_deployment` performs no I/O by
construction — there is nothing to wait for, and a proposal arriving through a signal three turns
of the event loop later could be shown beside a table the operator had already changed.

Drift is reported and never corrected. There is no method here that would edit the registry to
match the server or the server to match the registry, and adding one would destroy whatever a
human was doing without recording that it ever happened.

TAGS: controllers, ownership-registry, drift-detection, rollback, health, journal, gui, pyside6
LINKS:
- src/quayside/controllers/dashboard_state.py — the Qt-free half this drives
- src/quayside/controllers/app_controller.py — supplies the transport, the worker pool and the log
- src/quayside/core/safety/gates.py — ConfirmationLedger, built here and enforced by the executor
- src/quayside/core/errors.py — the exception family every refusal is phrased as
- src/quayside/ui/pages/deployments_page.py — the only widget that consumes these signals
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import QObject, Signal

from quayside.controllers.app_controller import AppController
from quayside.controllers.dashboard_state import (
    ROLLBACK_KEY,
    ConfirmationPrompt,
    DashboardState,
    LogTail,
    RollbackProposal,
    apply_rollback_plan,
    collect_dashboard,
    deployments_table,
    drift_lines,
    health_check_for,
    journal_table,
    propose_rollback,
    read_deployment_journal,
    tail_site_log,
)
from quayside.controllers.inventory_controller import (
    FAIL,
    INFO,
    OK,
    STALE_AFTER,
    WARN,
    TableModel,
    describe_age,
)
from quayside.controllers.workers import FnWorker, WorkerSignals, format_traceback
from quayside.core import errors
from quayside.core.executor import HealthReading
from quayside.core.models import ApplyResult, DeploymentRecord
from quayside.core.safety import SERVER_REGISTRY_PATH, ConfirmationLedger, OwnershipRegistry
from quayside.core.transport import Transport

__all__ = ["DashboardController", "default_journal_root"]


def _now() -> datetime:
    """
    Current UTC time, for ageing the last reading.

    TAGS: timestamp, timezone
    """
    return datetime.now(timezone.utc)


def default_journal_root() -> Path:
    """
    Where this workstation keeps the journals it wrote, when no other root is supplied.

    `%LOCALAPPDATA%` rather than the roaming profile, matching the profile store and the snapshot
    cache: a journal names somebody else's production server, and a roaming copy spreads that
    around a domain by default.

    TAGS: controllers, journal, filesystem, windows, defaults
    """
    from quayside.core.config import default_profiles_path

    return default_profiles_path().parent


class DashboardController(QObject):
    """
    Owns one server's deployment list: reading it, checking it, and rolling one back.

    Constructed with the session's `AppController`, from which it takes the transport, the worker
    pool and the log. It holds no widget and starts no thread of its own, so the whole stage is
    drivable from a test with no window.

    TAGS: controllers, ownership-registry, rollback, health, gui, pyside6
    LINKS:
    - src/quayside/ui/pages/deployments_page.py — the widget that connects to these signals
    """

    started = Signal()
    loaded = Signal(object)
    failed = Signal(str, object)
    health_checked = Signal(str, object)
    journal_loaded = Signal(str, object)
    log_tailed = Signal(str, object)
    rollback_proposed = Signal(object)
    rollback_discarded = Signal()
    rollback_applied = Signal(object)
    redeploy_requested = Signal(str)

    def __init__(
        self,
        app: AppController,
        *,
        journal_root: Path | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._app = app
        self._state = DashboardState(OwnershipRegistry(self._profile_id()))
        self._journal_root = Path(journal_root) if journal_root else default_journal_root()
        self._busy = False
        self._proposal: RollbackProposal | None = None

    # ----------------------------------------------------------------------------------
    # What the page reads
    # ----------------------------------------------------------------------------------

    @property
    def state(self) -> DashboardState:
        """
        The most recent reading of the server.

        TAGS: controllers, ownership-registry
        """
        return self._state

    @property
    def is_busy(self) -> bool:
        """
        True while a read or an apply is in flight.

        TAGS: controllers, execution
        """
        return self._busy

    @property
    def journal_root(self) -> Path:
        """
        Where this workstation keeps the journals it wrote.

        TAGS: controllers, journal, filesystem
        """
        return self._journal_root

    @property
    def proposal(self) -> RollbackProposal | None:
        """
        The rollback currently under review, or None when none has been proposed.

        TAGS: controllers, rollback
        """
        return self._proposal

    def record(self, site_name: str) -> DeploymentRecord | None:
        """
        One deployment by site name, or None when this tool does not own it.

        TAGS: controllers, ownership-registry, lookup
        """
        return self._state.registry.find(site_name)

    def deployments(self) -> TableModel:
        """
        The deployment grid, for the state in hand or for the absence of one.

        TAGS: controllers, presentation, aggregation
        """
        return deployments_table(self._state)

    def drift_findings(self) -> tuple[str, ...]:
        """
        One sentence per divergence between the registry and the server.

        TAGS: controllers, drift-detection, presentation
        """
        return drift_lines(self._state)

    def drift_summary(self) -> tuple[str, str]:
        """
        The drift banner's headline and the severity it is drawn in.

        TAGS: controllers, drift-detection, presentation
        """
        if not self._state.drift:
            return ("", OK)
        sites = len({finding.site_name for finding in self._state.drift})
        return (
            f"{len(self._state.drift)} difference(s) across {sites} site(s) between the ownership "
            "registry and this server.",
            WARN,
        )

    def age_line(self) -> tuple[str, str]:
        """
        How old this reading is, and the severity that says whether to trust it.

        A registry read is aged for the same reason a snapshot is: the list on screen describes a
        machine other people administer, and a picture gives no hint of its own age.

        TAGS: controllers, staleness, presentation
        """
        read_at = self._state.read_at
        if read_at is None:
            return ("Nothing has been read from this server yet.", INFO)
        age = _now() - read_at
        if age > STALE_AFTER:
            return (f"Read {describe_age(age)} - stale. Read it again before rolling anything "
                    "back.", FAIL)
        return (f"Read {describe_age(age)}.", OK)

    def target_line(self) -> str:
        """
        One line naming the server this stage is showing.

        TAGS: controllers, presentation, summary
        """
        snapshot = self._state.snapshot
        if snapshot is None or not snapshot.system.hostname:
            return self._app.describe_target()
        return f"{snapshot.system.hostname}  ·  {len(snapshot.sites)} sites on this machine"

    def summary_line(self) -> str:
        """
        The second header line: how many deployments, and where the record came from.

        TAGS: controllers, ownership-registry, presentation, summary
        """
        if self._state.read_at is None:
            return "Press Refresh to read the ownership registry. Nothing here changes it."
        source = SERVER_REGISTRY_PATH if self._state.registry_present else "no registry file"
        return f"{len(self._state.records)} deployment(s) recorded · read from {source}"

    # ----------------------------------------------------------------------------------
    # Reading
    # ----------------------------------------------------------------------------------

    def refresh(self) -> WorkerSignals | None:
        """
        Read the registry and the server again, or explain why it cannot be read.

        Returns None when the request is refused — nothing connected, or a read already running.
        Two concurrent reads would leave whichever finished last on screen, which is not
        necessarily the newer of the two.

        TAGS: controllers, ownership-registry, execution, gui
        """
        transport = self._require_transport()
        if transport is None:
            return None
        self._busy = True
        self.started.emit()
        self._app.set_status("Reading the ownership registry and the server (read-only) ...")
        worker = self._worker(collect_dashboard, transport, server_profile_id=self._profile_id())
        worker.signals.finished.connect(self._on_loaded)
        worker.signals.completed.connect(self._on_completed)
        return self._app.pool.start(worker)

    def set_state(self, state: DashboardState) -> None:
        """
        Install a reading, whatever produced it.

        Public because a live read is not the only source: a test, and later a cached read, arrive
        the same way and must be rendered by the same code.

        TAGS: controllers, ownership-registry, gui
        """
        self._state = state
        self.loaded.emit(state)

    # ----------------------------------------------------------------------------------
    # The four small actions
    # ----------------------------------------------------------------------------------

    def check_health(self, site_name: str) -> WorkerSignals | None:
        """
        Ask one deployed site for a page over loopback and record what came back.

        The reading updates this controller's copy of the registry and nothing on the server. A
        health check is an observation, and writing the answer back to a machine we are a guest on
        would turn asking a question into making a change.

        TAGS: controllers, health, verification, execution
        """
        record = self._require_record(site_name)
        transport = self._require_transport()
        if record is None or transport is None:
            return None
        try:
            probe = health_check_for(self._state.site(record.site_name))
        except errors.QuaysideError as refusal:
            return self._refuse(str(refusal), refusal)

        self._app.set_status(f"Asking {probe.url} for a page over loopback ...")
        worker = self._worker(probe.wait, transport)
        worker.signals.finished.connect(lambda reading: self._on_health(record.site_name, reading))
        return self._app.pool.start(worker)

    def tail_log(self, site_name: str) -> WorkerSignals | None:
        """
        Stream the tail of a deployment's stdout log into the session log.

        TAGS: controllers, httpplatform, stdout, execution
        """
        record = self._require_record(site_name)
        transport = self._require_transport()
        if record is None or transport is None:
            return None
        self._app.set_status(f"Reading the stdout log for {record.site_name} ...")
        worker = self._worker(tail_site_log, transport, record)
        worker.signals.finished.connect(lambda tail: self._on_log(record.site_name, tail))
        return self._app.pool.start(worker)

    def open_journal(self, site_name: str) -> TableModel | None:
        """
        Render the local JSONL history for one deployment, newest first.

        Read on the calling thread: these are small local files, and a worker would put a table the
        operator asked for behind an event-loop turn for no gain.

        TAGS: controllers, journal, audit-trail, presentation
        """
        record = self._require_record(site_name)
        if record is None:
            return None
        host = self._host_name()
        try:
            records = read_deployment_journal(self._journal_root, host, record)
        except errors.QuaysideError as failure:
            self._refuse(str(failure), failure)
            return None
        model = journal_table(records, source=str(self._journal_root / "journals" / host))
        self.journal_loaded.emit(record.site_name, model)
        return model

    def request_redeploy(self, site_name: str) -> bool:
        """
        Hand a redeployment to the deploy stage rather than performing one here.

        A redeploy needs the build, the environment split and the preflight report the wizard
        already collects. A second, shorter path through those decisions is how two paths come to
        disagree about what a deployment is.

        TAGS: controllers, deployment, navigation, ux
        """
        record = self._require_record(site_name)
        if record is None:
            return False
        self._app.log.append(
            f"Redeploy {record.site_name}: open the Deploy stage, which starts from this site's "
            f"recorded settings - pool {record.app_pool_name}, root {record.deploy_root}."
        )
        self._app.set_status(f"Redeploy {record.site_name} on the Deploy stage.")
        self.redeploy_requested.emit(record.site_name)
        return True

    # ----------------------------------------------------------------------------------
    # Rollback
    # ----------------------------------------------------------------------------------

    def prepare_rollback(self, site_name: str) -> RollbackProposal | None:
        """
        Build the rollback plan for review. Nothing is sent to the server.

        TAGS: controllers, rollback, planning, safety
        """
        record = self._require_record(site_name)
        if record is None:
            return None
        snapshot = self._state.snapshot
        if snapshot is None:
            return self._refuse(
                "No inventory has been read yet, and a plan is built entirely from one. Press "
                "Refresh first.",
                errors.ConfigurationError("no snapshot"),
            )
        try:
            proposal = propose_rollback(record, snapshot, self._state.registry)
        except errors.QuaysideError as refusal:
            return self._refuse(str(refusal), refusal)

        self._proposal = proposal
        self._app.set_status(
            f"Rollback planned for {record.site_name}: {len(proposal.planned.plan)} step(s), "
            f"awaiting {len(proposal.prompts)} confirmation(s). Nothing has run."
        )
        self.rollback_proposed.emit(proposal)
        return proposal

    def discard_rollback(self) -> None:
        """
        Drop the proposal under review.

        TAGS: controllers, rollback, gui
        """
        self._proposal = None
        self.rollback_discarded.emit()

    def outstanding_confirmations(
        self, proposal: RollbackProposal, typed: Mapping[str, str]
    ) -> tuple[ConfirmationPrompt, ...]:
        """
        The prompts this input does not satisfy, so a page can keep Apply disabled until none are.

        The page never compares phrases itself. Whether a typed phrase counts is a safety
        judgement, and it is answered in one place.

        TAGS: controllers, rollback, gate, confirmation, safety
        """
        return proposal.outstanding(dict(typed))

    def apply_rollback(
        self, proposal: RollbackProposal, typed: Mapping[str, str]
    ) -> WorkerSignals | None:
        """
        Apply a reviewed rollback, refusing while any confirmation is unsatisfied.

        The refusal is not a formality and it is not the last line of defence either: the ledger
        this builds is checked again by the executor before the first command, and again before
        every gated step. A caller reaching this method directly still gets nowhere without the
        phrases.

        TAGS: controllers, rollback, execution, gate, enforcement, veto
        """
        outstanding = self.outstanding_confirmations(proposal, typed)
        if outstanding:
            names = ", ".join(prompt.title for prompt in outstanding)
            return self._refuse(
                f"This rollback is not confirmed: {names}. Type each phrase exactly as it is "
                "shown, then apply.",
                errors.GateNotConfirmedError(ROLLBACK_KEY, proposal.record.site_name),
            )
        transport = self._require_transport()
        if transport is None:
            return None

        ledger = ConfirmationLedger()
        for prompt in proposal.prompts:
            if prompt.gate is not None:
                ledger = ledger.confirm(prompt.gate, typed.get(prompt.key, ""))

        self._busy = True
        self.started.emit()
        self._app.set_status(
            f"Rolling {proposal.record.site_name} back to {proposal.to_release.id} ..."
        )
        worker = self._worker(
            apply_rollback_plan,
            transport,
            proposal,
            ledger,
            self._state.registry,
            journal_root=self._journal_root,
            host=self._host_name(),
        )
        worker.signals.finished.connect(lambda result: self._on_rolled_back(proposal, result))
        worker.signals.completed.connect(self._on_completed)
        return self._app.pool.start(worker)

    # ----------------------------------------------------------------------------------
    # Refusals
    # ----------------------------------------------------------------------------------

    def _profile_id(self) -> str:
        """
        The id of the profile this session is pointed at, for stamping onto a snapshot.

        TAGS: controllers, provenance
        """
        return self._app.simulated_profile().id if self._app.options.simulated else ""

    def _host_name(self) -> str:
        """
        The server's own name, which journals are grouped by.

        TAGS: controllers, journal, provenance
        """
        snapshot = self._state.snapshot
        if snapshot is not None and snapshot.system.hostname:
            return snapshot.system.hostname
        return self._profile_id() or "unknown-host"

    def _require_transport(self) -> Transport | None:
        """
        The open channel, or None having already explained that there is not one.

        TAGS: controllers, transport, connectivity, error-handling
        """
        if self._busy:
            return None
        transport = self._app.transport
        if transport is None or not transport.is_alive():
            self._refuse(
                "No server is connected. Open a channel on the Connections page, or start the "
                "application with --simulated to work against a modelled estate.",
                errors.ConfigurationError("no transport"),
            )
            return None
        return transport

    def _require_record(self, site_name: str) -> DeploymentRecord | None:
        """
        The deployment for a site, or None having already explained that we do not own it.

        TAGS: controllers, ownership-registry, safety, error-handling
        """
        record = self._state.registry.find(site_name)
        if record is None:
            self._refuse(
                f"{site_name!r} is not in the ownership registry, so quayside does not manage it "
                "and will not act on it.",
                errors.OwnershipError(site_name, kind="site"),
            )
        return record

    def _refuse(self, message: str, exc: BaseException) -> None:
        """
        Report a refusal through the same path as a failure, and answer with None.

        TAGS: controllers, error-handling, failure-messages
        """
        self._app.set_status(message)
        self.failed.emit(message, exc)
        return None

    def _worker(self, fn: object, *args: object, **kwargs: object) -> FnWorker:
        """
        Build a worker with its progress and failure already wired, but **not started**.

        Deliberately not `AppController.submit`, which starts the worker and returns its signals
        for the caller to connect to afterwards. A pool thread can reach the end of a fast call
        before the calling thread executes its next line, and a queued connection made after the
        emit never receives it — Qt resolves a signal's receivers at the moment it is emitted, not
        at delivery. The result is then lost silently, which for a health probe against a modelled
        server happens on roughly one attempt in eight.

        Connecting first and starting afterwards removes the race entirely. The caller connects
        `finished` and then hands this to `AppController.pool.start`.

        TAGS: controllers, execution, gui, pyside6, race-condition, defensive
        """
        worker = FnWorker(fn, *args, **kwargs)
        worker.signals.progress.connect(self._app.log.append)
        worker.signals.failed.connect(self._on_failed)
        return worker

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_loaded(self, result: object) -> None:
        """
        Adopt a completed reading and report what it contained.

        A result of the wrong type is ignored rather than unpacked: `finished` carries `object`,
        and a page that connected the wrong worker here should show nothing rather than a
        deployment list built out of whatever that worker returned.

        TAGS: controllers, ownership-registry, gui, defensive
        """
        self._busy = False
        if not isinstance(result, DashboardState):
            return
        self.set_state(result)
        self._app.set_status(
            f"{len(result.records)} deployment(s) recorded, {len(result.drift)} drifted."
        )

    def _on_health(self, site_name: str, reading: object) -> None:
        """
        Record a probe's verdict against the site it was aimed at.

        TAGS: controllers, health, verification, gui
        """
        if not isinstance(reading, HealthReading):
            return
        try:
            registry = self._state.registry.set_health(site_name, reading.state)
        except errors.OwnershipError:
            return
        self._state = replace(self._state, registry=registry)
        self._app.log.append(reading.summary)
        self._app.set_status(f"{site_name}: {reading.state.label}")
        self.health_checked.emit(site_name, reading)
        self.loaded.emit(self._state)

    def _on_log(self, site_name: str, tail: object) -> None:
        """
        Put a log tail into the session log and hand the file list to the page.

        TAGS: controllers, httpplatform, stdout, gui
        """
        if not isinstance(tail, LogTail):
            return
        if tail.lines:
            self._app.log.append(f"--- {tail.tailed} (last {len(tail.lines)} lines) ---")
            self._app.log.extend(tail.lines)
        self._app.log.append(tail.summary)
        self._app.set_status(f"{site_name}: {len(tail.files)} stdout log file(s).")
        self.log_tailed.emit(site_name, tail)

    def _on_rolled_back(self, proposal: RollbackProposal, result: object) -> None:
        """
        Record the outcome of a rollback and move the registry's pointer to match it.

        The registry is updated in memory only. Persisting a release change to the server is the
        deployment engine's write, and doing it from here would put a second writer behind the
        record that decides what this tool may touch.

        TAGS: controllers, rollback, ownership-registry, result, gui
        """
        self._busy = False
        if not isinstance(result, ApplyResult):
            return
        if result.succeeded:
            restored = replace(proposal.record, current_release_id=proposal.to_release.id)
            self._state = replace(self._state, registry=self._state.registry.update(restored))
            self.loaded.emit(self._state)
        self._proposal = None
        self._app.log.append(result.summary_line)
        self._app.set_status(result.summary_line)
        self.rollback_applied.emit(result)

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Record a failed call and republish it for the page.

        The traceback goes to the log and the one-line message to the status bar, which is what
        `AppController.submit` would have done for a worker it started itself. This controller
        starts its own — see `_worker` — so it does that wiring here rather than leaving a failure
        that reaches the page and nothing else.

        TAGS: controllers, error-handling, reporting
        """
        self._busy = False
        self._app.log.append(message)
        if isinstance(exc, BaseException):
            self._app.log.append(format_traceback(exc))
        self._app.set_status(message)
        self.failed.emit(message, exc)

    def _on_completed(self) -> None:
        """
        Clear the busy flag whichever way the work ended.

        TAGS: controllers, execution, defensive
        """
        self._busy = False

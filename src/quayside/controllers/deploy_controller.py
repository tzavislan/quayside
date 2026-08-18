"""
The five deployment stages as one controller: detect, build, check, plan, apply, unwind.

Everything the deploy wizard knows how to decide is decided here. The pages below it collect text
and draw results; this module turns a folder into a `NextProject`, a form into a validated
`DeploymentSpec`, a server into a `PreflightReport`, a request into a `DeploymentPlan`, and an
approved plan into an `ApplyResult`. A widget that answered any of those questions could not be
tested without a display, and the answers are exactly the ones that decide whether somebody else's
production server keeps serving.

Four decisions here are load-bearing.

**Planning runs on the calling thread; everything else runs on the pool.** `build_plan` is pure by
construction — no transport handle, no clock, no file read — so a pool thread buys nothing, and it
would cost something real: a `PlanError` is a *normal outcome* of planning (the module is missing,
the snapshot names another server), and routed through a worker's failure path it would arrive as
a session-level failure with a traceback in the log. It is published on `plan_refused` instead,
with the planner's own sentence, which already tells the operator what to do about it.

**The journal is the apply's event stream.** `PlanExecutor` reports progress as prose, but it
writes a typed record before and after every step, so `JournalledApply` taps the write path and
republishes each record. The apply page therefore renders step status from the same durable
record an incident investigation would read, rather than from parsed log lines.

**Rollback is never automatic.** The executor is built with `rollback_on_failure=False` and the
operator is offered the unwind afterwards. A failure on a shared server is a moment somebody may
want to look at the box before anything else moves, and an automatic unwind removes that choice.

**A probe the channel could not run is reported as no probe at all.** `check_transport_health`
distinguishes the two: an unanswered question is a WARN telling the operator to run the connection
test, while a mismatched echo is a FAIL saying something is rewriting the command stream. The
simulated estate models IIS, HTTP.sys and a filesystem, not an interpreter, so it answers the first
way — and inventing the second from silence is the failure mode that check exists to prevent.

TAGS: controllers, gui, deployment, planning, preflight, execution, rollback, gate, journal
LINKS:
- src/quayside/controllers/app_controller.py — supplies the transport, the worker pool and the log
- src/quayside/controllers/inventory_controller.py — collect_snapshot, reused for the preflight read
- src/quayside/core/localbuild/__init__.py — detect_project, build_standalone and package_release
- src/quayside/core/safety/checks/__init__.py — CheckContext and run_preflight, the eighteen checks
- src/quayside/core/planner/builder.py — plan_deployment, which refuses rather than guessing
- src/quayside/core/executor/engine.py — PlanExecutor, the only thing here that changes a server
- src/quayside/core/safety/gates.py — ConfirmationLedger, the typed confirmations an apply needs
- src/quayside/ui/pages/deploy/README.md — the wizard these signals drive
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QObject, Signal

from quayside.controllers.app_controller import AppController
from quayside.controllers.inventory_controller import collect_snapshot
from quayside.controllers.workers import WorkerSignals
from quayside.core import errors
from quayside.core.executor import Journal, JournalRecord, PlanExecutor
from quayside.core.localbuild import build_standalone, detect_project, package_release
from quayside.core.models import (
    ApplyResult,
    BindingRequest,
    BuildResult,
    DeploymentRecord,
    DeploymentSpec,
    InventorySnapshot,
    NextProject,
    PreflightReport,
    ReleaseArtifact,
    SslFlags,
    StepResult,
    new_release_id,
)
from quayside.core.planner import StepContext
from quayside.core.planner.builder import PlannedDeployment, PlanRequest, plan_deployment
from quayside.core.safety import ConfirmationLedger, GateRequest, OwnershipRegistry
from quayside.core.safety.checks import CheckContext, run_preflight
from quayside.core.transport import Transport

__all__ = [
    "PROBE_EXIT_CODE",
    "PROBE_UNICODE",
    "STAGE_KEYS",
    "ApplyOutcome",
    "BuildOutcome",
    "DeployController",
    "JournalledApply",
    "PreflightOutcome",
    "build_release",
    "collect_and_check",
    "default_build_root",
    "default_journal_root",
    "detect",
    "parse_ports",
    "probe_transport",
    "requested_bindings",
    "run_apply",
    "run_rollback",
]

# The five stages, in the order an operator walks them. The wizard, its stepper and its page stack
# are all built from this tuple, so a stage cannot appear in one and not the others.
STAGE_KEYS: tuple[str, ...] = ("project", "target", "preflight", "plan", "apply")

# The exit code the transport probe asks for. Any non-zero value would do; 7 is chosen because it
# appears nowhere else in this project, so a channel echoing it back is echoing ours.
PROBE_EXIT_CODE = 7

# Deliberately outside ASCII and outside Latin-1. A console that lost the UTF-8 preamble mangles
# this and leaves a site name with an accent in it silently wrong.
PROBE_UNICODE = "sítě-Ünicode-ø"

# Longer than the collector's own budget would need for two one-line commands, short enough that a
# dead channel does not hold the preflight open.
PROBE_TIMEOUT_S = 30.0


def _discard(line: str) -> None:
    """
    Swallow a progress line when the caller asked for no reporting.

    TAGS: controllers, defaults
    """
    del line


def _data_root() -> Path:
    """
    The per-user directory this tool keeps its own state under.

    `%LOCALAPPDATA%` rather than `%PROGRAMDATA%`: a journal records what one operator did with
    their own credentials, and it belongs to them rather than to the machine.

    TAGS: controllers, path, windows, filesystem
    """
    base = os.environ.get("LOCALAPPDATA", "").strip()
    return (Path(base) if base else Path.home() / "AppData" / "Local") / "quayside"


def default_journal_root() -> Path:
    """
    Where apply journals are written when the caller names no other place.

    TAGS: controllers, journal, path, defaults
    """
    return _data_root() / "journals"


def default_build_root() -> Path:
    """
    Where staged releases and their archives are assembled.

    TAGS: controllers, build, artifact, path, defaults
    """
    return _data_root() / "builds"


def parse_ports(text: str) -> tuple[int, ...]:
    """
    Read a comma- or space-separated port list, refusing anything that is not a port.

    Refusing rather than skipping: a typo in a port list is how a deployment lands on a number
    nobody meant, and on this estate the numbers next to the one you meant belong to somebody
    else's site.

    TAGS: controllers, binding, port-conflict, validation, normalization
    """
    ports: list[int] = []
    for token in text.replace(",", " ").split():
        try:
            port = int(token)
        except ValueError as exc:
            raise errors.ConfigurationError(
                f"{token!r} is not a port number. List the ports this site answers on, "
                "separated by commas."
            ) from exc
        if not 1 <= port <= 65535:
            raise errors.ConfigurationError(f"{port} is not in the range 1-65535.")
        if port not in ports:
            ports.append(port)
    return tuple(ports)


def requested_bindings(
    ports: Sequence[int],
    host_header: str,
    *,
    https: bool = False,
    certificate_thumbprint: str = "",
) -> tuple[BindingRequest, ...]:
    """
    Turn a port list into binding requests, with HTTPS always scoped to the host name.

    Every HTTPS binding is built with `SslFlags.SNI`. There is no path here that produces an
    IP-based one: a non-SNI binding on 443 seizes the certificate for the whole address and breaks
    every other HTTPS site sharing it. `BindingRequest` refuses to represent one anyway; this makes
    the refusal unreachable rather than merely enforced.

    The host header is required for HTTPS, and that refusal lives here because the model does not
    make it: `BindingRequest` accepts SNI with an empty host header, which IIS then rejects at
    `appcmd` time — a failure halfway through an apply rather than in a form.

    TAGS: controllers, binding, sni, ssl, host-header, safety, validation
    """
    if https and not host_header.strip():
        raise errors.ConfigurationError(
            "An HTTPS binding has to be scoped to a host name. SNI is what stops a certificate "
            "being seized for the whole address, and SNI needs a host header — so give this site "
            "one, or deploy it over HTTP."
        )
    return tuple(
        BindingRequest(
            port=port,
            protocol="https" if https else "http",
            host_header=host_header,
            ssl_flags=SslFlags.SNI if https else SslFlags.IP_BASED,
            certificate_thumbprint=certificate_thumbprint if https else "",
        )
        for port in ports
    )


# --------------------------------------------------------------------------------------
# The work, written as plain calls so a pool thread can run them knowing nothing about Qt
# --------------------------------------------------------------------------------------


def detect(directory: Path, *, on_progress: Callable[[str], None] | None = None) -> NextProject:
    """
    Inspect a directory and describe the Next.js project in it.

    Raises `BuildError` when there is nothing to deploy. A project that merely lacks
    `output: "standalone"` comes back described rather than refused — that is a verdict the
    operator has to see and fix in their own repository, and the project stage is where it is said.

    TAGS: controllers, build, nextjs, standalone, project, detection
    """
    report = on_progress if on_progress is not None else _discard
    project = detect_project(Path(directory))
    report(
        f"{project.display_name}: Next {project.next_version or 'version not declared'}, "
        f"built with {project.package_manager.value}, standalone output "
        f"{'declared' if project.has_standalone_output else 'NOT declared'}."
    )
    return project


@dataclass(frozen=True, slots=True)
class BuildOutcome:
    """
    One local build and the archive packed from it.

    TAGS: controllers, build, artifact, standalone, value-object
    """

    project: NextProject
    result: BuildResult
    artifact: ReleaseArtifact

    @property
    def summary(self) -> str:
        """
        The line the project stage shows once a build has finished.

        TAGS: controllers, build, presentation, summary
        """
        return (
            f"{self.artifact.path.name} — {self.artifact.size_mb:.1f} MB, "
            f"sha256 {self.artifact.short_digest}, built in "
            f"{self.result.duration_seconds:.0f}s"
        )


def build_release(
    project: NextProject,
    output_root: Path,
    release_id: str,
    *,
    environment: dict[str, str] | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> BuildOutcome:
    """
    Build the project and pack the standalone output into one archive.

    `build_standalone` is the strict form: it refuses a build that exited zero and left no
    `server.js` behind, because everything downstream assumes one exists and finding out while
    assembling the archive produces a far worse message.

    TAGS: controllers, build, nextjs, standalone, artifact, execution
    """
    report = on_progress if on_progress is not None else _discard
    report(f"Building {project.display_name} with {' '.join(project.build_argv)} ...")
    result = build_standalone(project, report, env=environment)
    report(f"Build finished in {result.duration_seconds:.0f}s; packaging release {release_id}.")
    artifact = package_release(
        project, Path(output_root), release_id=release_id, on_output=report
    )
    return BuildOutcome(project=project, result=result, artifact=artifact)


def probe_transport(
    transport: Transport, *, on_progress: Callable[[str], None] | None = None
) -> dict[str, str]:
    """
    Prove the channel echoes what it is sent and reports a failure as a failure.

    Two round trips. The first echoes a nonce and a non-ASCII string; the second exits with a known
    non-zero code. The second is the one that matters — Windows OpenSSH under an allocated PTY
    reports status 0 for everything, so a deploy over such a channel reports success for every step
    that actually failed.

    **A channel that could not run the probe at all returns an empty mapping**, which preflight
    reads as "not verified" rather than as "verified and wrong". The distinction is the whole point:
    a mismatched echo means something is rewriting the command stream and no deployment may cross
    it; silence means nobody has asked yet.

    The catch is broad for that reason. Every way of failing to *issue* the probe — a dead socket,
    an authentication error raised late, a channel that refuses the command outright — leaves the
    question unanswered, and the answer to an unanswered question is never "verified".

    TAGS: controllers, transport, preflight, ssh, openssh, exit-code, safety, defensive
    """
    report = on_progress if on_progress is not None else _discard
    nonce = f"qs-{uuid.uuid4().hex[:8]}"
    started = time.monotonic()
    try:
        echo = transport.run_ps(
            f'Write-Output "{nonce}"\nWrite-Output "{PROBE_UNICODE}"', timeout=PROBE_TIMEOUT_S
        )
        if echo.failed:
            report(
                "This channel would not run the transport probe, so its ability to report a "
                "failure has not been established."
            )
            return {}
        codes = transport.run_ps(f"exit {PROBE_EXIT_CODE}", timeout=PROBE_TIMEOUT_S)
    except Exception as exc:
        report(f"The transport probe could not be issued: {exc}")
        return {}

    lines = [line.strip() for line in echo.stdout.splitlines() if line.strip()]
    observed = codes.exit_code
    report(f"Transport probe: exit {observed} for a command that asked for {PROBE_EXIT_CODE}.")
    return {
        "nonce": nonce,
        "nonceEcho": lines[0] if lines else "",
        "unicode": PROBE_UNICODE,
        "unicodeEcho": lines[1] if len(lines) > 1 else "",
        "expectedExitCode": str(PROBE_EXIT_CODE),
        "observedExitCode": str(observed),
        "exitCodeFidelity": "ok" if observed == PROBE_EXIT_CODE else "swallowed",
        "latencySeconds": f"{(time.monotonic() - started) / 2:.3f}",
    }


@dataclass(frozen=True, slots=True)
class PreflightOutcome:
    """
    One preflight pass: the snapshot it read, the probe it made, and the verdicts it produced.

    The snapshot travels with the report because the plan is built against *that* picture. Keeping
    them together is what stops a plan being built from a snapshot the report never saw.

    TAGS: controllers, preflight, snapshot, report, value-object
    """

    snapshot: InventorySnapshot
    excluded_ranges: tuple[tuple[int, int], ...]
    report: PreflightReport


def collect_and_check(
    transport: Transport,
    spec: DeploymentSpec,
    ownership: OwnershipRegistry,
    *,
    project: NextProject | None = None,
    artifact: ReleaseArtifact | None = None,
    confirmed_gates: frozenset[str] = frozenset(),
    on_progress: Callable[[str], None] | None = None,
) -> PreflightOutcome:
    """
    Read the server and run all eighteen checks against what came back.

    One call rather than two because a report has to describe a snapshot somebody actually took.
    Collecting separately and checking later would let the two drift by however long the operator
    left the window open.

    TAGS: controllers, preflight, inventory, safety-check, read-only, execution
    """
    report = on_progress if on_progress is not None else _discard
    collected = collect_snapshot(
        transport, server_profile_id=spec.server_profile_id, on_progress=report
    )
    context = CheckContext(
        spec=spec,
        snapshot=collected.snapshot,
        ownership=ownership,
        project=project,
        artifact_size_bytes=artifact.size_bytes if artifact is not None else 0,
        build_root=artifact.source_root if artifact is not None else None,
        confirmed_gates=confirmed_gates,
        transport_probe=probe_transport(transport, on_progress=report),
        excluded_port_ranges=collected.excluded_ranges,
    )
    verdicts = run_preflight(context)
    report(f"Preflight: {verdicts.summary_line}.")
    return PreflightOutcome(
        snapshot=collected.snapshot,
        excluded_ranges=collected.excluded_ranges,
        report=verdicts,
    )


class JournalledApply(Journal):
    """
    The apply journal, with every record it writes republished as it is written.

    The executor reports progress as prose and records it as data. This taps the data: one callback
    per record, on the same call that put the record on disk, so the apply page renders step status
    from the durable record rather than from parsed log lines.

    Only `append` is overridden, and deliberately only `append`: it is the single write path every
    typed helper on the base class funnels through, so one override republishes all seven record
    kinds. A subclass that tapped the helpers instead would go stale the day an eighth is added.

    TAGS: controllers, journal, execution, step, write-ahead, audit-trail
    LINKS:
    - src/quayside/core/executor/journal.py — the base class, and the sole write path tapped here
    """

    def __init__(
        self,
        path: Path,
        on_record: Callable[[JournalRecord], None],
        *,
        sync: bool = True,
    ) -> None:
        super().__init__(path, sync=sync)
        self._on_record = on_record

    def append(self, kind: str, **data: object) -> JournalRecord:
        """
        Write one record, then publish it.

        Published after the write, never before: a subscriber that redrew a step as started before
        the record describing it reached disk would be showing an attempt nothing knows to undo.

        TAGS: controllers, journal, write-ahead, execution
        """
        record = super().append(kind, **data)
        self._on_record(record)
        return record


@dataclass(frozen=True, slots=True)
class ApplyOutcome:
    """
    What one apply produced, and the executor that produced it.

    The executor travels with the result because the unwind is offered afterwards rather than run
    automatically, and only the executor that entered the steps knows which ones it entered.

    TAGS: controllers, execution, apply, rollback, value-object
    """

    result: ApplyResult
    executor: PlanExecutor
    journal_path: Path


def claim_for_apply(
    ownership: OwnershipRegistry, spec: DeploymentSpec
) -> OwnershipRegistry:
    """
    Ensure the registry claims the site this plan creates, so the lint permits our own steps.

    Without this the tool refuses itself. The executor lints every command against the registry,
    and a fresh deploy's own `appcmd start site` and `Restart-WebAppPool` read as mutations of an
    object nobody owns — so the apply creates the site, creates the pool, uploads the release, and
    then aborts at the first command that touches what it just built.

    The claim is made here rather than after a successful apply because ownership is established by
    the act of creating the object, not by the deployment finishing. A run that fails halfway has
    still created a site, and the registry has to say so or the unwind cannot touch it either.

    Nothing is adopted: if a site of that name already exists and is not ours, `site-name-collision`
    has already FAILed and no plan was produced. This only ever claims something the plan itself
    brings into existence.

    TAGS: safety, ownership-registry, execution, apply, veto
    """
    if ownership.owns_site(spec.site_name):
        return ownership

    # The record carries the registry's own profile id rather than the spec's. A registry is
    # per-server and refuses a record naming a different one, and the two can legitimately differ
    # in spelling while meaning the same target. Letting that mismatch raise here would abort the
    # apply from inside a worker thread, which surfaces as a deployment that simply stops.
    record = DeploymentRecord(
        server_profile_id=ownership.server_profile_id,
        site_name=spec.site_name,
        app_pool_name=spec.app_pool_name,
        deploy_root=spec.deploy_root,
    )
    try:
        return ownership.claim(record)
    except errors.OwnershipError:
        # Already claimed by a concurrent path, or otherwise unclaimable. The lint will refuse the
        # steps and the apply will stop with an explanation, which is the correct failure — far
        # better than an unhandled exception with no verdict attached.
        return ownership


def run_apply(
    planned: PlannedDeployment,
    spec: DeploymentSpec,
    ownership: OwnershipRegistry,
    release_id: str,
    transport: Transport,
    journal: Journal,
    ledger: ConfirmationLedger,
    artifact: ReleaseArtifact | None = None,
    *,
    on_progress: Callable[[str], None] | None = None,
) -> ApplyOutcome:
    """
    Apply an approved plan against a live server, without unwinding it on failure.

    `rollback_on_failure=False` is deliberate and is the only setting this controller uses. The
    unwind is offered to the operator afterwards: a failure on a box hosting other people's sites
    is a moment somebody may want to look at the server before anything else moves, and an
    automatic rollback takes that decision away.

    TAGS: controllers, execution, apply, gate, journal, rollback
    """
    report = on_progress if on_progress is not None else _discard
    context = StepContext(
        spec=spec,
        ownership=claim_for_apply(ownership, spec),
        release_id=release_id,
        transport=transport,
        progress=report,
        artifact=artifact,
    )
    executor = PlanExecutor(context, planned.steps, journal, rollback_on_failure=False)
    result = executor.apply(planned.plan, ledger)
    return ApplyOutcome(result=result, executor=executor, journal_path=journal.path)


def run_rollback(executor: PlanExecutor, reason: str) -> tuple[StepResult, ...]:
    """
    Undo every step the executor entered, most recent first.

    Takes no progress callback: the executor already holds the one the apply was given, and the
    rollback narrates itself through that same sink, so the unwind appears in the log immediately
    below the failure that prompted it.

    TAGS: controllers, rollback, execution, ordering
    """
    return executor.unwind(reason)


class DeployController(QObject):
    """
    One deployment, from a folder on this machine to a site answering on a server.

    Constructed with the session's `AppController`, from which it takes the transport, the worker
    pool and the log. It holds no widget and starts no thread of its own, so the whole pipeline —
    detect, build, check, plan, apply, unwind — is drivable from a test with no window at all.

    Progress in every stage is reported through the session log. `journal_record` carries the typed
    per-step events an apply produces, and everything else arrives as a finished result object.

    TAGS: controllers, gui, deployment, planning, preflight, execution
    LINKS:
    - src/quayside/ui/pages/deploy/wizard.py — the only widget that consumes these signals
    """

    project_detected = Signal(object)
    build_finished = Signal(object)
    preflight_finished = Signal(object)
    plan_built = Signal(object)
    plan_refused = Signal(str)
    gate_confirmed = Signal(object)
    journal_record = Signal(object)
    apply_finished = Signal(object)
    rollback_finished = Signal(object)
    busy_changed = Signal(bool)
    failed = Signal(str, object)

    def __init__(
        self,
        app: AppController,
        *,
        journal_root: Path | None = None,
        build_root: Path | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._app = app
        self._journal_root = Path(journal_root) if journal_root else default_journal_root()
        self._build_root = Path(build_root) if build_root else default_build_root()
        self._ownership = OwnershipRegistry(self._profile_id())
        self._ledger = ConfirmationLedger()

        self._project: NextProject | None = None
        self._build: BuildOutcome | None = None
        self._spec: DeploymentSpec | None = None
        self._preflight: PreflightOutcome | None = None
        self._planned: PlannedDeployment | None = None
        self._apply: ApplyOutcome | None = None
        self._rollback: tuple[StepResult, ...] = ()
        self._acknowledged: set[str] = set()
        self._release_id = new_release_id()
        self._busy = False
        # Held so the signals object the apply's progress callback is bound to outlives the worker
        # that created it; the executor keeps unwinding through that same sink afterwards.
        self._apply_signals: WorkerSignals | None = None

    # ----------------------------------------------------------------------------------
    # What the wizard reads
    # ----------------------------------------------------------------------------------

    @property
    def app(self) -> AppController:
        """
        The session services this controller was built around.

        TAGS: controllers, gui
        """
        return self._app

    @property
    def is_busy(self) -> bool:
        """
        True while any stage has work in flight.

        TAGS: controllers, execution
        """
        return self._busy

    @property
    def release_id(self) -> str:
        """
        The id this deployment's release directory and archive are named after.

        Minted once, when the controller is constructed, rather than per stage: it names the build
        that was packaged, the directory the plan unpacks into and the journal the apply writes, and
        a second reading of the clock would put those three in different places.

        TAGS: controllers, release-id, deployment
        """
        return self._release_id

    @property
    def project(self) -> NextProject | None:
        """
        The detected project, or None before a folder has been chosen.

        TAGS: controllers, project, nextjs
        """
        return self._project

    @property
    def build(self) -> BuildOutcome | None:
        """
        The completed build and its archive, or None before one has been produced.

        TAGS: controllers, build, artifact
        """
        return self._build

    @property
    def spec(self) -> DeploymentSpec | None:
        """
        The validated request, or None before the target form has been accepted.

        TAGS: controllers, deployment-spec, request
        """
        return self._spec

    @property
    def preflight(self) -> PreflightOutcome | None:
        """
        The last preflight pass, or None before the checks have been run.

        TAGS: controllers, preflight, report
        """
        return self._preflight

    @property
    def planned(self) -> PlannedDeployment | None:
        """
        The plan and its executable steps, or None before one has been built.

        TAGS: controllers, planning, plan
        """
        return self._planned

    @property
    def applied(self) -> ApplyOutcome | None:
        """
        The result of the last apply, or None before one has run.

        TAGS: controllers, execution, apply, result
        """
        return self._apply

    @property
    def ownership(self) -> OwnershipRegistry:
        """
        The registry every plan is checked against; empty until one is installed.

        TAGS: controllers, ownership-registry
        """
        return self._ownership

    def set_ownership(self, registry: OwnershipRegistry) -> None:
        """
        Install the ownership registry this deployment is planned against.

        TAGS: controllers, ownership-registry, safety
        """
        self._ownership = registry

    # ----------------------------------------------------------------------------------
    # Preflight acknowledgement and gates
    # ----------------------------------------------------------------------------------

    @property
    def acknowledged(self) -> frozenset[str]:
        """
        The names of the warnings the operator has accepted.

        TAGS: controllers, preflight, approval
        """
        return frozenset(self._acknowledged)

    def acknowledge(self, name: str, accepted: bool = True) -> None:
        """
        Record, or withdraw, the operator's acceptance of one warning.

        TAGS: controllers, preflight, approval, severity
        """
        if accepted:
            self._acknowledged.add(name)
        else:
            self._acknowledged.discard(name)

    @property
    def outstanding_warnings(self) -> tuple[str, ...]:
        """
        Warnings from the last preflight that have not been acknowledged, in report order.

        TAGS: controllers, preflight, approval, severity
        """
        if self._preflight is None:
            return ()
        return tuple(
            result.name
            for result in self._preflight.report.warnings
            if result.name not in self._acknowledged
        )

    @property
    def preflight_clears(self) -> bool:
        """
        Whether this preflight permits the deployment to proceed to planning.

        A single FAIL means no, and there is no argument, no flag and no parameter that changes
        that. Warnings must each be acknowledged, which is a different question: a warning is a
        fact the operator has to have read, and a failure is a condition on the server that has to
        change before anything is planned against it.

        TAGS: controllers, preflight, safety, veto, approval
        """
        if self._preflight is None:
            return False
        return not self._preflight.report.blocks_planning and not self.outstanding_warnings

    @property
    def gates(self) -> tuple[GateRequest, ...]:
        """
        Every typed confirmation the current plan needs.

        TAGS: controllers, gate, planning
        """
        return self._planned.gates if self._planned is not None else ()

    @property
    def outstanding_gates(self) -> tuple[GateRequest, ...]:
        """
        The gates this plan needs that have not been confirmed yet.

        TAGS: controllers, gate, confirmation, approval
        """
        return self._ledger.outstanding(self.gates)

    def confirm_gate(self, request: GateRequest, typed: str) -> bool:
        """
        Record a typed confirmation, reporting whether the phrase matched.

        Returns a bool rather than raising because a mistyped phrase is an ordinary thing for a
        person to do at two in the morning, and the dialog answers it by staying open.

        A confirmation is published rather than assumed to be seen by whoever collected it: the
        Apply button is enabled by the *absence* of outstanding gates, and a view that only
        redrew when it happened to be the one that asked would show a stale refusal.

        TAGS: controllers, gate, confirmation, approval
        """
        try:
            self._ledger = self._ledger.confirm(request, typed)
        except errors.GateNotConfirmedError:
            return False
        self._app.log.append(
            f"Gate confirmed: {request.gate_id.value} for step {request.step_id or '(none)'}."
        )
        self.gate_confirmed.emit(request)
        return True

    # ----------------------------------------------------------------------------------
    # Stage 1 — the project
    # ----------------------------------------------------------------------------------

    def detect_project(self, directory: Path) -> WorkerSignals:
        """
        Inspect a folder and describe the Next.js project in it.

        TAGS: controllers, project, nextjs, detection, execution
        """
        self._set_busy(True)
        self._app.set_status(f"Inspecting {directory} ...")
        signals = self._app.submit(detect, Path(directory))
        self._finish(signals)
        signals.finished.connect(self._on_project)
        return signals

    def start_build(self, environment: dict[str, str] | None = None) -> WorkerSignals | None:
        """
        Build the detected project and pack the standalone output, streaming to the log.

        Returns None when there is no project to build; the caller has already been told why
        through `failed`, so this is a refusal rather than an error.

        TAGS: controllers, build, nextjs, standalone, execution
        """
        if self._project is None:
            self._refuse("Choose a project folder before building it.")
            return None
        self._set_busy(True)
        self._app.set_status(f"Building {self._project.display_name} ...")
        signals = self._app.submit(
            build_release,
            self._project,
            self._build_root,
            self._release_id,
            environment=environment,
        )
        self._finish(signals)
        signals.finished.connect(self._on_build)
        return signals

    def adopt_build(self, outcome: BuildOutcome) -> None:
        """
        Install a finished build as this deployment's payload, whatever produced it.

        Public because a fresh `npm run build` is not the only source: an archive packaged earlier
        and a build produced by another tool arrive the same way, and both have to be adoptable
        without pretending a build ran.

        TAGS: controllers, build, artifact, deployment
        """
        self._project = outcome.project
        self._build = outcome
        self.build_finished.emit(outcome)

    # ----------------------------------------------------------------------------------
    # Stage 2 — the target
    # ----------------------------------------------------------------------------------

    def compose_spec(
        self,
        *,
        site_name: str,
        app_pool_name: str,
        deploy_root: str,
        host_header: str = "",
        ports: Iterable[int] = (),
        https: bool = False,
        certificate_thumbprint: str = "",
        node_version: str = "",
        releases_to_retain: int = 5,
    ) -> DeploymentSpec:
        """
        Build and install the validated request from what the target form collected.

        Validation belongs to `DeploymentSpec` and `BindingRequest`, not here: an empty site name,
        a port out of range or an HTTPS binding with no host header all raise out of the model, and
        the page turns that into its notice line. Checking twice would be two places for the rules
        to disagree.

        TAGS: controllers, deployment-spec, binding, validation, request
        """
        spec = DeploymentSpec(
            server_profile_id=self._profile_id(),
            site_name=site_name.strip(),
            app_pool_name=app_pool_name.strip(),
            deploy_root=Path(deploy_root.strip()),
            host_header=host_header.strip(),
            bindings=requested_bindings(
                tuple(ports),
                host_header.strip(),
                https=https,
                certificate_thumbprint=certificate_thumbprint.strip(),
            ),
            certificate_thumbprint=certificate_thumbprint.strip(),
            node_version=node_version.strip(),
            releases_to_retain=max(1, releases_to_retain),
        )
        self._spec = spec
        return spec

    def discard_spec(self) -> None:
        """
        Forget the composed request, and the plan that was built from it.

        Called when the target form is edited. A plan describes one specific request; leaving it
        on screen after the request changed would offer an operator an approval for a deployment
        they have stopped asking for.

        TAGS: controllers, deployment-spec, planning, safety
        """
        self._spec = None
        self._planned = None

    # ----------------------------------------------------------------------------------
    # Stage 3 — preflight
    # ----------------------------------------------------------------------------------

    def run_checks(self) -> WorkerSignals | None:
        """
        Read the server and run the eighteen checks against this request.

        TAGS: controllers, preflight, safety-check, inventory, execution
        """
        if self._spec is None:
            self._refuse("Describe the target before running the checks.")
            return None
        transport = self._app.transport
        if transport is None or not transport.is_alive():
            self._refuse(
                "No server is connected. Open a channel on the Connections page, or start the "
                "application with --simulated to work against the modelled estate."
            )
            return None

        self._set_busy(True)
        self._acknowledged.clear()
        self._app.set_status("Running preflight (read-only) ...")
        signals = self._app.submit(
            collect_and_check,
            transport,
            self._spec,
            self._ownership,
            project=self._project,
            artifact=self._build.artifact if self._build is not None else None,
            confirmed_gates=frozenset(
                gate.value for gate in self._ledger.confirmed_gates()
            ),
        )
        self._finish(signals)
        signals.finished.connect(self._on_preflight)
        return signals

    # ----------------------------------------------------------------------------------
    # Stage 4 — the plan
    # ----------------------------------------------------------------------------------

    def build_plan(
        self,
        *,
        module_package: Path | None = None,
        node_archive: Path | None = None,
        rollback: bool = False,
    ) -> PlannedDeployment | None:
        """
        Turn the request and the collected snapshot into an ordered, hashed plan.

        Run here rather than on a pool thread: planning performs no I/O by construction, and a
        `PlanError` is a normal answer — the server has no HttpPlatformHandler and no installer was
        supplied, the snapshot names a different machine, the site belongs to somebody else. Those
        are published on `plan_refused` with the planner's own sentence, because that sentence
        already names the thing the operator has to change.

        TAGS: controllers, planning, plan, gate, content-hash, error-handling
        """
        if self._spec is None or self._preflight is None:
            self._refuse("Run preflight before building a plan.")
            return None

        request = PlanRequest(
            release_id=self._release_id,
            artifact=self._build.artifact if self._build is not None else None,
            node_archive=node_archive,
            module_package=module_package,
            rollback=rollback,
        )
        try:
            planned = plan_deployment(
                self._spec, self._preflight.snapshot, self._ownership, request=request
            )
        except errors.QuaysideError as exc:
            self._planned = None
            self._ledger = ConfirmationLedger()
            message = str(exc)
            self._app.log.append(f"No plan was built: {message}")
            self._app.set_status("The planner refused this request.")
            self.plan_refused.emit(message)
            return None

        self._planned = planned
        self._ledger = ConfirmationLedger()
        self._app.log.append(
            f"Plan {planned.plan.short_hash}: {len(planned.plan)} step(s), "
            f"{len(planned.plan.server_global_steps)} server-global, "
            f"{len(planned.gates)} gate(s)."
        )
        self._app.set_status(f"{planned.shape.label} — plan {planned.plan.short_hash}.")
        self.plan_built.emit(planned)
        return planned

    # ----------------------------------------------------------------------------------
    # Stage 5 — apply, and the unwind that may follow it
    # ----------------------------------------------------------------------------------

    def start_apply(self) -> WorkerSignals | None:
        """
        Apply the approved plan, refusing while any gate it needs is unconfirmed.

        The refusal is a courtesy, not the enforcement point: `PlanExecutor` checks every gate for
        itself before it dispatches anything and again immediately before each gated step. A
        question asked in the interface is not a guarantee.

        TAGS: controllers, execution, apply, gate, enforcement
        """
        planned, transport = self._planned, self._app.transport
        if planned is None or self._spec is None:
            self._refuse("Build a plan before applying it.")
            return None
        if transport is None or not transport.is_alive():
            self._refuse("No server is connected, so there is nothing to apply this plan to.")
            return None
        outstanding = self.outstanding_gates
        if outstanding:
            names = ", ".join(request.gate_id.value for request in outstanding)
            self._refuse(f"These gates have not been confirmed yet: {names}.")
            return None

        journal = JournalledApply(
            self._journal_path(),
            self.journal_record.emit,
        )
        self._rollback = ()
        self._set_busy(True)
        self._app.set_status(f"Applying plan {planned.plan.short_hash} ...")
        signals = self._app.submit(
            run_apply,
            planned,
            self._spec,
            self._ownership,
            self._release_id,
            transport,
            journal,
            self._ledger,
            self._build.artifact if self._build is not None else None,
        )
        self._apply_signals = signals
        self._finish(signals)
        signals.finished.connect(self._on_applied)
        return signals

    def start_rollback(self) -> WorkerSignals | None:
        """
        Undo every step the failed apply entered, in reverse.

        TAGS: controllers, rollback, execution, ordering
        """
        outcome = self._apply
        if outcome is None:
            self._refuse("Nothing has been applied, so there is nothing to unwind.")
            return None

        reason = outcome.result.aborted_reason or outcome.result.summary_line
        self._set_busy(True)
        self._app.set_status("Rolling the deployment back ...")
        signals = self._app.submit(run_rollback, outcome.executor, reason, log_progress=False)
        self._finish(signals)
        signals.finished.connect(self._on_rolled_back)
        return signals

    # ----------------------------------------------------------------------------------
    # Internals
    # ----------------------------------------------------------------------------------

    def _profile_id(self) -> str:
        """
        The id of the profile this session is pointed at, stamped onto every spec and snapshot.

        TAGS: controllers, provenance, server-profile
        """
        return self._app.simulated_profile().id if self._app.options.simulated else ""

    def _journal_path(self) -> Path:
        """
        Where this deployment's journal is written.

        Named after the site rather than the host: in simulated mode every deployment shares one
        host name, and a journal per site is what makes two demo runs distinguishable.

        TAGS: controllers, journal, path, release-id
        """
        host = self._spec.site_name if self._spec is not None else "unknown"
        return Journal.for_release(self._journal_root, host, self._release_id).path

    def _set_busy(self, busy: bool) -> None:
        """
        Publish the busy state the wizard disables its controls from.

        TAGS: controllers, execution, gui
        """
        self._busy = busy
        self.busy_changed.emit(busy)

    def _finish(self, signals: WorkerSignals) -> None:
        """
        Wire the endings every stage shares: clear the busy flag, and report a failure.

        Called **before** the caller connects its own result slot, and that ordering is the point.
        Qt delivers slots in connection order, and `completed` arrives as a separate queued event
        after `finished` — so a stage that redrew from its result slot would find the controller
        still claiming to be busy and would disable the very button it had just enabled.

        TAGS: controllers, execution, error-handling, ordering, gui
        """
        signals.finished.connect(lambda _result: self._set_busy(False))
        signals.failed.connect(self._on_failed)
        signals.completed.connect(lambda: self._set_busy(False))

    def _refuse(self, message: str) -> None:
        """
        Report a request this controller will not carry out, and why.

        TAGS: controllers, error-handling, ux
        """
        self._app.set_status(message)
        self.failed.emit(message, errors.ConfigurationError(message))

    def _on_project(self, result: object) -> None:
        """
        Adopt a detected project.

        TAGS: controllers, project, gui
        """
        if not isinstance(result, NextProject):
            return
        self._project = result
        self._app.set_status(f"{result.display_name} is ready to build.")
        self.project_detected.emit(result)

    def _on_build(self, result: object) -> None:
        """
        Adopt a finished build and its archive.

        TAGS: controllers, build, artifact, gui
        """
        if not isinstance(result, BuildOutcome):
            return
        self._app.set_status(result.summary)
        self.adopt_build(result)

    def _on_preflight(self, result: object) -> None:
        """
        Adopt a finished preflight pass.

        TAGS: controllers, preflight, gui
        """
        if not isinstance(result, PreflightOutcome):
            return
        self._preflight = result
        self._planned = None
        self._app.set_status(f"Preflight: {result.report.summary_line}.")
        self.preflight_finished.emit(result)

    def _on_applied(self, result: object) -> None:
        """
        Adopt the outcome of an apply, successful or not.

        TAGS: controllers, execution, apply, gui
        """
        if not isinstance(result, ApplyOutcome):
            return
        self._apply = result
        self._app.set_status(result.result.summary_line)
        self.apply_finished.emit(result)

    def _on_rolled_back(self, result: object) -> None:
        """
        Adopt the results of an unwind.

        TAGS: controllers, rollback, gui
        """
        if not isinstance(result, tuple):
            return
        self._rollback = result
        self._app.set_status(f"Rolled back {len(result)} step(s).")
        self.rollback_finished.emit(result)

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Republish a stage failure; its traceback is already in the log.

        TAGS: controllers, error-handling
        """
        self.failed.emit(message, exc)

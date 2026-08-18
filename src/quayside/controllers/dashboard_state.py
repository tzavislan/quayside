"""
The dashboard's Qt-free half: one reading of a server, what it renders to, and what it proposes.

Everything here is a plain function over plain values. It reads the ownership registry the server
carries at `C:\\ProgramData\\quayside\\ownership.json`, collects an inventory beside it, and
compares the two — the registry is the record of what quayside created, the snapshot is the truth,
and `detect_drift` reports where they part company. Nothing in this module corrects a difference,
and nothing in it offers to: drift is somebody having edited our site by hand, which is information
about the world rather than an error to paper over.

It also builds the rollback an operator may ask for. `propose_rollback` runs the real planner and
returns the plan with the phrases that must be typed before it may run; `apply_rollback_plan` runs
it through the ordinary executor, journal and command lint included. Neither is reachable without
the other, and the confirmations sit between them.

Split from `dashboard_controller.py` along the seam this codebase cares about most: nothing here
imports Qt, so every judgement the dashboard makes — which release a rollback lands on, what a
health state is coloured, whether a typed phrase counts — is testable with no display and no event
loop. The controller beside it owns the threads and the signals and nothing else.

TAGS: controllers, ownership-registry, drift-detection, rollback, health, journal, presentation
LINKS:
- src/quayside/controllers/dashboard_controller.py — the Qt half that drives these functions
- src/quayside/controllers/inventory_controller.py — Cell, TableModel and the collector reused here
- src/quayside/core/safety/ownership.py — the registry read from the server and its drift check
- src/quayside/core/planner/builder.py — plan_deployment, which builds the rollback under review
- src/quayside/core/executor/engine.py — PlanExecutor, which applies it behind the confirmations
- src/quayside/core/executor/journal.py — the JSONL history rendered newest first
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from quayside.controllers.inventory_controller import (
    FAIL,
    INFO,
    OK,
    PLAIN,
    WARN,
    Cell,
    TableModel,
    collect_snapshot,
    describe_age,
)
from quayside.core import errors
from quayside.core.executor import (
    APPLY_FINISHED,
    Journal,
    JournalRecord,
    LoopbackHealthCheck,
    PlanExecutor,
    journal_path,
    read_journal,
)
from quayside.core.models import (
    ApplyResult,
    BindingRequest,
    DeploymentRecord,
    DeploymentSpec,
    HealthState,
    IisSite,
    InventorySnapshot,
    Release,
)
from quayside.core.planner import StepContext
from quayside.core.planner.builder import PlannedDeployment, PlanRequest, plan_deployment
from quayside.core.safety import (
    SERVER_REGISTRY_PATH,
    ConfirmationLedger,
    DriftFinding,
    GateRequest,
    OwnershipRegistry,
    normalize_confirmation,
    registry_from_json,
)
from quayside.core.transport import Transport

__all__ = [
    "DEPLOYMENT_COLUMNS",
    "HEALTH_SEVERITY",
    "JOURNAL_COLUMNS",
    "LOG_ROTATION_NOTE",
    "ROLLBACK_KEY",
    "TAIL_LINES",
    "ConfirmationPrompt",
    "DashboardState",
    "LogTail",
    "RollbackProposal",
    "apply_rollback_plan",
    "collect_dashboard",
    "deployments_table",
    "drift_lines",
    "health_check_for",
    "health_severity",
    "journal_table",
    "plan_table",
    "propose_rollback",
    "read_deployment_journal",
    "read_server_registry",
    "spec_for_record",
    "tail_site_log",
]

# Columns for the three grids this stage draws, declared where the builders are so a renamed
# column cannot appear in one and not in the view that reads it back.
DEPLOYMENT_COLUMNS = ("Site", "Application pool", "Current release", "Health", "Last deploy",
                      "Releases")
JOURNAL_COLUMNS = ("When", "Record", "Step", "Detail")
PLAN_COLUMNS = ("#", "Step", "Risk", "Reversible", "Commands")

# How much of a stdout log is pulled back. HttpPlatformHandler appends to these forever, so the
# file on a server that has been up a year is measured in hundreds of megabytes; asking for the
# last few hundred lines is the difference between a log view and a transfer nobody wanted.
TAIL_LINES = 200

LOG_ROTATION_NOTE = (
    "HttpPlatformHandler never rotates its stdout log: it appends to one file for the life of the "
    f"site, which is why every deployment prunes this directory. Only the last {TAIL_LINES} lines "
    "of the newest file are read."
)

# The key the rollback's own confirmation is filed under, alongside one key per gate the plan
# carries. Gate keys are the gate's own id, so two of them can never collide.
ROLLBACK_KEY = "rollback"

# Severity names, matching the keys `ui.theme.severity_color` understands. NOT_DEPLOYED and
# UNKNOWN are both info rather than one of them green: neither has been shown to serve, and
# colouring an unchecked site as healthy claims something nobody asked the server.
HEALTH_SEVERITY: dict[HealthState, str] = {
    HealthState.HEALTHY: OK,
    HealthState.DEGRADED: WARN,
    HealthState.DOWN: FAIL,
    HealthState.NOT_DEPLOYED: INFO,
    HealthState.UNKNOWN: INFO,
}

HEALTH_TIPS: dict[HealthState, str] = {
    HealthState.HEALTHY: "It answered a loopback request below 400 when it was last asked.",
    HealthState.DEGRADED: "It answered with an error status, so the process is at least running.",
    HealthState.DOWN: "Nothing answered, or the handler could not reach the Node process at all.",
    HealthState.NOT_DEPLOYED: "No release has been made current for this site yet.",
    HealthState.UNKNOWN: "It has not been asked for a page since the tool started.",
}

NO_DEPLOYMENTS_NOTE = (
    f"This tool has deployed nothing to this server. Its registry at {SERVER_REGISTRY_PATH} lists "
    "what it created, and an empty one is the honest answer for a machine it has never touched — "
    "ownership is recorded, never inferred from a name."
)


def _discard(line: str) -> None:
    """
    Swallow a progress line when the caller asked for no reporting.

    TAGS: controllers, defaults
    """
    del line


def _now() -> datetime:
    """
    Current UTC time, used for ageing a recorded deployment.

    TAGS: timestamp, timezone
    """
    return datetime.now(timezone.utc)


def _model(key: str, title: str, columns: Sequence[str], rows: Sequence[tuple[Cell, ...]],
           note: str, empty: str) -> TableModel:
    """
    Assemble one grid's model.

    TAGS: controllers, presentation, factory
    """
    return TableModel(key, title, tuple(columns), tuple(rows), note, empty)


def health_severity(state: HealthState) -> str:
    """
    The severity name a health state is drawn in.

    TAGS: controllers, health, severity, presentation
    """
    return HEALTH_SEVERITY.get(state, INFO)


# --------------------------------------------------------------------------------------
# Reading the server
# --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DashboardState:
    """
    One reading of a server: what the registry claims, what is there, and where they differ.

    Drift is carried as findings rather than as a rendered sentence, so a test can assert on the
    divergence itself and the page cannot quietly decide a finding is unimportant.

    TAGS: controllers, ownership-registry, drift-detection, snapshot, value-object
    """

    registry: OwnershipRegistry
    snapshot: InventorySnapshot | None = None
    drift: tuple[DriftFinding, ...] = ()
    registry_present: bool = False
    read_at: datetime | None = None

    @property
    def records(self) -> tuple[DeploymentRecord, ...]:
        """
        Every deployment this tool owns here, in the order it claimed them.

        TAGS: controllers, ownership-registry, lookup
        """
        return self.registry.records

    def site(self, name: str) -> IisSite | None:
        """
        The live site behind one record, or None when the server no longer has it.

        TAGS: controllers, inventory, lookup
        """
        return None if self.snapshot is None else self.snapshot.site(name)

    def drift_for(self, site_name: str) -> tuple[DriftFinding, ...]:
        """
        The findings about one site.

        TAGS: controllers, drift-detection, lookup
        """
        needle = site_name.strip().lower()
        return tuple(item for item in self.drift if item.site_name.strip().lower() == needle)


def read_server_registry(
    transport: Transport,
    *,
    server_profile_id: str = "",
    on_progress: Callable[[str], None] | None = None,
) -> tuple[OwnershipRegistry, bool]:
    """
    Read the ownership registry the server carries, and say whether there was one at all.

    Absent and unreadable are answered differently, exactly as `load_registry` answers them on
    disk. A server this tool has never touched has no file and an empty registry is correct; a file
    that exists and will not parse means the answer is unknown, and "we own nothing" is the answer
    that permits every mutation, so it is never produced by accident.

    The path goes to `Test-Path` positionally, matching `planner.steps.path_exists`: that is what
    the cmdlet's own help shows, and it is the spelling every plan preview in this tool displays.

    TAGS: controllers, ownership-registry, source-of-truth, read-only, defensive
    """
    report = on_progress if on_progress is not None else _discard
    report(f"Reading the ownership registry at {SERVER_REGISTRY_PATH} ...")
    probe = transport.run_ps(f'Test-Path "{SERVER_REGISTRY_PATH}"')
    probe.raise_for_status("look for the ownership registry")
    answers = [line.strip().lower() for line in probe.stdout.splitlines() if line.strip()]
    if not answers or answers[-1] != "true":
        report("No ownership registry on this server: quayside has deployed nothing here.")
        return OwnershipRegistry(server_profile_id), False

    result = transport.run_ps(f"Get-Content -Path '{SERVER_REGISTRY_PATH}' -Raw")
    result.raise_for_status("read the ownership registry")
    registry = registry_from_json(result.stdout, server_profile_id=server_profile_id)
    report(f"The registry claims {len(registry)} deployment(s) on this server.")
    return registry, True


def collect_dashboard(
    transport: Transport,
    *,
    server_profile_id: str = "",
    on_progress: Callable[[str], None] | None = None,
) -> DashboardState:
    """
    Read the registry and the server, and compare the two.

    Written as a plain call so it runs on a pool thread knowing nothing about Qt. It mutates
    nothing: one `Test-Path`, one `Get-Content`, and the read-only collector.

    TAGS: controllers, ownership-registry, drift-detection, inventory, read-only, execution
    """
    report = on_progress if on_progress is not None else _discard
    registry, present = read_server_registry(
        transport, server_profile_id=server_profile_id, on_progress=report
    )
    collected = collect_snapshot(transport, server_profile_id=server_profile_id, on_progress=report)
    drift = registry.detect_drift(collected.snapshot)
    if drift:
        report(f"{len(drift)} object(s) no longer match what the registry recorded.")
    return DashboardState(registry, collected.snapshot, drift, present, _now())


# --------------------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------------------


def _release_cell(record: DeploymentRecord) -> Cell:
    """
    The release being served, or the fact that none is.

    TAGS: controllers, release-id, presentation
    """
    current = record.current_release
    if current is None:
        return Cell("none", INFO, "No release has been made current for this site.")
    return Cell(current.id, PLAIN, f"{current.path}\nsha256 {current.short_digest or 'unrecorded'}")


def _deployed_cell(record: DeploymentRecord) -> Cell:
    """
    How long ago the live release was deployed, sorted by the moment rather than the phrase.

    TAGS: controllers, timestamp, ordering, presentation
    """
    current = record.current_release
    when = current.deployed_at if current is not None else record.updated_at
    if when is None:
        return Cell("not recorded", INFO, sort_key="")
    stamped = when if when.tzinfo is not None else when.replace(tzinfo=timezone.utc)
    text = describe_age(_now() - stamped)
    return Cell(text, PLAIN, stamped.isoformat(), sort_key=stamped.isoformat())


def _releases_cell(record: DeploymentRecord) -> Cell:
    """
    How many releases are retained, and which one a rollback would land on.

    TAGS: controllers, retention, rollback, presentation
    """
    previous = record.previous_release
    detail = "\n".join(release.id for release in record.releases_newest_first)
    detail += (
        f"\nRolling back would restore {previous.id}."
        if previous is not None
        else "\nThere is no earlier release to roll back to."
    )
    return Cell(str(len(record.releases)), PLAIN if previous else WARN, detail,
                sort_key=len(record.releases))


def _site_cell(record: DeploymentRecord, state: DashboardState) -> Cell:
    """
    The site's name, marked when the server no longer matches what was recorded for it.

    TAGS: controllers, drift-detection, ownership-registry, presentation
    """
    detail = f"Deploy root {record.deploy_root}\nServer profile {record.server_profile_id or '-'}"
    findings = state.drift_for(record.site_name)
    if not findings:
        return Cell(record.site_name, PLAIN, detail, sort_key=1)
    drifted = "\n".join(finding.summary for finding in findings)
    return Cell(record.site_name, WARN, f"{detail}\n\nDrift:\n{drifted}", sort_key=0)


def deployments_table(state: DashboardState) -> TableModel:
    """
    One row per deployment this tool owns, with the release, the health and the age of each.

    TAGS: controllers, ownership-registry, deployment, health, presentation
    """
    rows = [
        (
            _site_cell(record, state),
            Cell(record.app_pool_name),
            _release_cell(record),
            Cell(record.health.label, health_severity(record.health),
                 HEALTH_TIPS.get(record.health, "")),
            _deployed_cell(record),
            _releases_cell(record),
        )
        for record in state.records
    ]
    serving = sum(1 for record in state.records if record.health.is_serving)
    note = (
        f"{len(rows)} deployment(s) recorded on this server, {serving} last seen serving. "
        "Everything else on the machine belongs to somebody else and is not listed here."
    )
    if state.drift:
        note += f" {len(state.drift)} object(s) have drifted from the record."
    return _model("deployments", "Deployments", DEPLOYMENT_COLUMNS, rows, note,
                  NO_DEPLOYMENTS_NOTE)


def drift_lines(state: DashboardState) -> tuple[str, ...]:
    """
    One sentence per divergence, for the banner above the table.

    TAGS: controllers, drift-detection, presentation, summary
    """
    return tuple(finding.summary for finding in state.drift)


def plan_table(planned: PlannedDeployment) -> TableModel:
    """
    Every step of a proposed plan, in order, with the exact commands it would issue.

    The commands are shown rather than summarised because that is what approval means here: an
    operator agrees to the text that will be sent, not to a description of it.

    TAGS: controllers, plan, command-preview, approval, presentation
    """
    rows: list[tuple[Cell, ...]] = []
    for ordinal, step in enumerate(planned.plan.steps, start=1):
        gate = planned.gate_for(step.id)
        rows.append((
            Cell(str(ordinal), PLAIN, sort_key=ordinal),
            Cell(step.title, PLAIN, step.description),
            Cell(step.risk.label, FAIL if step.is_server_global else PLAIN,
                 gate.prompt() if gate is not None else step.description),
            Cell("yes" if step.reversible else "no", PLAIN if step.reversible else WARN),
            Cell(step.preview_text or "(no command)", PLAIN, step.preview_text),
        ))
    note = (
        f"{planned.shape.label} - {len(rows)} step(s), plan {planned.plan.short_hash}. "
        "Nothing has been sent to the server."
    )
    return _model("plan", "Plan", PLAN_COLUMNS, rows, note, "This plan has no steps.")


def _record_detail(record: JournalRecord) -> str:
    """
    The most useful field of one journal record, chosen by what kind of record it is.

    TAGS: controllers, journal, presentation
    """
    for name in ("error", "outcome", "status", "reason", "planHash", "typed"):
        value = str(record.get(name, "") or "")
        if value:
            return value
    commands = record.get("commands", [])
    return "; ".join(str(item) for item in commands) if isinstance(commands, list) else ""


def journal_table(records: Sequence[JournalRecord], *, source: str = "") -> TableModel:
    """
    The write-ahead journal for one deployment, newest first.

    Newest first because the question asked of a journal is almost always "what happened last",
    and an incident is read from its end.

    TAGS: controllers, journal, audit-trail, ordering, presentation
    """
    ordered = sorted(records, key=lambda item: (item.at, item.sequence), reverse=True)
    rows = [
        (
            Cell(record.at.isoformat(timespec="seconds"), PLAIN, sort_key=record.at.isoformat()),
            Cell(record.kind, FAIL if record.get("error") else PLAIN),
            Cell(record.step_id or "-", PLAIN, str(record.get("title", ""))),
            Cell(_record_detail(record), PLAIN, _record_detail(record)),
        )
        for record in ordered
    ]
    note = f"{len(rows)} record(s) from {source or 'the local journal'}"
    note += "." if any(item.kind == APPLY_FINISHED for item in records) else (
        " - no closing record, so that run never finished."
    )
    empty = (
        "No journal for this deployment on this workstation. A journal is written by the machine "
        "that ran the apply, so a deployment applied from somebody else's laptop has its own."
    )
    return _model("journal", "Journal", JOURNAL_COLUMNS, rows, note, empty)


# --------------------------------------------------------------------------------------
# Health, logs and journals
# --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LogTail:
    """
    The stdout logs one deployment has, and the last lines of the newest.

    TAGS: controllers, httpplatform, stdout, value-object
    """

    directory: str
    files: tuple[str, ...] = ()
    tailed: str = ""
    lines: tuple[str, ...] = ()

    @property
    def summary(self) -> str:
        """
        What was found and why there is only ever one file worth reading.

        TAGS: controllers, httpplatform, stdout, presentation, summary
        """
        if not self.files:
            return f"No stdout log in {self.directory}. {LOG_ROTATION_NOTE}"
        names = ", ".join(path.rsplit("\\", 1)[-1] for path in self.files)
        return f"{len(self.files)} file(s) in {self.directory}: {names}. {LOG_ROTATION_NOTE}"


def _host_binding(site: IisSite | None) -> tuple[str, int, str]:
    """
    The host header, port and scheme a loopback probe should use for a site.

    HTTP is preferred over HTTPS: the probe goes to 127.0.0.1 carrying the site's host header, and
    the plain request answers the same question with one fewer thing able to fail.

    TAGS: controllers, health, host-header, binding, loopback
    """
    if site is None:
        return ("", 0, "http")
    for binding in sorted(site.bindings, key=lambda item: (item.is_https, item.port)):
        if binding.host_header.strip():
            scheme = "https" if binding.is_https else "http"
            return (binding.host_header.strip(), binding.port, scheme)
    return ("", 0, "http")


def health_check_for(site: IisSite | None, **kwargs: object) -> LoopbackHealthCheck:
    """
    Build the loopback probe for one site, or refuse when nothing names it.

    A site with no host header on any binding cannot be reached by name at all, and a probe aimed
    at the address alone would answer from whichever site owns that port by default — which on a
    shared box is somebody else's.

    TAGS: controllers, health, host-header, loopback, verification
    """
    host, port, scheme = _host_binding(site)
    if not host:
        raise errors.ConfigurationError(
            "This site has no binding with a host header, so a loopback request cannot be aimed "
            "at it. IIS routes by host header; a request without one answers from whatever site "
            "owns that port by default."
        )
    return LoopbackHealthCheck(host, port=port or 80, scheme=scheme, attempts=1, **kwargs)


def tail_site_log(
    transport: Transport,
    record: DeploymentRecord,
    *,
    lines: int = TAIL_LINES,
    on_progress: Callable[[str], None] | None = None,
) -> LogTail:
    """
    List a deployment's stdout logs and read the tail of the newest one.

    The newest is chosen by name rather than by write time: HttpPlatformHandler stamps the file
    name, and asking the server to sort by `LastWriteTime` needs a pipeline whose output shape
    differs between PowerShell versions.

    TAGS: controllers, httpplatform, stdout, read-only, execution
    """
    report = on_progress if on_progress is not None else _discard
    root = str(record.deploy_root).rstrip("\\/")
    directory = f"{root}\\logs"
    listing = transport.run_ps(
        f"Get-ChildItem -Path '{directory}' -File | Select-Object -ExpandProperty FullName"
    )
    listing.raise_for_status(f"list the stdout logs in {directory}")
    files = tuple(sorted(line.strip() for line in listing.stdout.splitlines() if line.strip()))
    if not files:
        report(f"No stdout log in {directory}.")
        return LogTail(directory=directory)

    newest = files[-1]
    report(f"Reading the last {lines} lines of {newest} ...")
    content = transport.run_ps(f"Get-Content -Path '{newest}' -Tail {lines}")
    content.raise_for_status("read the site's stdout log")
    return LogTail(directory, files, newest, tuple(content.stdout.splitlines()[-lines:]))


def read_deployment_journal(
    root: Path, host: str, record: DeploymentRecord
) -> tuple[JournalRecord, ...]:
    """
    Every journal record for every release of one deployment, from this workstation's store.

    One file per release, so a deployment with five retained releases has up to five journals — and
    the interesting one is rarely the newest, because a rollback is read against the apply that
    caused it.

    TAGS: controllers, journal, audit-trail, replay, filesystem
    """
    found: list[JournalRecord] = []
    for release in record.releases_newest_first:
        found.extend(read_journal(journal_path(root, host, release.id)))
    return tuple(found)


# --------------------------------------------------------------------------------------
# Rollback: propose, confirm, apply
# --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ConfirmationPrompt:
    """
    One phrase an operator has to type back before a rollback may run.

    A gate-backed prompt carries the engine's own `GateRequest`, so the ledger the executor checks
    is built from the object the operator read. The rollback's own prompt carries none: it is this
    interface refusing to make a live cutover a single click, which is a stricter rule than the
    engine's and not a substitute for it.

    TAGS: controllers, gate, confirmation, safety, value-object
    """

    key: str
    title: str
    body: str
    expected_phrase: str
    gate: GateRequest | None = None

    def matches(self, typed: str) -> bool:
        """
        Whether what was typed satisfies this prompt.

        TAGS: controllers, gate, confirmation
        """
        return normalize_confirmation(typed) == normalize_confirmation(self.expected_phrase)


@dataclass(frozen=True, slots=True)
class RollbackProposal:
    """
    A built rollback plan, the release it restores, and what must be typed before it may run.

    Holds the executable steps beside the described plan because the executor needs both, and they
    must be the pair that were hashed together — a step list assembled separately from the plan an
    operator approved is the failure the content hash exists to catch.

    TAGS: controllers, rollback, plan, gate, value-object
    """

    record: DeploymentRecord
    spec: DeploymentSpec
    planned: PlannedDeployment
    to_release: Release
    prompts: tuple[ConfirmationPrompt, ...] = ()

    @property
    def from_release_id(self) -> str:
        """
        The release being served right now, which this rollback replaces.

        TAGS: controllers, rollback, release-id
        """
        return self.record.current_release_id or "none"

    @property
    def summary(self) -> str:
        """
        The sentence above the plan: what moves where, and what does not move at all.

        TAGS: controllers, rollback, presentation, summary
        """
        return (
            f"{self.record.site_name}: point current at {self.to_release.id}, replacing "
            f"{self.from_release_id}. The release being replaced stays on disk — a rollback is a "
            "pointer change, and there is no prune in this plan."
        )

    def outstanding(self, typed: dict[str, str]) -> tuple[ConfirmationPrompt, ...]:
        """
        The prompts this input does not satisfy, so a page can keep Apply disabled until none are.

        TAGS: controllers, rollback, gate, confirmation, safety
        """
        return tuple(
            prompt for prompt in self.prompts if not prompt.matches(typed.get(prompt.key, ""))
        )


def spec_for_record(record: DeploymentRecord, snapshot: InventorySnapshot) -> DeploymentSpec:
    """
    Rebuild the deployment request for a site already on the server.

    The bindings come from the snapshot rather than the registry, which does not record them, and
    the plan's warm-up needs an address the site actually answers on. A binding the request type
    refuses to represent — a non-SNI HTTPS binding, which would seize the machine's shared TLS
    endpoint — is left out rather than reproduced: this spec describes a rollback of our own site,
    not a re-creation of somebody's configuration.

    TAGS: controllers, rollback, deployment-spec, binding, sni
    """
    site = snapshot.site(record.site_name)
    bindings: list[BindingRequest] = []
    for binding in site.bindings if site is not None else ():
        try:
            bindings.append(BindingRequest(
                port=binding.port,
                protocol=binding.protocol,
                ip=binding.ip or "*",
                host_header=binding.host_header,
                ssl_flags=binding.ssl_flags,
                certificate_thumbprint=binding.certificate_thumbprint,
            ))
        except ValueError:
            continue
    return DeploymentSpec(
        server_profile_id=snapshot.server_profile_id,
        site_name=record.site_name,
        app_pool_name=record.app_pool_name,
        deploy_root=Path(record.deploy_root),
        host_header=next((item.host_header for item in bindings if item.host_header), ""),
        bindings=tuple(bindings),
        releases_to_retain=max(len(record.releases), 1),
    )


def _prompts_for(
    planned: PlannedDeployment, record: DeploymentRecord, target: Release
) -> tuple[ConfirmationPrompt, ...]:
    """
    The rollback's own confirmation, then one for every gate its plan carries.

    TAGS: controllers, rollback, gate, confirmation, safety
    """
    body = (
        f"The site stops serving {record.current_release_id or 'its current release'} and starts "
        f"serving {target.id}. Its application pool is recycled, which drops the requests in "
        "flight for this site. Read every step below, then type the site name."
    )
    own = ConfirmationPrompt(
        key=ROLLBACK_KEY,
        title=f"Roll {record.site_name} back to {target.id}",
        body=body,
        expected_phrase=record.site_name,
    )
    gated = [
        ConfirmationPrompt(gate.gate_id.value, gate.definition.title, gate.prompt(),
                           gate.expected_phrase, gate)
        for gate in planned.gates
    ]
    return (own, *gated)


def propose_rollback(
    record: DeploymentRecord,
    snapshot: InventorySnapshot,
    ownership: OwnershipRegistry,
    *,
    target: Release | None = None,
    tool_version: str = "",
) -> RollbackProposal:
    """
    Build the plan that would put a previous release back, without running any of it.

    Raises rather than returning an empty proposal when there is nowhere to go: a site with one
    release has no earlier one, and a rollback offered against nothing is a button that quietly
    does the wrong thing. Every other refusal — a release the registry never recorded, a snapshot
    of a different server — comes from the planner, which is where those rules live.

    TAGS: controllers, rollback, planning, ownership-registry, safety
    """
    destination = target if target is not None else record.previous_release
    if destination is None:
        raise errors.PlanError(
            f"{record.site_name} has no earlier release to roll back to: its history holds "
            f"{len(record.releases)} release(s) and the one being served is the oldest."
        )
    spec = spec_for_record(record, snapshot)
    request = PlanRequest(
        release_id=destination.id, rollback=True, tool_version=tool_version, created_at=_now()
    )
    planned = plan_deployment(spec, snapshot, ownership, request=request)
    return RollbackProposal(
        record, spec, planned, destination, _prompts_for(planned, record, destination)
    )


def apply_rollback_plan(
    transport: Transport,
    proposal: RollbackProposal,
    ledger: ConfirmationLedger,
    ownership: OwnershipRegistry,
    *,
    journal_root: Path,
    host: str,
    on_progress: Callable[[str], None] | None = None,
) -> ApplyResult:
    """
    Run an approved rollback through the ordinary executor, journal and lint included.

    Nothing on this path is special-cased. The same `PlanExecutor` that applies a deployment
    applies this, which means the same write-ahead journal, the same command lint immediately
    before dispatch, and the same unwind when a step fails.

    TAGS: controllers, rollback, execution, journal, enforcement
    """
    report = on_progress if on_progress is not None else _discard
    context = StepContext(
        spec=proposal.spec,
        ownership=ownership,
        release_id=proposal.to_release.id,
        transport=transport,
        progress=report,
    )
    journal = Journal.for_release(journal_root, host, proposal.to_release.id)
    report(f"Journalling this rollback to {journal.path}")
    executor = PlanExecutor(context, proposal.planned.steps, journal)
    return executor.apply(proposal.planned.plan, ledger)

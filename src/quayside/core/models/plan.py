"""
The shape of a deployment plan: ordered steps, the gates they need, and what happened when they
ran.

This module is deliberately inert. A PlanStep here is a *description* of an action — its title,
its blast radius, the commands it would run — with no ability to perform it. The executable
counterpart lives in `core/planner/steps/`, and nothing in this file imports from there, so the
UI can render, hash, and store a plan without pulling in the execution machinery or its
transport dependencies.

The content hash exists so an approved plan cannot drift. The operator approves what they read;
the executor re-checks the hash before it runs, and a mismatch means the plan was rebuilt and
approval has to be asked for again.

TAGS: planning, plan, step, gate, risk, content-hash
LINKS:
- src/quayside/core/models/deployment.py — the spec a plan is built from
- src/quayside/core/models/checks.py — preflight must pass before a plan is built at all
- CODING_RULES.md — rule 6: every mutating step needs rollback and verify counterparts
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class RiskLevel(Enum):
    """
    How far the damage reaches if a step goes wrong.

    The distinction drives the whole safety model: a site-local step can only break the site
    being deployed, while a server-global one can take down every other site on the box. Only
    the second kind needs an explicit human gate.

    TAGS: risk, safety, server-global, site-local, enum
    """

    SITE_LOCAL = "site_local"
    SERVER_GLOBAL = "server_global"

    @property
    def is_server_global(self) -> bool:
        """
        True when the step can affect sites other than the one being deployed.

        TAGS: risk, server-global, safety
        """
        return self is RiskLevel.SERVER_GLOBAL

    @property
    def label(self) -> str:
        """
        Badge text for the plan table.

        TAGS: risk, presentation
        """
        return "Server-global" if self.is_server_global else "Site-local"


class StepTarget(Enum):
    """
    Where a step executes: the operator's machine or the remote server.

    TAGS: step, transport, enum
    """

    LOCAL = "local"
    REMOTE = "remote"

    @property
    def label(self) -> str:
        """
        Short name for the plan table's target column.

        TAGS: step, presentation
        """
        return "This machine" if self is StepTarget.LOCAL else "Server"


class StepKind(Enum):
    """
    The family a step belongs to, used for grouping and iconography rather than dispatch.

    TAGS: step, taxonomy, enum
    """

    PREFLIGHT = "preflight"
    BUILD = "build"
    PACKAGE = "package"
    TRANSFER = "transfer"
    UNPACK = "unpack"
    RUNTIME_INSTALL = "runtime_install"
    MODULE_INSTALL = "module_install"
    APP_POOL = "app_pool"
    SITE = "site"
    BINDING = "binding"
    CONFIG = "config"
    SERVICE = "service"
    HEALTH_CHECK = "health_check"
    RETENTION = "retention"
    REGISTRY = "registry"


class GateId(Enum):
    """
    A named confirmation the operator must give before a class of step may run.

    Gates are per-plan, not per-session: each one is asked again for every apply, because the
    conditions that made it safe last week are not evidence about tonight.

    TAGS: gate, approval, safety, server-global, enum
    """

    MAINTENANCE_WINDOW_MODULE_INSTALL = "maintenance_window_module_install"
    NODE_RUNTIME_INSTALL = "node_runtime_install"
    SUPERVISED_CONFIG_RESTORE = "supervised_config_restore"
    ARR_PROXY_ENABLE = "arr_proxy_enable"
    EXISTING_SITE_ADOPTION = "existing_site_adoption"
    SHARED_APP_POOL_CHANGE = "shared_app_pool_change"

    @property
    def title(self) -> str:
        """
        The heading shown on the confirmation dialog.

        TAGS: gate, presentation
        """
        return _GATE_TEXT[self][0]

    @property
    def detail(self) -> str:
        """
        The consequence the operator is being asked to accept, in plain language.

        TAGS: gate, presentation, safety
        """
        return _GATE_TEXT[self][1]


# Gate wording lives beside the enum because it is part of the safety contract, not decoration:
# each string names the specific thing that can break, which is what makes the confirmation
# meaningful rather than a reflex click.
_GATE_TEXT: dict[GateId, tuple[str, str]] = {
    GateId.MAINTENANCE_WINDOW_MODULE_INSTALL: (
        "Install a server-wide IIS module",
        "Registering a native module rewrites applicationHost.config and recycles every "
        "application pool on this server. Every site hosted here will drop its in-flight "
        "requests. Run this inside a maintenance window.",
    ),
    GateId.NODE_RUNTIME_INSTALL: (
        "Install a Node.js runtime",
        "This adds a Node runtime to the server and pins this site to its absolute path. "
        "Other services keep using whatever runtime they already point at.",
    ),
    GateId.SUPERVISED_CONFIG_RESTORE: (
        "Restore a previous IIS configuration",
        "Rolling configuration back replaces the current applicationHost.config with the "
        "backup taken before this deployment. Any change made by another administrator since "
        "then will be lost.",
    ),
    GateId.ARR_PROXY_ENABLE: (
        "Enable the ARR reverse proxy",
        "The ARR proxy switch is server-wide. Turning it on changes request routing for every "
        "site on this server, not only this one.",
    ),
    GateId.EXISTING_SITE_ADOPTION: (
        "Take ownership of an existing site",
        "This site was not created by quayside. Adopting it means future deployments will "
        "modify its bindings, pool, and configuration.",
    ),
    GateId.SHARED_APP_POOL_CHANGE: (
        "Modify a shared application pool",
        "Other sites run in this application pool. Changing or recycling it interrupts them "
        "as well as this site.",
    ),
}


class StepStatus(Enum):
    """
    Where one step stands during or after an apply.

    ROLLED_BACK is distinct from FAILED on purpose: it means the step ran, something later went
    wrong, and this step's undo action completed — the server is back where it started.

    TAGS: step-status, execution, rollback, enum
    """

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    ROLLED_BACK = "rolled_back"

    @property
    def is_terminal(self) -> bool:
        """
        True once the step will not change state again without a new apply.

        TAGS: step-status, execution
        """
        return self not in (StepStatus.PENDING, StepStatus.RUNNING)

    @property
    def is_failure(self) -> bool:
        """
        True when the step did not do what it set out to do.

        TAGS: step-status, failure-messages
        """
        return self is StepStatus.FAILED

    @property
    def label(self) -> str:
        """
        Title-cased status for the progress list.

        TAGS: step-status, presentation
        """
        return self.value.replace("_", " ").capitalize()


@dataclass(frozen=True, slots=True)
class PlanStep:
    """
    One described action in a plan: what it is, what it would run, and what it can break.

    This record carries no behaviour. The executor pairs it with the implementation registered
    under the same `id` in `core/planner/steps/`, which is where execute, rollback, and verify
    live. Keeping the two apart is what lets a plan be serialised, hashed, and shown to an
    operator without importing a transport.

    TAGS: plan-step, step, risk, gate, command-preview
    """

    id: str
    title: str
    kind: StepKind
    risk: RiskLevel = RiskLevel.SITE_LOCAL
    target: StepTarget = StepTarget.REMOTE
    gate: GateId | None = None
    command_previews: tuple[str, ...] = ()
    description: str = ""
    reversible: bool = True

    @property
    def requires_gate(self) -> bool:
        """
        True when this step may not run until the operator answers a gate.

        TAGS: plan-step, gate, safety
        """
        return self.gate is not None

    @property
    def is_server_global(self) -> bool:
        """
        True when this step reaches beyond the site being deployed.

        TAGS: plan-step, risk, server-global
        """
        return self.risk.is_server_global

    @property
    def preview_text(self) -> str:
        """
        Every command preview joined into one block for the step's detail expander.

        TAGS: plan-step, command-preview, presentation
        """
        return "\n".join(self.command_previews)

    def fingerprint(self) -> tuple[str, ...]:
        """
        The fields that define this step's identity for hashing.

        Presentation-only text is included as well: the operator approves what they read, so a
        plan whose wording changed is not the plan that was approved.

        TAGS: plan-step, content-hash, approval
        """
        return (
            self.id,
            self.title,
            self.kind.value,
            self.risk.value,
            self.target.value,
            self.gate.value if self.gate else "",
            self.description,
            "".join(self.command_previews),
            "reversible" if self.reversible else "irreversible",
        )


def compute_plan_hash(steps: Sequence[PlanStep]) -> str:
    """
    Derive a stable SHA-256 over an ordered sequence of steps.

    Order is part of the hash because order is part of the plan; the same steps arranged
    differently deploy differently. Timestamps are excluded so that re-planning an unchanged
    request produces an unchanged hash and the operator is not re-prompted for nothing.

    TAGS: plan, content-hash, approval, ordering
    """
    payload = json.dumps(
        [list(step.fingerprint()) for step in steps],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class DeploymentPlan:
    """
    An ordered, approvable plan: the steps plus the hash that pins them.

    Build one through `DeploymentPlan.build()` so the hash is always derived from the steps it
    actually contains. `is_intact` re-derives it, which is how the executor refuses to run a
    plan that was altered after approval.

    TAGS: plan, planning, content-hash, gate, value-object
    """

    steps: tuple[PlanStep, ...]
    content_hash: str
    created_at: datetime | None = None
    spec_digest: str = ""
    server_profile_id: str = ""

    @classmethod
    def build(
        cls,
        steps: Sequence[PlanStep],
        *,
        created_at: datetime | None = None,
        spec_digest: str = "",
        server_profile_id: str = "",
    ) -> DeploymentPlan:
        """
        Assemble a plan and compute its content hash in one place.

        TAGS: plan, content-hash, factory
        """
        ordered = tuple(steps)
        return cls(
            steps=ordered,
            content_hash=compute_plan_hash(ordered),
            created_at=created_at,
            spec_digest=spec_digest,
            server_profile_id=server_profile_id,
        )

    def __len__(self) -> int:
        return len(self.steps)

    def __iter__(self) -> Iterator[PlanStep]:
        return iter(self.steps)

    @property
    def is_intact(self) -> bool:
        """
        True when the stored hash still matches the steps present.

        TAGS: plan, content-hash, approval, safety
        """
        return self.content_hash == compute_plan_hash(self.steps)

    @property
    def short_hash(self) -> str:
        """
        The first twelve characters of the content hash, as shown next to the approval prompt.

        TAGS: plan, content-hash, presentation
        """
        return self.content_hash[:12]

    @property
    def required_gates(self) -> tuple[GateId, ...]:
        """
        Every gate this plan needs, in the order the steps that need them appear.

        Deduplicated, because a gate is answered once per apply no matter how many steps sit
        behind it.

        TAGS: plan, gate, approval
        """
        gates: list[GateId] = []
        for step in self.steps:
            if step.gate is not None and step.gate not in gates:
                gates.append(step.gate)
        return tuple(gates)

    @property
    def has_server_global_step(self) -> bool:
        """
        True when any step in the plan can affect other sites on the server.

        The UI leads with this: it decides whether the plan is presented as routine or as
        something that needs a maintenance window.

        TAGS: plan, risk, server-global, safety
        """
        return any(step.is_server_global for step in self.steps)

    @property
    def server_global_steps(self) -> tuple[PlanStep, ...]:
        """
        The steps that reach beyond this site, for the summary the operator reads first.

        TAGS: plan, risk, server-global, presentation
        """
        return tuple(step for step in self.steps if step.is_server_global)

    @property
    def step_ids(self) -> tuple[str, ...]:
        """
        Step identifiers in execution order.

        TAGS: plan, plan-step, ordering
        """
        return tuple(step.id for step in self.steps)

    def step(self, step_id: str) -> PlanStep | None:
        """
        Find a step by id, for pairing a result back to the step it came from.

        TAGS: plan, plan-step, lookup
        """
        for candidate in self.steps:
            if candidate.id == step_id:
                return candidate
        return None


@dataclass(frozen=True, slots=True)
class StepResult:
    """
    What one step actually did, recorded whether it worked or not.

    `output_digest` is a hash of the captured output rather than the output itself, so a result
    can be stored in the deployment record without dragging log text — and still prove that two
    runs produced identical output.

    TAGS: result, execution, step-status, value-object
    """

    step_id: str
    status: StepStatus
    started_at: datetime | None = None
    finished_at: datetime | None = None
    exit_code: int | None = None
    output_digest: str = ""
    error_message: str = ""

    @property
    def duration_seconds(self) -> float | None:
        """
        How long the step took, or None while it is still running.

        TAGS: result, execution
        """
        if self.started_at is None or self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def succeeded(self) -> bool:
        """
        True when the step finished cleanly.

        TAGS: result, step-status
        """
        return self.status is StepStatus.SUCCEEDED


@dataclass(frozen=True, slots=True)
class ApplyResult:
    """
    The record of one execution of one plan.

    `plan_hash` ties the run to the exact plan that was approved, which is what makes the
    deployment history auditable after the fact.

    TAGS: execution, result, rollback, content-hash, audit-trail
    """

    plan_hash: str
    results: tuple[StepResult, ...] = ()
    started_at: datetime | None = None
    finished_at: datetime | None = None
    rolled_back: bool = False
    aborted_reason: str = ""
    release_id: str = ""
    gates_granted: tuple[GateId, ...] = ()

    @property
    def succeeded(self) -> bool:
        """
        True when every step reached a non-failing terminal state and nothing was unwound.

        A skipped step is not a failure — the planner emits steps that turn out to be
        unnecessary, and skipping one is the correct outcome. An abort is a failure even when
        every step that did run passed, because the steps that never started are the ones that
        would have finished the deployment.

        TAGS: execution, result, step-status
        """
        if self.rolled_back or self.aborted_reason or not self.results:
            return False
        return all(
            result.status in (StepStatus.SUCCEEDED, StepStatus.SKIPPED) for result in self.results
        )

    @property
    def failed_steps(self) -> tuple[StepResult, ...]:
        """
        Every step that failed, in execution order.

        TAGS: execution, result, failure-messages
        """
        return tuple(result for result in self.results if result.status.is_failure)

    @property
    def duration_seconds(self) -> float | None:
        """
        Wall-clock time for the whole apply, or None when it has not finished.

        TAGS: execution, result
        """
        if self.started_at is None or self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def counts_by_status(self) -> dict[StepStatus, int]:
        """
        How many steps ended in each status, for the one-line run summary.

        TAGS: execution, result, summary
        """
        tally: dict[StepStatus, int] = {}
        for result in self.results:
            tally[result.status] = tally.get(result.status, 0) + 1
        return tally

    @property
    def summary_line(self) -> str:
        """
        A single sentence describing the run, suitable for a status bar or a log entry.

        TAGS: execution, summary, presentation
        """
        if self.rolled_back:
            return f"Rolled back after {len(self.failed_steps)} failed step(s)"
        if self.aborted_reason:
            return f"Aborted: {self.aborted_reason}"
        if self.succeeded:
            return f"Completed {len(self.results)} step(s)"
        return f"Incomplete: {len(self.failed_steps)} failed step(s)"

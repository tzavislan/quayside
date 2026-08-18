"""
Applying an approved plan: one step at a time, journaled first, linted at the last possible moment.

This module is where the safety model stops being a document and becomes a code path. Three
things happen here that deliberately do not happen anywhere else:

**Every command is linted immediately before it is dispatched.** Not by the step that built it —
by `LintingTransport`, which sits between every step and the real channel. A step cannot forget to
call the lint, cannot be edited into skipping it, and cannot pass a flag that suppresses it,
because it is not the step that calls it. A `BannedOperationError` from that point aborts the
apply; there is no `force`, and adding one would convert the whole guarantee into a default.

**Every gate is checked before anything runs, and again immediately before the step that needs
it.** A gate cannot be satisfied mid-apply. `ConfirmationLedger` is immutable and the executor is
handed a finished one, so by the time the first command goes out, every confirmation the plan
needs has already been typed — or nothing has been dispatched at all.

**The journal is written first.** `step_started` is flushed to disk before `execute()` is called.
A process killed in between leaves evidence of an attempt, which every step's `rollback()` can
handle; the reverse ordering would leave a change on a stranger's server that nothing knows about.

On failure the executor stops where it is and unwinds the steps that started, in reverse. A
rollback that itself fails does not stop the unwind: continuing leaves strictly less debris than
abandoning the remaining steps, and the failures are collected into the result as work an operator
has to finish by hand.

TAGS: execution, apply, rollback, journal, enforcement, veto, gate, banned-operation, safety
LINKS:
- src/quayside/core/executor/journal.py — the write-ahead record every phase here appends to
- src/quayside/core/executor/health.py — the loopback probe that confirms the site actually serves
- src/quayside/core/safety/banned.py — lint_script, applied here to everything a step produced
- src/quayside/core/safety/gates.py — ConfirmationLedger.require, the check made before a gated step
- src/quayside/core/planner/steps/base.py — the Step contract this walks
- docs/safety-model.md — sections 4 and 7, the ban table and the journal discipline
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, ClassVar

from quayside.core.errors import BannedOperationError, GateNotConfirmedError, PlanError
from quayside.core.executor.health import LoopbackHealthCheck
from quayside.core.executor.journal import Journal
from quayside.core.models import (
    ApplyResult,
    DeploymentPlan,
    GateId,
    PlanStep,
    StepResult,
    StepStatus,
)
from quayside.core.planner import Step, StepContext
from quayside.core.safety import ConfirmationLedger, OwnershipView, lint_command, lint_script
from quayside.core.transport import ExecResult, Transport
from quayside.core.transport.base import (
    DEFAULT_COMMAND_TIMEOUT_SECONDS,
    LineCallback,
    ProgressCallback,
)

__all__ = [
    "ABORTED",
    "OUTCOMES",
    "PARTIALLY_ROLLED_BACK",
    "ROLLED_BACK",
    "SUCCEEDED",
    "LintingTransport",
    "PlanExecutor",
    "gates_outstanding",
]

# How a run ended, as it appears in the closing journal record. Distinct from `StepStatus`, which
# is per step: an apply where every step succeeded and the site then failed its health check is
# `rolled_back`, not `succeeded`, even though nothing reported a failure while it ran.
SUCCEEDED = "succeeded"
ROLLED_BACK = "rolled_back"
PARTIALLY_ROLLED_BACK = "partially_rolled_back"
ABORTED = "aborted"

OUTCOMES: tuple[str, ...] = (SUCCEEDED, ROLLED_BACK, PARTIALLY_ROLLED_BACK, ABORTED)


def _now() -> datetime:
    """
    Current UTC time, used for the run's own start and finish stamps.

    TAGS: timestamp, timezone
    """
    return datetime.now(timezone.utc)


class LintingTransport(Transport):
    """
    A channel that refuses to carry a banned command, wrapped around the channel that would.

    The enforcement point for the whole safety model. Steps are written against `Transport` and
    have no idea they are talking to this one, which is exactly the property that matters: the
    lint runs on what a step *produced*, at the moment of dispatch, rather than on what a step
    promised to have checked.

    `put_file` is linted too, through a synthetic `Copy-Item` statement. A transfer carries no
    command text, so without this a payload written straight over `applicationHost.config` would
    be the one mutation on the whole channel that nothing inspected.

    TAGS: transport, enforcement, veto, banned-operation, safety, command
    LINKS:
    - src/quayside/core/safety/banned.py — the rules this applies, and why there is no override
    """

    name: ClassVar[str] = "linted"

    def __init__(self, channel: Transport, ownership: OwnershipView) -> None:
        self._channel = channel
        self._ownership = ownership
        self._linted: list[str] = []

    @property
    def wrapped(self) -> Transport:
        """
        The channel underneath, whose name the journal records.

        TAGS: transport, journal
        """
        return self._channel

    @property
    def linted(self) -> tuple[str, ...]:
        """
        Every script and transfer this transport has passed, in order.

        Kept so a test can assert that the lint saw what the steps issued, rather than trusting
        that a wrapper which reported nothing was in the path at all.

        TAGS: transport, enforcement, audit-trail
        """
        return tuple(self._linted)

    def connect(self) -> None:
        """
        Open the underlying channel.

        TAGS: transport, remoting
        """
        self._channel.connect()

    def close(self) -> None:
        """
        Close the underlying channel.

        TAGS: transport, remoting
        """
        self._channel.close()

    def is_alive(self) -> bool:
        """
        Report whether the underlying channel is usable.

        TAGS: transport, remoting
        """
        return self._channel.is_alive()

    def run_ps(
        self,
        script: str,
        *,
        timeout: float = DEFAULT_COMMAND_TIMEOUT_SECONDS,
        on_line: LineCallback | None = None,
    ) -> ExecResult:
        """
        Lint the script, then run it — in that order, with nothing between them.

        The lint raises rather than returning a verdict, so a banned script cannot reach the
        channel through a caller that forgot to check a boolean.

        TAGS: transport, enforcement, banned-operation, powershell, veto
        """
        lint_script(script, ownership=self._ownership)
        self._linted.append(script)
        return self._channel.run_ps(script, timeout=timeout, on_line=on_line)

    def put_file(
        self,
        local: Path,
        remote_path: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        """
        Lint the transfer as though it were a copy, then perform it.

        TAGS: transport, transfer, enforcement, banned-operation
        """
        statement = f'Copy-Item -LiteralPath "{local}" -Destination "{remote_path}"'
        lint_command(statement, ownership=self._ownership)
        self._linted.append(statement)
        self._channel.put_file(local, remote_path, on_progress=on_progress)

    def get_file(self, remote_path: str, local: Path) -> None:
        """
        Fetch a file. Not linted, because reading changes nothing.

        TAGS: transport, transfer, read-only
        """
        self._channel.get_file(remote_path, local)


class PlanExecutor:
    """
    Walks an approved plan, journaling before each step and unwinding when one fails.

    Construct it with the context the steps will run against, the executable steps themselves, and
    the journal. The plan handed to `apply()` is the *description* an operator approved; the steps
    are the implementations, paired by id. Keeping them separate is what lets the executor refuse
    a plan whose content hash no longer matches what was read, and refuse a plan naming a step
    nothing here can perform.

    Progress leaves through the context's callback — a plain `Callable[[str], None]`. Nothing in
    this class knows a UI exists.

    TAGS: execution, apply, rollback, journal, plan, step, enforcement
    LINKS:
    - src/quayside/core/models/plan.py — DeploymentPlan and ApplyResult, in and out
    """

    def __init__(
        self,
        context: StepContext,
        steps: Sequence[Step],
        journal: Journal,
        *,
        health: LoopbackHealthCheck | None = None,
        rollback_on_failure: bool = True,
        verify_steps: bool = True,
    ) -> None:
        if context.transport is None:
            raise PlanError(
                "PlanExecutor was given a planning context, which by construction has no "
                "transport. Build the context with the connected channel the apply will use."
            )
        self._steps: dict[str, Step] = {}
        for step in steps:
            if step.step_id in self._steps:
                raise PlanError(
                    f"two steps share the id {step.step_id!r}. Ids tie the plan, the journal and "
                    "the results together, so they have to be unique within one plan."
                )
            self._steps[step.step_id] = step
        self._transport = LintingTransport(context.transport, context.ownership)
        self._context = replace(context, transport=self._transport)
        self._journal = journal
        self._health = health
        self._rollback_on_failure = rollback_on_failure
        self._verify_steps = verify_steps
        self._results: list[StepResult] = []
        self._entered: list[Step] = []
        self._failure = ""
        self._abort = ""
        self._manual: list[str] = []

    @property
    def transport(self) -> LintingTransport:
        """
        The linting wrapper the steps actually ran against.

        TAGS: execution, transport, enforcement
        """
        return self._transport

    @property
    def journal(self) -> Journal:
        """
        The journal this run appends to.

        TAGS: execution, journal
        """
        return self._journal

    def apply(self, plan: DeploymentPlan, ledger: ConfirmationLedger) -> ApplyResult:
        """
        Run the plan, and unwind it if any step fails.

        Refuses before dispatching anything when the plan's hash no longer matches its steps, when
        a step in it has no implementation here, or when a gate it needs was never confirmed. All
        three are refusals rather than warnings: each one means the thing about to run is not the
        thing that was approved.

        TAGS: execution, apply, gate, content-hash, rollback, enforcement
        """
        started_at = _now()
        self._reset()
        self._require_intact(plan)
        self._require_implementations(plan)
        self._require_gates(plan, ledger)

        self._journal.plan_started(
            plan,
            self._context.spec,
            self._context.release_id,
            transport=self._transport.wrapped.name,
        )
        for confirmation in ledger.confirmations:
            self._journal.gate_confirmed(confirmation)

        try:
            self._run_steps(plan, ledger)
        except GateNotConfirmedError as refusal:
            self._abort = str(refusal)
            self._finish(plan, ledger, started_at, unwind=True)
            raise

        if not self._failure and self._health is not None:
            self._confirm_health()

        return self._finish(plan, ledger, started_at, unwind=bool(self._failure or self._abort))

    def unwind(self, reason: str) -> tuple[StepResult, ...]:
        """
        Undo every step this executor entered, most recent first.

        Public because `rollback_on_failure=False` is a legitimate choice: an operator watching a
        failure may want to look at the server before anything is undone. The order is the reverse
        of execution and nothing here re-derives it — a step that started may have mutated even if
        it never reported, which is the case the write-ahead journal exists for.

        TAGS: rollback, execution, ordering, journal
        """
        return self._unwind(reason)[0]

    # -- refusals made before anything is dispatched ------------------------------------------

    def _reset(self) -> None:
        """
        Clear per-run state so one executor can be reused for a retry.

        TAGS: execution, invariant
        """
        self._results = []
        self._entered = []
        self._failure = ""
        self._abort = ""
        self._manual = []

    def _require_intact(self, plan: DeploymentPlan) -> None:
        """
        Refuse a plan whose steps no longer hash to the value stored on it.

        The operator approved what they read. A plan that was rebuilt, edited, or partly rewritten
        since then is a different deployment and needs approving again.

        TAGS: plan, content-hash, approval, enforcement
        """
        if not plan.is_intact:
            raise PlanError(
                f"the plan's steps no longer match its content hash ({plan.short_hash}). It was "
                "changed after it was approved, so the approval does not cover what would run. "
                "Rebuild the plan and have it approved again."
            )

    def _require_implementations(self, plan: DeploymentPlan) -> None:
        """
        Refuse a plan naming a step this executor cannot perform.

        TAGS: plan, step, enforcement, lookup
        """
        missing = [described.id for described in plan.steps if described.id not in self._steps]
        if missing:
            raise PlanError(
                "these steps are in the plan but no implementation was supplied for them: "
                + ", ".join(missing)
            )

    def _require_gates(self, plan: DeploymentPlan, ledger: ConfirmationLedger) -> None:
        """
        Refuse before the first command when any gate the plan needs was never confirmed.

        Checked here as well as before each gated step so the refusal costs nothing: a plan that
        cannot legally finish should not half-run and then be unwound.

        TAGS: gate, confirmation, enforcement, safety, veto
        """
        for described in plan.steps:
            if described.gate is not None:
                ledger.require(described.gate, described.id)

    # -- the run ------------------------------------------------------------------------------

    def _run_steps(self, plan: DeploymentPlan, ledger: ConfirmationLedger) -> None:
        """
        Execute the plan's steps in order, stopping at the first failure.

        TAGS: execution, apply, step, ordering, journal
        """
        total = len(plan)
        for ordinal, described in enumerate(plan.steps, start=1):
            step = self._steps[described.id]
            if described.gate is not None:
                ledger.require(described.gate, described.id)

            # Write-ahead: the record of the attempt reaches disk before the attempt is made.
            self._journal.step_started(described, ordinal)
            self._entered.append(step)
            self._context.say(f"[{ordinal}/{total}] {described.title}")

            result = self._perform(step, described)
            self._journal.step_finished(result, ordinal)
            self._results.append(result)

            if result.status.is_failure:
                self._failure = result.error_message or f"step {described.id!r} failed"
                self._context.say(f"Step {described.id} failed: {self._failure}")
                return

    def _perform(self, step: Step, described: PlanStep) -> StepResult:
        """
        Run one step and, when it reports success, confirm the server agrees.

        Verification is part of the step from the executor's point of view. A command that exited
        zero and a server in the intended state are different claims, and the second is the one a
        deployment depends on.

        TAGS: execution, step, verification, result
        """
        started = _now()
        result = self._invoke(step.execute, described.id, started)
        if result.status.is_failure or not self._verify_steps:
            return result

        check = self._invoke(step.verify, described.id, started)
        if not check.status.is_failure:
            return result
        return self._failed(
            described.id,
            started,
            f"the step reported {result.status.value} but the server does not agree: "
            f"{check.error_message}",
        )

    def _invoke(
        self,
        verb: Any,
        step_id: str,
        started: datetime,
    ) -> StepResult:
        """
        Call one of a step's three verbs, turning anything it raises into a failed result.

        The catch is deliberately broad. A step is expected to report failure rather than raise,
        but an unexpected exception halfway through an apply must still leave the executor able to
        unwind — a half-deployed site on somebody else's server is a worse outcome than a
        traceback that reaches a log. The exception type is kept in the message so a bug here is
        never mistaken for a refusal from the server.

        TAGS: execution, step, error-handling, rollback
        """
        try:
            return verb(self._context)
        except BannedOperationError as banned:
            self._abort = f"{step_id}: {banned}"
            return self._failed(step_id, started, f"refused before dispatch — {banned}")
        except Exception as error:
            return self._failed(step_id, started, f"{type(error).__name__}: {error}")

    def _failed(self, step_id: str, started: datetime, message: str) -> StepResult:
        """
        Build the failed result the executor records when a step could not report one itself.

        TAGS: execution, result, step-status, failure-messages
        """
        return StepResult(
            step_id=step_id,
            status=StepStatus.FAILED,
            started_at=started,
            finished_at=_now(),
            error_message=message,
        )

    def _confirm_health(self) -> None:
        """
        Ask the deployed site for a page over loopback before the apply is called a success.

        A failing probe is treated as a failed apply and unwinds it. That is the point: every
        command exiting zero says the configuration was accepted, and only a response says the
        site serves.

        TAGS: health, verification, execution, rollback
        """
        if self._health is None:
            return
        reading = self._health.wait(self._transport, on_progress=self._context.say)
        if reading.is_serving:
            return
        self._failure = f"the deployed site did not serve over loopback — {reading.summary}"

    # -- unwinding ----------------------------------------------------------------------------

    def _unwind(self, reason: str) -> tuple[tuple[StepResult, ...], bool]:
        """
        Roll every entered step back in reverse order, continuing past a rollback that fails.

        Returns the undo results and whether all of them were clean. A failure is collected as
        manual remediation rather than raised, because abandoning the remaining rollbacks would
        leave more of this deployment on the server, not less.

        TAGS: rollback, execution, ordering, journal, failure-messages
        """
        targets = list(reversed(self._entered))
        if not targets:
            return (), True

        self._journal.rollback_started(reason, [step.step_id for step in targets])
        self._context.say(f"Rolling back {len(targets)} step(s): {reason}")

        outcomes: list[StepResult] = []
        undone: set[str] = set()
        clean = True
        for step in targets:
            started = _now()
            result = self._invoke(step.rollback, step.step_id, started)
            self._journal.rollback_step(result)
            outcomes.append(result)
            if result.status is StepStatus.ROLLED_BACK:
                undone.add(step.step_id)
            elif result.status.is_failure:
                clean = False
                self._manual.append(f"{step.step_id}: {result.error_message}")
                self._context.say(f"Could not undo {step.step_id}: {result.error_message}")

        self._results = [
            replace(result, status=StepStatus.ROLLED_BACK)
            if result.succeeded and result.step_id in undone
            else result
            for result in self._results
        ]
        self._entered = []
        return tuple(outcomes), clean

    def _finish(
        self,
        plan: DeploymentPlan,
        ledger: ConfirmationLedger,
        started_at: datetime,
        *,
        unwind: bool,
    ) -> ApplyResult:
        """
        Unwind if asked to, assemble the result, and close the journal with it.

        TAGS: execution, apply, result, rollback, journal
        """
        rolled_back = False
        clean = True
        if unwind and self._rollback_on_failure:
            _, clean = self._unwind(self._abort or self._failure or "the apply was stopped")
            rolled_back = True

        confirmed = ledger.confirmed_gates()
        result = ApplyResult(
            plan_hash=plan.content_hash,
            results=tuple(self._results),
            started_at=started_at,
            finished_at=_now(),
            rolled_back=rolled_back,
            aborted_reason=self._aborted_reason(unwind, rolled_back, clean),
            release_id=self._context.release_id,
            gates_granted=tuple(gate for gate in plan.required_gates if gate in confirmed),
        )
        self._journal.apply_finished(result, outcome=_outcome(unwind, rolled_back, clean))
        self._context.say(result.summary_line)
        return result

    def _aborted_reason(self, unwind: bool, rolled_back: bool, clean: bool) -> str:
        """
        The sentence the result carries about why the run did not simply succeed.

        Manual remediation is appended verbatim when an unwind was not clean, because that list is
        the only thing standing between the operator and a server nobody has finished tidying.

        TAGS: execution, result, failure-messages, rollback, remediation
        """
        parts: list[str] = []
        if self._abort:
            parts.append(self._abort)
        elif self._failure and not rolled_back and unwind:
            parts.append(self._failure)
        if not clean:
            parts.append(
                "the unwind did not complete; these need finishing by hand: "
                + "; ".join(self._manual)
            )
        return ". ".join(parts)


def _outcome(unwind: bool, rolled_back: bool, clean: bool) -> str:
    """
    Name how the run ended, for the closing journal record.

    TAGS: execution, apply, journal, taxonomy
    """
    if not unwind:
        return SUCCEEDED
    if not rolled_back:
        return ABORTED
    return ROLLED_BACK if clean else PARTIALLY_ROLLED_BACK


def gates_outstanding(plan: DeploymentPlan, ledger: ConfirmationLedger) -> tuple[GateId, ...]:
    """
    The gates a plan needs that this ledger has not been given.

    Exposed so a caller can ask before starting rather than discover it as a refusal. The executor
    checks again for itself regardless: a question asked in the UI is not an enforcement point.

    TAGS: gate, confirmation, planning, reporting
    """
    confirmed = ledger.confirmed_gates()
    return tuple(gate for gate in plan.required_gates if gate not in confirmed)

"""
The write-ahead journal: what is about to happen, written to disk before it happens.

One append-only JSONL file per release. Every record is flushed and synced before the call that
wrote it returns, and the record describing a mutation is written **before** the mutation is
attempted. That ordering is the whole design. Reversed, a process killed between the two would
leave a change on somebody else's server that nothing on disk knows about; kept, the worst case is
a rollback attempted for something that never happened, and every step's `rollback()` already
handles that by probing before it undoes anything.

The file is meant to be read by a *different process* — the one an operator starts after the
machine rebooted halfway through a deploy. So each record carries what a later reader needs rather
than a pointer into objects that no longer exist: the step's id, its ordinal, and the literal
commands it was about to run. `steps_to_unwind()` reads a journal cold and answers which steps are
still outstanding, in the order they have to be undone.

Records are appended by reopening the file rather than through a handle held for the run. A handle
is one more thing to leak, and the durability that matters here comes from the flush and the
`fsync`, not from keeping the file open.

Every payload is redacted in `append`, before the line is rendered. A step's command previews and
its error message both carry text the server produced, and this file outlives the run by as long
as the release is retained — an operator opens it during an incident, mails it to a colleague, or
finds it in a backup. A journal that recorded a production database password alongside the step
that set it would be a credential store nobody knew they had. Redaction sits in `append` because
that is the single write path; there is no bypass parameter and there must not be one.

TAGS: journal, write-ahead, audit-trail, record, replay, rollback, execution, json, serialization
LINKS:
- src/quayside/core/executor/engine.py — the only writer; it journals before it dispatches
- src/quayside/core/models/plan.py — PlanStep, StepResult and ApplyResult, the shapes serialised
- src/quayside/core/safety/gates.py — GateConfirmation, whose typed evidence is recorded verbatim
- src/quayside/core/errors.py — ExecutionError, which JournalError extends
- src/quayside/core/util/redaction.py — redact_structure, applied to every payload before writing
- tests/meta/test_no_secrets_in_output.py — fails the build if that routing is ever removed
- docs/safety-model.md — section 7, the record table and the write-ahead discipline
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from quayside.core.errors import ExecutionError
from quayside.core.models import (
    ApplyResult,
    DeploymentPlan,
    DeploymentSpec,
    PlanStep,
    StepResult,
)
from quayside.core.safety import GateConfirmation
from quayside.core.util import redact_structure

__all__ = [
    "APPLY_FINISHED",
    "GATE_CONFIRMED",
    "JOURNAL_SUFFIX",
    "PLAN_STARTED",
    "RECORD_KINDS",
    "ROLLBACK_STARTED",
    "ROLLBACK_STEP",
    "STEP_FINISHED",
    "STEP_STARTED",
    "Journal",
    "JournalError",
    "JournalRecord",
    "is_unfinished",
    "journal_path",
    "read_journal",
    "steps_to_unwind",
]

JOURNAL_SUFFIX = ".jsonl"

# The seven record kinds, in the order one apply produces them. Anything else is a typo, and
# `append` refuses it rather than writing a record no reader knows how to interpret.
PLAN_STARTED = "plan_started"
GATE_CONFIRMED = "gate_confirmed"
STEP_STARTED = "step_started"
STEP_FINISHED = "step_finished"
ROLLBACK_STARTED = "rollback_started"
ROLLBACK_STEP = "rollback_step"
APPLY_FINISHED = "apply_finished"

RECORD_KINDS: tuple[str, ...] = (
    PLAN_STARTED,
    GATE_CONFIRMED,
    STEP_STARTED,
    STEP_FINISHED,
    ROLLBACK_STARTED,
    ROLLBACK_STEP,
    APPLY_FINISHED,
)

# Reserved keys: every record carries these three, and a payload field may not shadow them.
_ENVELOPE_KEYS = frozenset({"kind", "at", "seq"})

# Windows rejects these in a filename, and a host name or a release id reaches this function
# straight from a profile the operator typed.
_UNSAFE_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


class JournalError(ExecutionError):
    """
    A journal could not be written or could not be read back.

    An `ExecutionError` rather than an `OSError` or a `ValueError`, because a caller deciding what
    to do about a half-applied deployment wants one exception family to catch, and because the
    journal failing is itself an execution problem: nothing may be dispatched once the record
    describing it cannot be written.

    TAGS: errors, journal, execution
    """


def _now() -> datetime:
    """
    Current UTC time, used for every record's timestamp.

    TAGS: timestamp, timezone
    """
    return datetime.now(timezone.utc)


def _safe_name(value: str) -> str:
    """
    Reduce a host name or release id to something Windows will accept as a path component.

    TAGS: path, windows, sanitization, filesystem
    """
    cleaned = _UNSAFE_NAME.sub("_", value).strip().strip(".")
    return cleaned or "unknown"


def _parse_time(raw: object) -> datetime:
    """
    Read a timestamp back out of a record, tolerating the `Z` spelling of UTC.

    `datetime.fromisoformat` on Python 3.10 rejects a trailing `Z`, and a journal may well have
    been written by a tool that used it.

    TAGS: timestamp, timezone, parsing, journal
    """
    text = str(raw or "").strip()
    if not text:
        return _now()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError as error:
        raise JournalError(f"{raw!r} is not a timestamp this journal reader understands") from error


@dataclass(frozen=True)
class JournalRecord:
    """
    One line of a journal: what kind of thing happened, when, and everything known about it.

    The payload is a plain mapping rather than a typed union. A record is read by code that may be
    several versions newer or older than the code that wrote it, so an unknown field has to survive
    the round trip instead of failing construction.

    TAGS: journal, record, value-object, serialization, json
    """

    kind: str
    at: datetime
    sequence: int = 0
    data: Mapping[str, Any] = field(default_factory=dict)

    @property
    def step_id(self) -> str:
        """
        The step this record is about, or "" for the records that are about the run as a whole.

        TAGS: journal, step, lookup
        """
        return str(self.data.get("stepId", ""))

    def get(self, name: str, default: Any = "") -> Any:
        """
        Read one payload field, without the caller having to reach into the mapping.

        TAGS: journal, lookup
        """
        return self.data.get(name, default)

    def to_line(self) -> str:
        """
        Render this record as the single JSON line that is appended to the file.

        Separators are tight and `ensure_ascii` is off so a host name with an accent in it stays
        readable in a file somebody will open in Notepad during an incident.

        TAGS: journal, serialization, json
        """
        payload: dict[str, Any] = {
            "kind": self.kind,
            "at": self.at.isoformat(),
            "seq": self.sequence,
        }
        payload.update(self.data)
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)

    @classmethod
    def from_line(cls, line: str) -> JournalRecord:
        """
        Parse one journal line back into a record.

        TAGS: journal, parsing, json, replay
        """
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as error:
            raise JournalError(f"journal line is not JSON: {line[:120]!r}") from error
        if not isinstance(payload, dict):
            raise JournalError(f"journal line is not an object: {line[:120]!r}")
        data = {key: value for key, value in payload.items() if key not in _ENVELOPE_KEYS}
        try:
            sequence = int(payload.get("seq", 0) or 0)
        except (TypeError, ValueError):
            sequence = 0
        return cls(
            kind=str(payload.get("kind", "")),
            at=_parse_time(payload.get("at", "")),
            sequence=sequence,
            data=data,
        )


def journal_path(root: Path, host: str, release_id: str) -> Path:
    """
    Where the journal for one release on one server lives.

    Grouped by host rather than by date, because the question asked during an incident is "what
    did we do to *this* box", and a directory per server answers it with `dir`.

    TAGS: journal, path, filesystem, windows, repository-layout
    """
    return Path(root) / "journals" / _safe_name(host) / f"{_safe_name(release_id)}{JOURNAL_SUFFIX}"


def read_journal(path: Path) -> tuple[JournalRecord, ...]:
    """
    Read every record from a journal file, in the order it was written.

    A malformed line in the middle of a file is an error: the file is the record of what was done
    to a production server, and quietly skipping part of it would produce a confident, incomplete
    answer about what still needs undoing. A malformed *final* line is different — it is what a
    process killed mid-write leaves behind — so it is dropped, which is the case write-ahead
    journalling exists to survive.

    TAGS: journal, replay, parsing, rollback, defensive
    """
    target = Path(path)
    if not target.is_file():
        return ()
    lines = [line for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]
    records: list[JournalRecord] = []
    for index, line in enumerate(lines):
        try:
            records.append(JournalRecord.from_line(line))
        except JournalError:
            if index == len(lines) - 1:
                break
            raise
    return tuple(records)


def steps_to_unwind(records: Sequence[JournalRecord]) -> tuple[str, ...]:
    """
    The steps a journal says are still outstanding, in the order they must be undone.

    Every step that *started* is a candidate, including one with no `step_finished` record at all
    — that is exactly the crash case, and the step may well have mutated the server before the
    process died. Steps already rolled back are dropped, so running an unwind twice is safe.

    TAGS: journal, replay, rollback, ordering, execution
    """
    started: list[str] = []
    undone: set[str] = set()
    for record in records:
        if record.kind == STEP_STARTED and record.step_id:
            started.append(record.step_id)
        elif record.kind == ROLLBACK_STEP and record.step_id:
            undone.add(record.step_id)
    return tuple(step_id for step_id in reversed(started) if step_id not in undone)


def is_unfinished(records: Sequence[JournalRecord]) -> bool:
    """
    Whether a journal describes a run that never reached a terminal record.

    True means the process did not get to write `apply_finished`, which is what the tool looks for
    on launch before offering an unwind. The unwind is offered and never performed automatically:
    the server may have been repaired by hand in the meantime, and an automatic one would undo the
    repair.

    TAGS: journal, replay, rollback, recovery
    """
    return bool(records) and not any(record.kind == APPLY_FINISHED for record in records)


class Journal:
    """
    An append-only JSONL file, and the seven records an apply writes into it.

    Every method that records something returns only after the line is on disk. There is no batch
    mode and no buffering switch, because the one guarantee this class exists to give — that the
    intention is durable before the action — is exactly what buffering removes.

    `sync=False` exists for tests that write thousands of records and do not care about surviving
    a power cut. It is not for production and the parameter name says so.

    TAGS: journal, write-ahead, audit-trail, record, execution
    """

    def __init__(self, path: Path, *, sync: bool = True) -> None:
        self._path = Path(path)
        self._sync = sync
        self._sequence = 0
        self._written: list[JournalRecord] = []

    @classmethod
    def for_release(
        cls, root: Path, host: str, release_id: str, *, sync: bool = True
    ) -> Journal:
        """
        Open the journal for one release on one host, under a chosen data root.

        TAGS: journal, factory, path, release-id
        """
        return cls(journal_path(root, host, release_id), sync=sync)

    @property
    def path(self) -> Path:
        """
        The file this journal appends to.

        TAGS: journal, path
        """
        return self._path

    @property
    def written(self) -> tuple[JournalRecord, ...]:
        """
        The records this instance has written, without re-reading the file.

        TAGS: journal, record, audit-trail
        """
        return tuple(self._written)

    def read(self) -> tuple[JournalRecord, ...]:
        """
        Every record in the file, including any written by an earlier process.

        TAGS: journal, replay, parsing
        """
        return read_journal(self._path)

    def append(self, kind: str, **data: Any) -> JournalRecord:
        """
        Write one record and do not return until it is on disk.

        The single write path. Every typed helper below funnels through it, so there is one place
        that decides what durable means, one place a reviewer has to check, and one place the
        payload is scrubbed of credentials. The redaction is applied to the payload the record
        keeps in memory, not only to the line written out: `written` is read back by the interface,
        and a redacted file paired with an unredacted object would leak through the other half.

        TAGS: journal, write-ahead, record, filesystem, redaction, secrets
        """
        if kind not in RECORD_KINDS:
            raise JournalError(
                f"{kind!r} is not a journal record kind. Use one of: {', '.join(RECORD_KINDS)}."
            )
        # `kind` is this function's own positional parameter, so a payload field of that name
        # collides at call binding and raises TypeError before this body runs — the overlap check
        # below structurally cannot see it. A step's kind is written as `stepKind` for that reason.
        overlap = _ENVELOPE_KEYS.intersection(data)
        if overlap:
            raise JournalError(
                f"these payload fields collide with the record envelope: {', '.join(overlap)}"
            )
        self._sequence += 1
        payload = redact_structure(dict(data))
        record = JournalRecord(kind=kind, at=_now(), sequence=self._sequence, data=payload)
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(record.to_line() + "\n")
                handle.flush()
                if self._sync:
                    os.fsync(handle.fileno())
        except OSError as error:
            raise JournalError(
                f"could not append to the journal at {self._path}: {error}. Nothing was "
                "dispatched, because a mutation this file cannot describe is a mutation nobody "
                "knows to undo."
            ) from error
        self._written.append(record)
        return record

    def plan_started(
        self,
        plan: DeploymentPlan,
        spec: DeploymentSpec,
        release_id: str,
        *,
        transport: str = "",
    ) -> JournalRecord:
        """
        Open the run: which plan, for which site, on which server, with which gates outstanding.

        The plan's content hash is recorded because approval is non-transferable — a run whose
        hash does not match the plan an operator read is a different deployment.

        TAGS: journal, plan, content-hash, deployment-spec, audit-trail
        """
        return self.append(
            PLAN_STARTED,
            planHash=plan.content_hash,
            releaseId=release_id,
            serverProfileId=spec.server_profile_id,
            siteName=spec.site_name,
            appPoolName=spec.app_pool_name,
            deployRoot=str(spec.deploy_root),
            transport=transport,
            stepIds=list(plan.step_ids),
            requiredGates=[gate.value for gate in plan.required_gates],
        )

    def gate_confirmed(self, confirmation: GateConfirmation) -> JournalRecord:
        """
        Record a typed confirmation exactly as it was typed.

        Verbatim, including the timestamp, so the record of who agreed to what survives the
        session that agreed.

        TAGS: journal, gate, confirmation, audit-trail
        """
        return self.append(GATE_CONFIRMED, **confirmation.to_journal())

    def step_started(self, step: PlanStep, ordinal: int) -> JournalRecord:
        """
        Record what is about to be attempted — before it is attempted.

        The command previews travel on the record rather than only in the plan. A process that
        finds this journal after a reboot has no plan object and no step instances; the commands
        are what let it tell an operator what was in flight.

        TAGS: journal, write-ahead, step, command-preview, replay
        """
        return self.append(
            STEP_STARTED,
            stepId=step.id,
            ordinal=ordinal,
            title=step.title,
            stepKind=step.kind.value,
            risk=step.risk.value,
            target=step.target.value,
            gate=step.gate.value if step.gate else "",
            reversible=step.reversible,
            commands=list(step.command_previews),
        )

    def step_finished(self, result: StepResult, ordinal: int) -> JournalRecord:
        """
        Record how a step ended, including the digest of what the server said.

        TAGS: journal, step-status, result, digest
        """
        return self.append(
            STEP_FINISHED,
            stepId=result.step_id,
            ordinal=ordinal,
            status=result.status.value,
            exitCode=result.exit_code,
            outputDigest=result.output_digest,
            error=result.error_message,
            durationSeconds=result.duration_seconds,
        )

    def rollback_started(self, reason: str, step_ids: Sequence[str]) -> JournalRecord:
        """
        Record that an unwind has begun, why, and the order it will run in.

        TAGS: journal, rollback, ordering, failure-messages
        """
        return self.append(ROLLBACK_STARTED, reason=reason, stepIds=list(step_ids))

    def rollback_step(self, result: StepResult) -> JournalRecord:
        """
        Record one step's undo, whether it worked, had nothing to do, or failed.

        A failed rollback is recorded and the unwind continues. Stopping halfway through leaves
        strictly more debris than carrying on, so this record is a finding rather than a stop.

        TAGS: journal, rollback, step-status, audit-trail
        """
        return self.append(
            ROLLBACK_STEP,
            stepId=result.step_id,
            status=result.status.value,
            error=result.error_message,
        )

    def apply_finished(self, result: ApplyResult, outcome: str) -> JournalRecord:
        """
        Close the run. Its presence is what tells a later process this journal is complete.

        TAGS: journal, apply, result, audit-trail, recovery
        """
        return self.append(
            APPLY_FINISHED,
            outcome=outcome,
            planHash=result.plan_hash,
            releaseId=result.release_id,
            rolledBack=result.rolled_back,
            abortedReason=result.aborted_reason,
            stepCount=len(result.results),
            failedSteps=[failed.step_id for failed in result.failed_steps],
            durationSeconds=result.duration_seconds,
        )

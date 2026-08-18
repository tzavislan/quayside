"""
The executor: the half of the plan/apply split that is allowed to change a server.

Three modules, one job. `engine.py` walks an approved plan and unwinds it when a step fails,
`journal.py` records what is about to happen before it happens, and `health.py` asks the deployed
site for a page before anyone calls the deployment finished.

Import from this package rather than from its modules. The internal split is an arrangement of one
idea — apply, record, confirm — and moving something between the three should not be a
repository-wide edit.

Two names here are the enforcement points the rest of the project is written around, and both live
in `engine.py` on purpose. `LintingTransport` sits between every step and the real channel, so the
banned-operation lint runs on what a step produced rather than on what a step promised. And
`PlanExecutor` is the only caller of `ConfirmationLedger.require`, so a gate is answered before an
apply begins or the apply does not begin.

TAGS: execution, apply, rollback, journal, health, package, re-export, enforcement
LINKS:
- src/quayside/core/executor/engine.py — PlanExecutor and LintingTransport, the apply itself
- src/quayside/core/executor/journal.py — the append-only, write-ahead record of every mutation
- src/quayside/core/executor/health.py — the loopback probe with the site's own host header
- src/quayside/core/executor/README.md — how the three fit together, and the order guarantees
- src/quayside/core/planner/README.md — the planning half, which produces what this consumes
"""

from quayside.core.executor.engine import (
    ABORTED,
    OUTCOMES,
    PARTIALLY_ROLLED_BACK,
    ROLLED_BACK,
    SUCCEEDED,
    LintingTransport,
    PlanExecutor,
    gates_outstanding,
)
from quayside.core.executor.health import (
    DEFAULT_CURL_PATH,
    GATEWAY_STATUSES,
    HealthReading,
    LoopbackHealthCheck,
    classify_status,
)
from quayside.core.executor.journal import (
    APPLY_FINISHED,
    GATE_CONFIRMED,
    JOURNAL_SUFFIX,
    PLAN_STARTED,
    RECORD_KINDS,
    ROLLBACK_STARTED,
    ROLLBACK_STEP,
    STEP_FINISHED,
    STEP_STARTED,
    Journal,
    JournalError,
    JournalRecord,
    is_unfinished,
    journal_path,
    read_journal,
    steps_to_unwind,
)

__all__ = [
    # applying a plan
    "ABORTED",
    "OUTCOMES",
    "PARTIALLY_ROLLED_BACK",
    "ROLLED_BACK",
    "SUCCEEDED",
    "LintingTransport",
    "PlanExecutor",
    "gates_outstanding",
    # the write-ahead record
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
    # confirming the site serves
    "DEFAULT_CURL_PATH",
    "GATEWAY_STATUSES",
    "HealthReading",
    "LoopbackHealthCheck",
    "classify_status",
]

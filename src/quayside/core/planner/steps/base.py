"""
The step contract every deployment action implements, and the context it is handed.

A step is the smallest unit the executor knows how to run, undo, and check. All three verbs are
mandatory. A step whose undo is genuinely nothing still writes `rollback()` out and says so in its
docstring, because "nothing to undo" has to be a decision somebody made during review rather than
a gap the executor discovers at two in the morning holding a half-applied deployment.

Steps describe themselves before they run. `kind`, `risk`, `requires_gate` and
`commands_preview()` are what the approval table renders, so an operator agrees to the literal
command text rather than to a summary of it.

Nothing here lints what it builds. `core/safety/banned.py` is the enforcement point and the
executor is where it is applied, because a step that checked itself could stop doing so and no
test outside it would notice. What this module does instead is make the safe spelling the
convenient one: `APPCMD` is pinned to an absolute path, every value that came from a human passes
through `safe_argument()` before it reaches a command line, and grouped IIS edits have exactly one
route — `run_iis_batch`.

TAGS: step, plan-step, execution, rollback, verification, command, appcmd, command-injection
LINKS:
- src/quayside/core/models/plan.py — PlanStep, StepResult, and the enums this contract speaks in
- src/quayside/core/transport/base.py — the channel a StepContext hands to a step
- src/quayside/core/safety/banned.py — the lint every command produced here has to survive
- src/quayside/core/planner/steps/README.md — the step families and the order they run in
- docs/safety-model.md — why recycling our own pool is the only service control that is allowed
"""

from __future__ import annotations

import hashlib
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

from quayside.core.errors import ConfigurationError, PlanError
from quayside.core.models import (
    DeploymentSpec,
    GateId,
    PlanStep,
    ReleaseArtifact,
    RiskLevel,
    StepKind,
    StepResult,
    StepStatus,
    StepTarget,
)
from quayside.core.safety import OwnershipView
from quayside.core.transport import ExecResult, Transport

__all__ = [
    "APPCMD",
    "CONFIG_LOCK_MARKERS",
    "DEFAULT_MSIEXEC_PATH",
    "DEFAULT_TAR_PATH",
    "IIS_BACKUP_ROOT",
    "NODE_INSTALL_ROOT",
    "STAGING_ROOT",
    "Step",
    "StepContext",
    "commit_delay_batch",
    "digest_output",
    "looks_like_config_lock",
    "path_exists",
    "run_iis_batch",
    "safe_argument",
    "windows_path",
]

# appcmd is reached through %windir% rather than through PATH, and quoted, because the call
# operator is the only spelling PowerShell accepts for a quoted command name. A 64-bit process is
# assumed: from a 32-bit one this path is redirected by WOW64 and inetsrv appears not to exist,
# which is one of the reasons this project requires a 64-bit interpreter.
APPCMD = '& "$env:windir\\system32\\inetsrv\\appcmd.exe"'

# tar.exe and msiexec.exe are invoked unquoted, from an absolute path, and that combination is
# deliberate: PowerShell will not expand a variable in command position, so `$env:windir\...` has
# to be quoted, and a quoted name then needs the call operator, which several of the things that
# read these command lines do not expect. Neither %windir% nor %systemroot% contains a space on
# any supported Windows edition, so an unquoted literal is safe. Both are overridable per step,
# because the collector reports where these tools actually live on the target.
DEFAULT_TAR_PATH = "C:\\Windows\\System32\\tar.exe"
DEFAULT_MSIEXEC_PATH = "C:\\Windows\\System32\\msiexec.exe"

# Everything this tool puts on a server that is not part of a release lives under one root, so an
# administrator who inherits the box can find all of it, and delete all of it, in one place.
STAGING_ROOT = "C:\\ProgramData\\quayside\\staging"
NODE_INSTALL_ROOT = "C:\\ProgramData\\quayside\\node"

# Where `appcmd add backup` writes. IIS owns this directory; quayside only reads it back to prove
# the backup exists before it changes anything.
IIS_BACKUP_ROOT = "$env:windir\\system32\\inetsrv\\backup"

DEFAULT_STEP_TIMEOUT_S = 300.0

# Two administrators editing IIS configuration at once is ordinary on a shared box — the IIS
# console holds the lock while a dialog is open. The write fails with one of these, and the right
# answer is to wait and re-issue rather than to fail a deployment.
CONFIG_LOCK_MARKERS: tuple[str, ...] = (
    "cannot write configuration file",
    "being used by another process",
    "the process cannot access the file",
    "error_file_lock",
    "0x800700aa",
    "lock violation",
)

# Characters that would change what a command means rather than what it operates on. Parentheses
# are absent on purpose: `C:\Program Files (x86)` is a real path and refusing it would be a bug.
_UNSAFE_CHARACTERS = "\"'`$;|&<>[]{}*?\r\n\x00"


def safe_argument(value: str | Path) -> str:
    """
    Return `value` as text, refusing any character that could change a command's meaning.

    This is the boundary between operator-supplied data — a site name typed into a form, a deploy
    root chosen with a folder picker — and a PowerShell command line. A `$` would expand, a `;`
    would start a second statement, a backtick would escape the quote that was supposed to contain
    all of this. None of them appears in a legitimate IIS name or Windows path, so the answer is a
    refusal rather than an escaping scheme that has to be right every time.

    The banned-operation lint is the second net and the executor applies it to the finished
    command. This one exists so that a malformed name never becomes a command in the first place.

    TAGS: command-injection, sanitization, validation, security, windows
    """
    text = str(value)
    offenders = sorted({character for character in text if character in _UNSAFE_CHARACTERS})
    if offenders:
        rendered = ", ".join(repr(character) for character in offenders)
        raise ConfigurationError(
            f"{text!r} cannot be used in a remote command: it contains {rendered}. Site names, "
            "pool names and deployment paths must not contain characters that PowerShell treats "
            "as syntax."
        )
    return text


def windows_path(value: str | Path) -> str:
    """
    Render a path the way the server spells it, whatever the operator's machine spells it like.

    `str(Path(...))` produces forward slashes off Windows, and a path with the wrong separator
    survives all the way into a `web.config` before anything notices.

    TAGS: path, windows, normalization
    """
    return str(PureWindowsPath(value))


def digest_output(*streams: str) -> str:
    """
    Hash a step's captured output so a result can record it without carrying the log text.

    TAGS: sha256, digest, result
    """
    joined = "\n".join(stream for stream in streams if stream)
    return hashlib.sha256(joined.encode("utf-8", errors="replace")).hexdigest()


def _now() -> datetime:
    """
    Current UTC time, used for every timestamp a step records.

    TAGS: timestamp, timezone
    """
    return datetime.now(timezone.utc)


def _discard(message: str) -> None:
    """
    The default progress sink: accept a line and drop it.

    TAGS: execution, defaults
    """
    del message


def commit_delay_batch(statements: Sequence[str]) -> str:
    """
    Wrap a group of IIS configuration edits in a commit-delay window.

    `Start-IISCommitDelay` tells IIS that a related group of changes is in flight and holds the
    server manager's own writes until `Stop-IISCommitDelay` closes the window. It does **not**
    make the group atomic: quayside creates its objects with `appcmd`, which commits on each
    invocation and does not join that window. The batch is still the unit of work, because it is
    the unit that gets re-issued when another administrator holds the configuration lock — which
    is exactly why every statement inside one has to be safe to run twice. Each creation step
    probes for its object first for that reason.

    TAGS: iis, appcmd, ordering, retry, execution
    """
    return "\n".join(
        [
            "Import-Module IISAdministration",
            "Start-IISCommitDelay",
            *statements,
            "Stop-IISCommitDelay",
        ]
    )


def looks_like_config_lock(result: ExecResult) -> bool:
    """
    Report whether a failed command failed because IIS configuration was locked by someone else.

    Matched on message text because that is all a failed `appcmd` gives back — the exit code is 1
    for every kind of failure it has. A false positive costs one retry; a false negative fails a
    deployment for a condition that would have cleared on its own.

    TAGS: iis, retry, error-handling, detection
    """
    if result.ok:
        return False
    haystack = f"{result.stdout}\n{result.stderr}".lower()
    return any(marker in haystack for marker in CONFIG_LOCK_MARKERS)


@dataclass(frozen=True)
class StepContext:
    """
    Everything a step is allowed to reach: the channel, the request, the registry, and a callback.

    `transport` is optional, and that is the type system carrying a rule rather than an oversight.
    A plan is built with no transport handle and performs no I/O, so a planning context is exactly
    a context with `transport=None` — a step that tried to reach a server while a plan was being
    described would raise `PlanError` instead of quietly opening a connection.

    Progress leaves through a plain `Callable[[str], None]`. Core does not know Qt exists; a
    controller passes a callable that emits a signal and owns the thread it runs on.

    TAGS: step, execution, transport, deployment-spec, ownership-registry, value-object
    """

    spec: DeploymentSpec
    ownership: OwnershipView
    release_id: str
    transport: Transport | None = None
    progress: Callable[[str], None] = _discard
    artifact: ReleaseArtifact | None = None
    pause: Callable[[float], None] = time.sleep
    lock_attempts: int = 4
    lock_backoff_s: float = 2.0

    @property
    def channel(self) -> Transport:
        """
        The transport, or a refusal explaining that this context was built for planning.

        TAGS: transport, planning, error-handling
        """
        if self.transport is None:
            raise PlanError(
                "This step context has no transport. Planning is I/O-free by construction: a "
                "step that needs to ask the server something needs a preflight check or a field "
                "on the snapshot, not a connection opened while a plan is being described."
            )
        return self.transport

    @property
    def deploy_root(self) -> str:
        """
        The deployment root on the server, spelled the way Windows spells it.

        TAGS: path, windows, deployment
        """
        return windows_path(self.spec.deploy_root)

    @property
    def releases_root(self) -> str:
        """
        The directory that holds every release side by side.

        TAGS: path, retention, deployment
        """
        return f"{self.deploy_root}\\releases"

    @property
    def release_path(self) -> str:
        """
        Where this run's release unpacks.

        TAGS: path, release-id, deployment
        """
        return f"{self.releases_root}\\{safe_argument(self.release_id)}"

    @property
    def current_path(self) -> str:
        """
        The junction IIS points at, which the cutover repoints.

        TAGS: path, junction, deployment
        """
        return f"{self.deploy_root}\\current"

    @property
    def shared_path(self) -> str:
        """
        Where state that must outlive a single release is kept.

        TAGS: path, retention, deployment
        """
        return f"{self.deploy_root}\\shared"

    @property
    def logs_path(self) -> str:
        """
        Where HttpPlatformHandler writes the site's stdout log.

        The handler does not rotate this file, which is why every deployment prunes it.

        TAGS: path, httpplatform, stdout
        """
        return f"{self.deploy_root}\\logs"

    def say(self, message: str) -> None:
        """
        Report one line of progress to whoever is watching.

        TAGS: execution, presentation
        """
        self.progress(message)

    def run(self, script: str, *, timeout: float = DEFAULT_STEP_TIMEOUT_S) -> ExecResult:
        """
        Run a script on the server and return everything it produced, failures included.

        A non-zero exit code comes back as data. Steps decide for themselves whether a failure is
        fatal, because several of them legitimately ask questions whose answer is a failure.

        TAGS: transport, powershell, execution
        """
        return self.channel.run_ps(script, timeout=timeout)


def path_exists(ctx: StepContext, path: str) -> bool:
    """
    Ask the server whether a path exists.

    The path is passed positionally rather than as `-Path`, which is what the cmdlet's own help
    shows and what every reader of a plan preview expects to see.

    Only the last line of output is read. `Test-Path` writes one boolean, but it is frequently the
    tail of a script that wrote something else first, and a check that searched the whole stream
    for "True" would find it in a directory listing.

    TAGS: filesystem, lookup, skip-conditions, powershell
    """
    result = ctx.run(f'Test-Path "{path}"')
    if result.failed:
        return False
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return bool(lines) and lines[-1].lower() == "true"


def run_iis_batch(
    ctx: StepContext, statements: Sequence[str], *, description: str
) -> ExecResult:
    """
    Run a group of IIS edits inside a commit-delay window, retrying while the config is locked.

    Retries are bounded and back off linearly. The batch is re-issued whole, so every statement in
    it has to tolerate being run twice — see `commit_delay_batch` for why that is the shape.

    TAGS: iis, appcmd, retry, execution, ordering
    """
    script = commit_delay_batch(statements)
    attempts = max(1, ctx.lock_attempts)
    result = ctx.run(script)
    attempt = 1
    while attempt < attempts and looks_like_config_lock(result):
        delay = ctx.lock_backoff_s * attempt
        ctx.say(
            f"IIS configuration is locked by another process; retrying {description} "
            f"in {delay:.0f}s (attempt {attempt + 1} of {attempts})."
        )
        ctx.pause(delay)
        result = ctx.run(script)
        attempt += 1
    return result


class Step(ABC):
    """
    One reversible, checkable action in a deployment plan.

    Subclasses set `kind`, `risk` and `requires_gate` as class attributes and may override them
    per instance where the answer depends on the estate — a pool shared with another site is the
    case that exists today. They implement `execute`, `rollback` and `verify`, and every one of
    the three returns a `StepResult` rather than raising, so the executor gets the same shape back
    whether a step worked, refused, or found nothing to do.

    `commands_preview` renders the exact text the step will send. It takes a context because most
    of what a step runs is derived from the request and the release id, and an operator approving
    a plan is entitled to see the real paths rather than placeholders.

    TAGS: step, plan-step, execution, rollback, verification, risk, gate
    LINKS:
    - src/quayside/core/models/plan.py — PlanStep, the inert description this produces
    """

    kind: StepKind = StepKind.CONFIG
    risk: RiskLevel = RiskLevel.SITE_LOCAL
    requires_gate: GateId | None = None
    target: StepTarget = StepTarget.REMOTE
    reversible: bool = True
    slug: str = "step"

    def __init__(self, *, step_id: str = "") -> None:
        self._step_id = step_id or self.slug

    @property
    def step_id(self) -> str:
        """
        The identifier the plan, the journal and the result all agree on.

        TAGS: step, plan-step, audit-trail
        """
        return self._step_id

    @property
    @abstractmethod
    def title(self) -> str:
        """
        One line naming what this step does, in the words an operator would use.

        TAGS: step, presentation
        """
        ...

    @property
    def description(self) -> str:
        """
        The longer explanation shown when a plan row is expanded. Empty when the title says it all.

        TAGS: step, presentation
        """
        return ""

    @abstractmethod
    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The exact commands this step would run, for review before anyone approves the plan.

        TAGS: step, command-preview, approval
        """
        ...

    @abstractmethod
    def execute(self, ctx: StepContext) -> StepResult:
        """
        Perform the step.

        TAGS: step, execution
        """
        ...

    @abstractmethod
    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Undo the step, or state explicitly that there is nothing to undo.

        TAGS: step, rollback
        """
        ...

    @abstractmethod
    def verify(self, ctx: StepContext) -> StepResult:
        """
        Report whether the server is now in the state this step claims to have produced.

        Succeeds when the state is present and fails when it is not. It is asked both after an
        execute and after a rollback, so it has to answer the question rather than assume which
        direction the caller came from.

        TAGS: step, verification
        """
        ...

    def as_plan_step(self, ctx: StepContext) -> PlanStep:
        """
        Render this step as the inert description the plan table and the content hash use.

        TAGS: step, plan-step, content-hash, approval
        """
        return PlanStep(
            id=self.step_id,
            title=self.title,
            kind=self.kind,
            risk=self.risk,
            target=self.target,
            gate=self.requires_gate,
            command_previews=self.commands_preview(ctx),
            description=self.description,
            reversible=self.reversible,
        )

    # -- result construction ----------------------------------------------------------------

    def _result(
        self,
        status: StepStatus,
        started_at: datetime,
        *,
        exit_code: int | None = None,
        output: str = "",
        message: str = "",
    ) -> StepResult:
        """
        Build a `StepResult` for this step, stamping the finish time and hashing the output.

        TAGS: result, step-status, digest
        """
        return StepResult(
            step_id=self.step_id,
            status=status,
            started_at=started_at,
            finished_at=_now(),
            exit_code=exit_code,
            output_digest=digest_output(output),
            error_message=message,
        )

    def _succeeded(self, started_at: datetime, result: ExecResult | None = None) -> StepResult:
        """
        Record that the step did what it set out to do.

        TAGS: result, step-status
        """
        if result is None:
            return self._result(StepStatus.SUCCEEDED, started_at, exit_code=0)
        return self._result(
            StepStatus.SUCCEEDED,
            started_at,
            exit_code=result.exit_code,
            output=f"{result.stdout}\n{result.stderr}",
        )

    def _failed(
        self, started_at: datetime, message: str, result: ExecResult | None = None
    ) -> StepResult:
        """
        Record a failure, keeping the exit code and a digest of what the server said.

        TAGS: result, step-status, failure-messages
        """
        detail = message
        if result is not None and result.stderr.strip():
            detail = f"{message}: {result.stderr.strip()}"
        return self._result(
            StepStatus.FAILED,
            started_at,
            exit_code=None if result is None else result.exit_code,
            output="" if result is None else f"{result.stdout}\n{result.stderr}",
            message=detail,
        )

    def _skipped(self, started_at: datetime, reason: str) -> StepResult:
        """
        Record that the step was not needed, or had nothing to undo.

        The reason travels in `error_message` because that is the only free-text field on a
        `StepResult`, and a skip whose reason was dropped reads in the journal as a step that
        silently did not run. `StepStatus.SKIPPED` is not a failure, so nothing downstream treats
        the populated field as one.

        TAGS: result, step-status, skip-conditions, audit-trail
        """
        return self._result(StepStatus.SKIPPED, started_at, message=reason)

    def _rolled_back(self, started_at: datetime, result: ExecResult | None = None) -> StepResult:
        """
        Record that the step's own undo action completed and the server is back where it started.

        TAGS: result, step-status, rollback
        """
        output = "" if result is None else f"{result.stdout}\n{result.stderr}"
        return self._result(
            StepStatus.ROLLED_BACK,
            started_at,
            exit_code=None if result is None else result.exit_code,
            output=output,
        )

    @staticmethod
    def _started() -> datetime:
        """
        The moment a step began, taken once so every result reports a real duration.

        TAGS: result, timing
        """
        return _now()

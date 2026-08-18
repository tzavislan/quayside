"""
The cutover and what follows it: repoint the junction, recycle our own pool, warm it, prune.

The junction swap is the moment the deployment becomes real. Everything before it happened beside
the running site — a new directory, a new archive, a config file the live release never sees — and
everything after it is confirmation. That is deliberate: the risky part of a deploy should be one
reversible pointer change, and its undo should be the same change in the other direction.

The recycle is the only service control this tool performs, and it is scoped to the application
pool this deployment owns. `iisreset`, `Restart-Service W3SVC` and `Stop-Service WAS` are all
banned, because each of them interrupts every site on a machine we are a guest on. Recycling one
pool interrupts one pool.

The prune exists because HttpPlatformHandler does not rotate its stdout log and because releases
accumulate. It refuses to touch the release that is serving or the one a rollback would fall back
to, however old either of them is: retention is there to reclaim disk, not to remove the escape
hatch.

TAGS: junction, rollback, app-pool, service, health, retention, verification, site-local
LINKS:
- src/quayside/core/planner/steps/base.py — the Step contract and the pinned appcmd path
- src/quayside/core/planner/steps/transfer.py — the release this cutover points at
- src/quayside/core/safety/banned.py — why a recycle is allowed and a service restart is not
- src/quayside/core/models/project.py — parse_release_id, which keeps the prune off stray folders
"""

from __future__ import annotations

import re

from quayside.core.models import (
    GateId,
    RiskLevel,
    StepKind,
    StepResult,
    parse_release_id,
)
from quayside.core.planner.steps.base import (
    APPCMD,
    Step,
    StepContext,
    path_exists,
    safe_argument,
)

__all__ = [
    "PruneReleasesStep",
    "RecycleAppPoolStep",
    "SwapCurrentJunctionStep",
    "WarmUpStep",
]

_STATUS_RE = re.compile(r"\b(?P<code>[1-5]\d{2})\b")
_POOL_STATE_RE = re.compile(r"state:(?P<state>[A-Za-z]+)", re.IGNORECASE)


class SwapCurrentJunctionStep(Step):
    """
    Point `current` at this release. The atomic cutover, and the one step a rollback really needs.

    `New-Item -ItemType Junction -Force` replaces the existing junction in place, so the site's
    physical path never stops resolving. Its undo is the same command aimed at the previous
    release — or, on a first deployment where there is no previous release, removing the junction
    entirely.

    The previous release is supplied rather than read back from the server. The registry already
    knows which release is live, and asking the filesystem what a junction pointed at *after*
    replacing it is a race with nothing to gain.

    TAGS: junction, rollback, deployment, release-id, filesystem, windows
    """

    kind = StepKind.CONFIG
    slug = "swap.junction"

    def __init__(self, *, previous_release_id: str | None = None, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self.previous_release_id = (
            safe_argument(previous_release_id) if previous_release_id else None
        )
        self._swapped = False

    def previous_path(self, ctx: StepContext) -> str:
        """
        The release a rollback would point back at, or "" on a first deployment.

        TAGS: junction, rollback, release-id, path
        """
        if not self.previous_release_id:
            return ""
        return f"{ctx.releases_root}\\{self.previous_release_id}"

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Point current at the new release"

    @property
    def description(self) -> str:
        """
        What the cutover does and what undoes it.

        TAGS: step, presentation, junction, rollback
        """
        if self.previous_release_id:
            return (
                "Replaces the current junction so the site serves the new release. Rolling back "
                f"points it at release {self.previous_release_id} again."
            )
        return (
            "Creates the current junction for the first time. Rolling back removes it, leaving "
            "the deploy root as it was."
        )

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The junction creation, and the read-back that proves where it points.

        TAGS: command-preview, junction, approval
        """
        return (
            f'New-Item -ItemType Junction -Path "{ctx.current_path}" '
            f'-Target "{ctx.release_path}" -Force',
            f'(Get-Item -Path "{ctx.current_path}").Target',
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Repoint the junction at this release.

        TAGS: junction, execution, deployment
        """
        started = self._started()
        if not path_exists(ctx, ctx.release_path):
            return self._failed(
                started,
                f"{ctx.release_path} is not on the server, so pointing the site at it would take "
                "the site down rather than deploy it.",
            )
        result = ctx.run(self.commands_preview(ctx)[0])
        if result.failed:
            return self._failed(started, f"Could not point {ctx.current_path} at the release",
                                result)
        self._swapped = True
        ctx.say(f"{ctx.current_path} now serves release {ctx.release_id}")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Point the junction back at the previous release, or remove it when there was none.

        Removal goes through `[System.IO.Directory]::Delete`, not `Remove-Item`, and that is not
        stylistic. `Remove-Item` follows a directory junction: with `-Recurse` it walks into the
        target and deletes the release the junction pointed at, and without it the call fails on a
        target that is not empty. The .NET call deletes the reparse point itself and never touches
        what it pointed at, which is the only behaviour acceptable when the thing on the other end
        is a release somebody may still need.

        TAGS: rollback, junction, windows, powershell-quirk, filesystem
        """
        started = self._started()
        if not self._swapped:
            return self._skipped(started, "the cutover did not happen, so there is nothing to undo")
        previous = self.previous_path(ctx)
        if previous:
            command = (
                f'New-Item -ItemType Junction -Path "{ctx.current_path}" '
                f'-Target "{previous}" -Force'
            )
        else:
            command = f'[System.IO.Directory]::Delete("{ctx.current_path}")'
        result = ctx.run(command)
        if result.failed:
            return self._failed(started, f"Could not restore {ctx.current_path}", result)
        self._swapped = False
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Read the junction back and confirm which release it resolves to.

        Checking that the junction merely exists would pass while it still pointed at the previous
        release, which is the one failure this step can have.

        TAGS: verification, junction, release-id
        """
        started = self._started()
        expected = ctx.release_path if self._swapped else self.previous_path(ctx)
        if not expected:
            if path_exists(ctx, ctx.current_path):
                return self._failed(started, f"{ctx.current_path} still exists after rollback")
            return self._succeeded(started)
        result = ctx.run(self.commands_preview(ctx)[1])
        if result.failed:
            return self._failed(started, f"Could not read the target of {ctx.current_path}",
                                result)
        target = result.stdout.strip().splitlines()[-1].strip() if result.stdout.strip() else ""
        if target.rstrip("\\").lower() != expected.rstrip("\\").lower():
            return self._failed(
                started, f"{ctx.current_path} points at {target or '(nothing)'}, not {expected}"
            )
        return self._succeeded(started, result)


class RecycleAppPoolStep(Step):
    """
    Recycle this deployment's own application pool so the new release is what starts.

    HttpPlatformHandler launches the Node process on the first request into the pool, so a recycle
    is how the old process is retired and the new release is picked up. It is scoped to one pool,
    which is exactly why the machine-wide alternatives are banned: `iisreset` and a W3SVC restart
    would achieve the same thing for this site and interrupt eight others on the way.

    A pool shared with another site is a different question, and the step says so — `shared=True`
    raises the risk and attaches the gate, because the interruption then reaches sites nobody in
    the room is deploying.

    TAGS: app-pool, service, iis, appcmd, gate, site-local
    """

    kind = StepKind.SERVICE
    reversible = False
    slug = "swap.recycle"

    def __init__(self, *, shared: bool = False, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self.shared = shared
        if shared:
            self.risk = RiskLevel.SERVER_GLOBAL
            self.requires_gate = GateId.SHARED_APP_POOL_CHANGE

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Recycle the application pool"

    @property
    def description(self) -> str:
        """
        Who the recycle interrupts.

        TAGS: step, presentation, app-pool
        """
        if self.shared:
            return (
                "Other sites run in this pool. Recycling it drops their in-flight requests as "
                "well as this site's."
            )
        return (
            "Retires the worker running the previous release. Only this pool is affected; no "
            "other site on this server notices."
        )

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The recycle, and the state probe that confirms the pool came back.

        TAGS: command-preview, app-pool, approval
        """
        name = safe_argument(ctx.spec.app_pool_name)
        return (
            f'{APPCMD} recycle apppool /apppool.name:"{name}"',
            f'{APPCMD} list apppool /apppool.name:"{name}"',
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Recycle the pool.

        TAGS: app-pool, service, execution
        """
        started = self._started()
        name = safe_argument(ctx.spec.app_pool_name)
        result = ctx.run(self.commands_preview(ctx)[0])
        if result.failed:
            return self._failed(started, f"Could not recycle application pool {name!r}", result)
        ctx.say(f"Application pool {name!r} recycled")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Nothing to undo: a recycle is a moment, not a state.

        The worker process that was replaced no longer exists and cannot be brought back. What a
        rollback actually needs is for the junction to point at the previous release and for the
        pool to be recycled again — and that second recycle belongs to the swap step's undo, not
        to a pretend reversal here.

        TAGS: rollback, app-pool, service
        """
        del ctx
        return self._skipped(
            self._started(),
            "a recycle cannot be undone: the previous worker process is gone. Rolling back the "
            "release is what returns the site to its earlier behaviour",
        )

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm the pool is running after the recycle.

        A pool that fails to come back reports Stopped, which is a far more useful answer than a
        recycle command that exited zero.

        TAGS: verification, app-pool, run-state
        """
        started = self._started()
        name = safe_argument(ctx.spec.app_pool_name)
        result = ctx.run(self.commands_preview(ctx)[1])
        if result.failed:
            return self._failed(started, f"Could not read the state of pool {name!r}", result)
        match = _POOL_STATE_RE.search(result.stdout)
        state = match.group("state") if match else ""
        if state.lower() == "started":
            return self._succeeded(started, result)
        return self._failed(started, f"application pool {name!r} reports {state or 'unknown'!r}")


class WarmUpStep(Step):
    """
    Ask the site for a page until it answers, so the deployment is not declared done on faith.

    Any status below 500 counts as warm. The question this step asks is "did HttpPlatformHandler
    start our process, and did that process answer?" — a 404 answers it just as well as a 200,
    because a 404 came from the application. A 502 or a timeout is the failure worth reporting: it
    means the handler could not start the process at all, which is what a bad interpreter path, a
    missing `server.js`, or a port collision looks like from outside.

    TAGS: health, verification, httpplatform, retry, deployment
    """

    kind = StepKind.HEALTH_CHECK
    slug = "swap.warm"

    def __init__(
        self,
        url: str,
        *,
        attempts: int = 10,
        interval_s: float = 3.0,
        request_timeout_s: float = 15.0,
        step_id: str = "",
    ) -> None:
        super().__init__(step_id=step_id)
        self.url = safe_argument(url)
        self.attempts = max(1, attempts)
        self.interval_s = interval_s
        self.request_timeout_s = request_timeout_s

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return f"Warm up {self.url} and wait for it to answer"

    @property
    def _request(self) -> str:
        """
        The one command this step issues, repeatedly.

        TAGS: health, command, powershell
        """
        return (
            f'(Invoke-WebRequest -Uri "{self.url}" -UseBasicParsing '
            f"-TimeoutSec {self.request_timeout_s:.0f}).StatusCode"
        )

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The request, annotated with how many times it may be repeated.

        TAGS: command-preview, health, approval
        """
        del ctx
        return (
            self._request,
            f"# repeated up to {self.attempts} times, {self.interval_s:.0f}s apart",
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Poll the site until it answers or the budget runs out.

        TAGS: health, retry, execution, verification
        """
        started = self._started()
        last = ""
        for attempt in range(1, self.attempts + 1):
            result = ctx.run(self._request, timeout=self.request_timeout_s + 30.0)
            status = _status_code(result.stdout) if result.ok else 0
            if status and status < 500:
                ctx.say(f"{self.url} answered {status} on attempt {attempt}")
                return self._succeeded(started, result)
            last = (result.stderr or result.stdout).strip() or f"status {status or 'none'}"
            if attempt < self.attempts:
                ctx.say(f"{self.url} not ready yet ({last}); retrying in {self.interval_s:.0f}s")
                ctx.pause(self.interval_s)
        return self._failed(
            started,
            f"{self.url} did not answer below 500 after {self.attempts} attempts. The last "
            f"result was: {last}",
        )

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Nothing to undo: this step only made requests and changed nothing.

        TAGS: rollback, health, side-effect-free
        """
        del ctx
        return self._skipped(
            self._started(), "this step only issued HTTP requests; nothing was changed"
        )

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Ask once more, without the retry budget.

        TAGS: verification, health
        """
        started = self._started()
        result = ctx.run(self._request, timeout=self.request_timeout_s + 30.0)
        status = _status_code(result.stdout) if result.ok else 0
        if status and status < 500:
            return self._succeeded(started, result)
        return self._failed(started, f"{self.url} answered {status or 'nothing'}", result)


class PruneReleasesStep(Step):
    """
    Delete old release directories, never the live one and never the one a rollback needs.

    Retention exists to reclaim disk. It is not a cleanup pass over anything that looks unwanted:
    a directory whose name does not parse as a release id was put there by somebody else and is
    left alone, and the two most recent releases are protected regardless of the retention count.

    TAGS: retention, rollback, filesystem, release-id, safety
    """

    kind = StepKind.RETENTION
    reversible = False
    slug = "swap.prune"

    def __init__(
        self,
        *,
        retain: int | None = None,
        protected: tuple[str, ...] = (),
        step_id: str = "",
    ) -> None:
        super().__init__(step_id=step_id)
        self.retain = retain
        self.protected = tuple(safe_argument(entry) for entry in protected)
        self._removed: tuple[str, ...] = ()

    def keep_count(self, ctx: StepContext) -> int:
        """
        How many releases to keep, from the request unless this step was given its own number.

        TAGS: retention, deployment-spec
        """
        return max(1, ctx.spec.releases_to_retain if self.retain is None else self.retain)

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Remove releases beyond the retention limit"

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The listing, and a note about what may follow it.

        The directories that will be deleted are not knowable until the server has been asked, so
        the preview states the rule rather than inventing a list.

        TAGS: command-preview, retention, approval
        """
        return (
            self._listing_command(ctx),
            f"# then Remove-Item -Recurse -Force on releases beyond the newest "
            f"{self.keep_count(ctx)}, never the live release or the one before it",
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        List the releases on disk and delete the ones outside the retention window.

        TAGS: retention, execution, filesystem
        """
        started = self._started()
        result = ctx.run(self._listing_command(ctx))
        if result.failed:
            return self._failed(started, f"Could not list {ctx.releases_root}", result)

        prunable = self._select(result.stdout, ctx)
        if not prunable:
            return self._skipped(started, "no release is outside the retention window")

        commands = [
            f'Remove-Item -Path "{ctx.releases_root}\\{name}" -Recurse -Force'
            for name in prunable
        ]
        removal = ctx.run("\n".join(commands))
        if removal.failed:
            return self._failed(started, "Could not remove an old release", removal)
        self._removed = prunable
        ctx.say(f"Removed {len(prunable)} old release(s): {', '.join(prunable)}")
        return self._succeeded(started, removal)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Nothing to undo, and it is important that this says so rather than trying.

        A deleted release cannot be reconstructed from the server. It is recovered by deploying
        the same build again, which the operator does from the machine that still has it. Anything
        here that claimed to restore one would be lying to the journal.

        TAGS: rollback, retention, filesystem
        """
        del ctx
        removed = ", ".join(self._removed) or "nothing"
        return self._skipped(
            self._started(),
            f"deleted releases cannot be restored from here ({removed}); redeploy the build to "
            "put one back",
        )

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm the pruned releases are gone and the live one is still there.

        TAGS: verification, retention, filesystem
        """
        started = self._started()
        if not path_exists(ctx, ctx.release_path):
            return self._failed(started, f"{ctx.release_path} was removed; it is the live release")
        still_there = [
            name
            for name in self._removed
            if path_exists(ctx, f"{ctx.releases_root}\\{name}")
        ]
        if still_there:
            return self._failed(started, "these releases were not removed: " + ", ".join(
                still_there))
        return self._succeeded(started)

    def _listing_command(self, ctx: StepContext) -> str:
        """
        The command that lists release directories as full paths, one per line.

        TAGS: retention, filesystem, powershell
        """
        return (
            f'Get-ChildItem -Path "{ctx.releases_root}" -Directory '
            "| Select-Object -ExpandProperty FullName"
        )

    def _select(self, listing: str, ctx: StepContext) -> tuple[str, ...]:
        """
        Choose which release directories may be deleted, oldest first.

        Three protections apply and each one has cost somebody a bad evening somewhere: a name
        that does not parse as a release id is not ours to delete, the release being deployed is
        never a candidate, and neither is anything the caller named as the rollback target.

        TAGS: retention, rollback, release-id, safety, ordering
        """
        names = []
        for line in listing.splitlines():
            leaf = line.strip().rstrip("\\").rpartition("\\")[2]
            if leaf and parse_release_id(leaf) is not None:
                names.append(leaf)

        keep = {ctx.release_id, *self.protected}
        ordered = sorted(set(names), reverse=True)
        survivors = [name for name in ordered if name not in keep][: self.keep_count(ctx)]
        retained = keep | set(survivors)
        return tuple(sorted(name for name in ordered if name not in retained))


def _status_code(stdout: str) -> int:
    """
    Read an HTTP status code out of a command's output, or 0 when there is none.

    TAGS: health, parsing, verification
    """
    match = _STATUS_RE.search(stdout)
    return int(match.group("code")) if match else 0

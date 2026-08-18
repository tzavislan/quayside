"""
Getting one release onto the server: the destination layout, the upload, and the expansion.

The layout is the reason a rollback is cheap. Every release lands in its own dated directory under
`releases\\`, nothing is ever unpacked over the top of a running release, and the site is pointed
at a junction rather than at any of them — so switching versions is a pointer change and switching
back is the same change in reverse. State that has to outlive a single release lives in `shared\\`
and is never touched by a deployment.

Two mechanics here are settled and should not be revisited. The payload crosses the wire as a
single archive and is expanded with **`tar.exe -xf`**, not `Expand-Archive`, because the
difference is large enough to notice on every deploy. And the upload is verified by hashing the
file on the far side and comparing it with the digest computed locally, because a truncated
transfer produces a release directory that looks complete and a site that fails to start with an
error naming a file nobody edited.

TAGS: transfer, artifact, tar, retention, junction, sha256, verification
LINKS:
- src/quayside/core/planner/steps/base.py — the Step contract and the pinned tar path
- src/quayside/core/models/project.py — ReleaseArtifact, whose SHA-256 this compares against
- src/quayside/core/planner/steps/swap.py — the cutover that makes an expanded release live
- src/quayside/core/transport/base.py — put_file, and why it refuses to create parent directories
"""

from __future__ import annotations

from quayside.core.models import STANDALONE_ENTRY_POINT, StepKind, StepResult
from quayside.core.planner.steps.base import (
    DEFAULT_TAR_PATH,
    STAGING_ROOT,
    Step,
    StepContext,
    path_exists,
    safe_argument,
)

__all__ = [
    "ExtractReleaseStep",
    "PrepareDeployRootStep",
    "UploadReleaseArchiveStep",
]


class PrepareDeployRootStep(Step):
    """
    Create the deployment layout: the root, `releases\\`, `shared\\`, and `logs\\`.

    Safe to re-run. Every directory is created with `-Force`, so a second deployment onto the same
    root does nothing and a retry after a partial apply picks up where it left off.

    TAGS: filesystem, deployment, retention, ordering
    """

    kind = StepKind.TRANSFER
    slug = "transfer.layout"

    def __init__(self, *, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self._created_root = False

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Create the deployment directories"

    @property
    def description(self) -> str:
        """
        The layout being created, since the shape is what makes rollback a pointer change.

        TAGS: step, presentation, retention
        """
        return (
            "Creates the deploy root with releases\\ for versioned payloads, shared\\ for state "
            "that outlives a release, and logs\\ for the HttpPlatformHandler stdout log."
        )

    def _directories(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The four directories this step is responsible for, in creation order.

        TAGS: filesystem, deployment, ordering
        """
        return (ctx.deploy_root, ctx.releases_root, ctx.shared_path, ctx.logs_path)

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        One `New-Item` per directory.

        TAGS: command-preview, filesystem, approval
        """
        return tuple(
            f'New-Item -ItemType Directory -Force -Path "{path}"'
            for path in self._directories(ctx)
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Create every directory the layout needs.

        TAGS: filesystem, execution, deployment
        """
        started = self._started()
        self._created_root = not path_exists(ctx, ctx.deploy_root)
        result = ctx.run("\n".join(self.commands_preview(ctx)))
        if result.failed:
            return self._failed(started, "Could not create the deployment directories", result)
        ctx.say(f"Deployment layout ready under {ctx.deploy_root}")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Remove the deploy root, but only when this run is what brought it into existence.

        A root that was already there belongs to earlier releases. `shared\\` in particular holds
        uploads and state that no deployment created and none may delete, so unwinding a failed
        first attempt must never turn into deleting a previous deployment's data.

        TAGS: rollback, filesystem, retention, safety
        """
        started = self._started()
        if not self._created_root:
            return self._skipped(
                started,
                f"{ctx.deploy_root} existed before this run and holds earlier releases and "
                "shared state, so it is left alone",
            )
        if not path_exists(ctx, ctx.deploy_root):
            return self._skipped(started, f"{ctx.deploy_root} is already gone")
        result = ctx.run(f'Remove-Item -Path "{ctx.deploy_root}" -Recurse -Force')
        if result.failed:
            return self._failed(started, f"Could not remove {ctx.deploy_root}", result)
        self._created_root = False
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm every directory in the layout exists.

        TAGS: verification, filesystem
        """
        started = self._started()
        missing = [path for path in self._directories(ctx) if not path_exists(ctx, path)]
        if missing:
            return self._failed(started, "These directories are missing: " + ", ".join(missing))
        return self._succeeded(started)


class UploadReleaseArchiveStep(Step):
    """
    Push the packaged release to the server and prove the bytes arrived intact.

    The digest check is not ceremony. A transfer that stops early leaves a file that expands into
    a release directory missing whatever came after the truncation point, and the symptom is a
    site that fails to start referencing a module nobody changed. Comparing the far-side hash
    against the one computed when the archive was built turns that into a failure at the step that
    caused it.

    TAGS: transfer, artifact, sha256, verification, digest
    """

    kind = StepKind.TRANSFER
    slug = "transfer.upload"

    def __init__(self, *, staging_root: str = STAGING_ROOT, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self.staging_root = safe_argument(staging_root)

    def remote_archive(self, ctx: StepContext) -> str:
        """
        Where this release's archive lands before it is expanded.

        TAGS: transfer, artifact, path
        """
        return f"{self.staging_root}\\{safe_argument(ctx.release_id)}.tar"

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Upload the release archive"

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The staging directory, the upload, and the hash comparison that follows it.

        TAGS: command-preview, transfer, sha256, approval
        """
        source = "the packaged release" if ctx.artifact is None else str(ctx.artifact.path)
        return (
            f'New-Item -ItemType Directory -Force -Path "{self.staging_root}"',
            f"(upload) {source} -> {self.remote_archive(ctx)}",
            f'(Get-FileHash -Path "{self.remote_archive(ctx)}" -Algorithm SHA256).Hash',
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Create the staging directory and transfer the archive into it.

        TAGS: transfer, artifact, execution
        """
        started = self._started()
        if ctx.artifact is None:
            return self._failed(
                started, "No release artifact was supplied; there is nothing to upload."
            )
        if not ctx.artifact.path.is_file():
            return self._failed(started, f"The archive {ctx.artifact.path} is not on this machine")

        prepare = ctx.run(f'New-Item -ItemType Directory -Force -Path "{self.staging_root}"')
        if prepare.failed:
            return self._failed(started, "Could not create the staging directory", prepare)

        remote = self.remote_archive(ctx)
        ctx.say(f"Uploading {ctx.artifact.size_mb:.1f} MB to {remote}")

        def report(done: int, total: int) -> None:
            if total and done >= total:
                ctx.say(f"Upload complete: {remote}")

        ctx.channel.put_file(ctx.artifact.path, remote, on_progress=report)
        return self._succeeded(started)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Delete the uploaded archive.

        It is a staging copy of something that still exists on the operator's machine, so removing
        it loses nothing and leaves no half-gigabyte file behind on a server we are a guest on.

        TAGS: rollback, transfer, filesystem
        """
        started = self._started()
        remote = self.remote_archive(ctx)
        if not path_exists(ctx, remote):
            return self._skipped(started, f"{remote} is already gone")
        result = ctx.run(f'Remove-Item -Path "{remote}" -Force')
        if result.failed:
            return self._failed(started, f"Could not remove {remote}", result)
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Compare the server's SHA-256 of the uploaded file against the artifact's own.

        TAGS: verification, sha256, transfer, artifact
        """
        started = self._started()
        remote = self.remote_archive(ctx)
        if ctx.artifact is None:
            return self._failed(started, "No release artifact to compare the upload against")
        result = ctx.run(f'(Get-FileHash -Path "{remote}" -Algorithm SHA256).Hash')
        if result.failed:
            return self._failed(started, f"Could not hash {remote} on the server", result)
        reported = result.stdout.strip().splitlines()[-1].strip() if result.stdout.strip() else ""
        if not ctx.artifact.matches_digest(reported):
            return self._failed(
                started,
                f"{remote} hashes to {reported[:12] or '(nothing)'} but the archive built here "
                f"hashes to {ctx.artifact.short_digest}. The transfer did not arrive intact.",
            )
        return self._succeeded(started, result)


class ExtractReleaseStep(Step):
    """
    Expand the uploaded archive into this release's own directory.

    `tar.exe -xf` rather than `Expand-Archive`, and into `releases\\<id>` rather than over the top
    of anything: the release being replaced is still serving traffic while this runs, and the
    cutover that makes the new one live is a separate step.

    TAGS: tar, artifact, retention, ordering
    """

    kind = StepKind.UNPACK
    slug = "transfer.extract"

    def __init__(
        self,
        *,
        staging_root: str = STAGING_ROOT,
        tar_path: str = DEFAULT_TAR_PATH,
        step_id: str = "",
    ) -> None:
        super().__init__(step_id=step_id)
        self.staging_root = safe_argument(staging_root)
        self.tar_path = tar_path

    def remote_archive(self, ctx: StepContext) -> str:
        """
        The archive this step expands, as `UploadReleaseArchiveStep` named it.

        TAGS: transfer, artifact, path
        """
        return f"{self.staging_root}\\{safe_argument(ctx.release_id)}.tar"

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Expand the release into its own directory"

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The release directory, and the extraction into it.

        TAGS: command-preview, tar, approval
        """
        return (
            f'New-Item -ItemType Directory -Force -Path "{ctx.release_path}"',
            f'{self.tar_path} -xf "{self.remote_archive(ctx)}" -C "{ctx.release_path}"',
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Create the release directory and expand the archive into it.

        TAGS: tar, artifact, execution
        """
        started = self._started()
        result = ctx.run("\n".join(self.commands_preview(ctx)))
        if result.failed:
            return self._failed(started, "Could not expand the release archive", result)
        ctx.say(f"Release {ctx.release_id} expanded into {ctx.release_path}")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Delete this release's directory.

        Safe because the site is not pointed at it: the junction swap is a later step, and if it
        already ran its own rollback has already pointed `current` back at the previous release.

        TAGS: rollback, filesystem, retention, ordering
        """
        started = self._started()
        if not path_exists(ctx, ctx.release_path):
            return self._skipped(started, f"{ctx.release_path} is already gone")
        result = ctx.run(f'Remove-Item -Path "{ctx.release_path}" -Recurse -Force')
        if result.failed:
            return self._failed(started, f"Could not remove {ctx.release_path}", result)
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm the standalone entry point is where the site will expect it.

        The directory existing is not enough — an archive that expanded into a nested folder
        produces a release that looks present and a site that starts nothing.

        TAGS: verification, standalone, nextjs, filesystem
        """
        started = self._started()
        entry = f"{ctx.release_path}\\{STANDALONE_ENTRY_POINT}"
        if path_exists(ctx, entry):
            return self._succeeded(started)
        return self._failed(
            started,
            f"{entry} is not present. The archive expanded, but not into the shape a Next.js "
            "standalone build produces.",
        )

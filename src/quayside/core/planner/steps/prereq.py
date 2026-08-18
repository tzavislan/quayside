"""
The two things a server may be missing before it can host anything: the IIS module, and Node.

These are the only steps in a deployment that install software, and they are opposites in blast
radius. Registering `httpPlatformHandler` rewrites `applicationHost.config` and recycles every
application pool on the machine — every site on the box drops its in-flight requests, including
the eight that belong to somebody else. Installing Node does nothing of the sort: it unpacks a
runtime into a directory this tool owns and pins its absolute path into one site's `web.config`,
so every other Node service on the server keeps using whatever interpreter it already pointed at.
That difference is why the first step is `SERVER_GLOBAL` behind a maintenance-window gate and the
second is `SITE_LOCAL` behind a gate that only says what it is about to add.

Both steps are skip-first. A server that already has the module, or already has this exact Node
version, is left alone — re-running an MSI on a production box to reach a state it is already in
is a risk taken for nothing.

TAGS: install, runtime, httpplatform, node, msi, gate, server-global, skip-conditions
LINKS:
- src/quayside/core/planner/steps/base.py — the Step contract and the pinned tool paths
- src/quayside/core/models/plan.py — GateId, whose wording states what each gate costs
- src/quayside/core/safety/gates.py — the typed confirmation these gates require
- docs/server-prep.md — what an operator can install ahead of time to avoid the module gate
- docs/hosting-httpplatform.md — why HttpPlatformHandler rather than iisnode or ARR
"""

from __future__ import annotations

from pathlib import Path

from quayside.core.models import GateId, RiskLevel, StepKind, StepResult
from quayside.core.planner.steps.base import (
    APPCMD,
    DEFAULT_MSIEXEC_PATH,
    DEFAULT_TAR_PATH,
    NODE_INSTALL_ROOT,
    STAGING_ROOT,
    Step,
    StepContext,
    path_exists,
    safe_argument,
)

__all__ = [
    "HTTP_PLATFORM_MODULE",
    "EnsureHttpPlatformHandlerStep",
    "EnsureNodeRuntimeStep",
]

# The module name exactly as IIS registers it and as `appcmd list module` prints it.
HTTP_PLATFORM_MODULE = "httpPlatformHandler"


class EnsureHttpPlatformHandlerStep(Step):
    """
    Register the HttpPlatformHandler native module, if the server does not already have it.

    This is the most consequential thing quayside can do to a machine. The MSI writes a module
    registration into `applicationHost.config`, and IIS responds by recycling every application
    pool on the server — so every site the box hosts drops whatever it was serving. The step is
    therefore `SERVER_GLOBAL`, gated on `MAINTENANCE_WINDOW_MODULE_INSTALL`, and skipped outright
    whenever the module is already present, which on a prepared server it will be.

    TAGS: install, httpplatform, msi, server-global, gate, global-module
    """

    kind = StepKind.MODULE_INSTALL
    risk = RiskLevel.SERVER_GLOBAL
    requires_gate = GateId.MAINTENANCE_WINDOW_MODULE_INSTALL
    reversible = False
    slug = "prereq.module.httpplatformhandler"

    def __init__(
        self,
        package: Path,
        *,
        module_name: str = HTTP_PLATFORM_MODULE,
        staging_root: str = STAGING_ROOT,
        msiexec_path: str = DEFAULT_MSIEXEC_PATH,
        step_id: str = "",
    ) -> None:
        super().__init__(step_id=step_id)
        self.package = Path(package)
        self.module_name = safe_argument(module_name)
        self.staging_root = safe_argument(staging_root)
        self.msiexec_path = msiexec_path
        self.remote_package = f"{self.staging_root}\\{self.package.name}"

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return f"Install the {self.module_name} IIS module (server-wide)"

    @property
    def description(self) -> str:
        """
        What the operator is agreeing to when they clear the gate.

        TAGS: step, presentation, server-global
        """
        return (
            "Registers a native module in applicationHost.config. IIS recycles every application "
            "pool on this server when it does, so every site hosted here drops its in-flight "
            "requests. Skipped when the module is already registered."
        )

    def _probe(self) -> str:
        """
        The command that answers whether the module is registered.

        TAGS: appcmd, global-module, detection
        """
        return f'{APPCMD} list module /module.name:"{self.module_name}"'

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The probe, the upload destination, and the silent install.

        TAGS: command-preview, msi, approval
        """
        del ctx
        return (
            self._probe(),
            f'New-Item -ItemType Directory -Force -Path "{self.staging_root}"',
            f"(upload) {self.package} -> {self.remote_package}",
            f'{self.msiexec_path} /i "{self.remote_package}" /quiet /norestart',
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Install the module, unless it is already registered.

        TAGS: install, msi, execution, skip-conditions
        """
        started = self._started()
        if self._is_registered(ctx):
            return self._skipped(started, f"{self.module_name} is already registered")

        if not self.package.is_file():
            return self._failed(
                started,
                f"The installer {self.package} was not found on this machine. Download the "
                "HttpPlatformHandler package before planning a deployment that needs it.",
            )

        ctx.say(f"Uploading {self.package.name} to {self.remote_package}")
        prepare = ctx.run(f'New-Item -ItemType Directory -Force -Path "{self.staging_root}"')
        if prepare.failed:
            return self._failed(started, "Could not create the staging directory", prepare)
        ctx.channel.put_file(self.package, self.remote_package)

        ctx.say(f"Installing {self.module_name}; every application pool on this server recycles")
        result = ctx.run(f'{self.msiexec_path} /i "{self.remote_package}" /quiet /norestart')
        if result.failed:
            return self._failed(started, f"The {self.module_name} installer failed", result)
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Nothing to undo, deliberately: an installed IIS module is left installed.

        Uninstalling it would recycle every application pool on the machine a second time, and by
        then another site may already be relying on the handler — the module is server-wide, so
        anyone can start using it the moment it exists. Leaving a native module registered on a
        server costs nothing; removing one during a failed deployment can take out a stranger's
        site to tidy up after ours.

        TAGS: rollback, server-global, global-module, safety
        """
        del ctx
        started = self._started()
        return self._skipped(
            started,
            f"{self.module_name} stays registered: removing a server-wide IIS module would "
            "recycle every application pool again, and other sites may already depend on it",
        )

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm the module is registered.

        TAGS: verification, global-module, appcmd
        """
        started = self._started()
        if self._is_registered(ctx):
            return self._succeeded(started)
        return self._failed(started, f"{self.module_name} is not registered on this server")

    def _is_registered(self, ctx: StepContext) -> bool:
        """
        Ask IIS whether the module exists, treating a failed probe as "not present".

        `appcmd list module` prints one MODULE line per match and nothing at all when there is no
        match, so an empty success is the negative answer rather than an error.

        TAGS: appcmd, global-module, detection
        """
        result = ctx.run(self._probe())
        if result.failed:
            return False
        return self.module_name.lower() in result.stdout.lower()


class EnsureNodeRuntimeStep(Step):
    """
    Unpack a Node runtime into a directory this tool owns, if that version is not already there.

    Side-by-side by construction. The interpreter ends up at an absolute path under
    `C:\\ProgramData\\quayside\\node`, that path is pinned into the site's own `web.config`, and
    nothing here touches `PATH`, the machine's Node installation, or an nvm symlink. `nvm use` is
    banned for exactly this reason: it swaps the global symlink for every service on the box,
    including ones started years ago by somebody who has since left.

    The gate is `NODE_RUNTIME_INSTALL` rather than the maintenance-window one, because this
    genuinely does not disturb anything already running — but adding software to someone else's
    server is still a decision they should be asked about rather than told about.

    TAGS: runtime, node, install, gate, symlink, site-local
    """

    kind = StepKind.RUNTIME_INSTALL
    risk = RiskLevel.SITE_LOCAL
    requires_gate = GateId.NODE_RUNTIME_INSTALL
    slug = "prereq.node"

    def __init__(
        self,
        version: str,
        archive: Path,
        *,
        install_root: str = NODE_INSTALL_ROOT,
        distribution: str | None = None,
        staging_root: str = STAGING_ROOT,
        tar_path: str = DEFAULT_TAR_PATH,
        step_id: str = "",
    ) -> None:
        super().__init__(step_id=step_id or f"prereq.node.{version}")
        self.version = safe_argument(version)
        self.archive = Path(archive)
        self.install_root = safe_argument(install_root)
        self.staging_root = safe_argument(staging_root)
        self.tar_path = tar_path
        # The official Windows archives expand into one top-level directory named after the
        # distribution; a repackaged flat archive is signalled by passing "".
        self.distribution = safe_argument(
            f"node-v{self.version}-win-x64" if distribution is None else distribution
        )
        self._installed_here = False

    @property
    def install_dir(self) -> str:
        """
        The directory this version unpacks into, one per version so upgrades never overwrite.

        TAGS: runtime, node, path, install
        """
        return f"{self.install_root}\\v{self.version}"

    @property
    def interpreter_path(self) -> str:
        """
        The absolute `node.exe` path that will be pinned into the site's `web.config`.

        TAGS: runtime, node, httpplatform, path
        """
        if not self.distribution:
            return f"{self.install_dir}\\node.exe"
        return f"{self.install_dir}\\{self.distribution}\\node.exe"

    @property
    def remote_archive(self) -> str:
        """
        Where the archive lands before it is expanded.

        TAGS: transfer, artifact, path
        """
        return f"{self.staging_root}\\node-v{self.version}.tar"

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return f"Install Node {self.version} side by side at {self.install_dir}"

    @property
    def description(self) -> str:
        """
        What the operator is agreeing to when they clear the gate.

        TAGS: step, presentation, node
        """
        return (
            "Unpacks a Node runtime into a directory quayside owns and pins its absolute path in "
            "this site's web.config. PATH, the machine's own Node, and any nvm symlink are left "
            "untouched, so every other service on this server keeps the runtime it already uses."
        )

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The existence probe, the two directories, the upload, and the extraction.

        TAGS: command-preview, node, tar, approval
        """
        del ctx
        return (
            f'Test-Path "{self.interpreter_path}"',
            f'New-Item -ItemType Directory -Force -Path "{self.install_dir}"',
            f'New-Item -ItemType Directory -Force -Path "{self.staging_root}"',
            f"(upload) {self.archive} -> {self.remote_archive}",
            f'{self.tar_path} -xf "{self.remote_archive}" -C "{self.install_dir}"',
            f'Remove-Item -Path "{self.remote_archive}" -Force',
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Unpack the runtime, unless this version is already installed.

        TAGS: runtime, node, install, tar, execution, skip-conditions
        """
        started = self._started()
        if path_exists(ctx, self.interpreter_path):
            return self._skipped(started, f"Node {self.version} is already installed here")

        if not self.archive.is_file():
            return self._failed(
                started,
                f"The Node archive {self.archive} was not found on this machine.",
            )

        prepare = ctx.run(
            "\n".join(
                [
                    f'New-Item -ItemType Directory -Force -Path "{self.install_dir}"',
                    f'New-Item -ItemType Directory -Force -Path "{self.staging_root}"',
                ]
            )
        )
        if prepare.failed:
            return self._failed(started, "Could not create the runtime directories", prepare)

        ctx.say(f"Uploading Node {self.version} to {self.remote_archive}")
        ctx.channel.put_file(self.archive, self.remote_archive)

        result = ctx.run(
            "\n".join(
                [
                    f'{self.tar_path} -xf "{self.remote_archive}" -C "{self.install_dir}"',
                    f'Remove-Item -Path "{self.remote_archive}" -Force',
                ]
            )
        )
        if result.failed:
            return self._failed(started, "Could not expand the Node archive", result)

        if not path_exists(ctx, self.interpreter_path):
            return self._failed(
                started,
                f"The archive expanded but {self.interpreter_path} is not there. The distribution "
                f"directory inside the archive is probably not {self.distribution!r}.",
            )
        self._installed_here = True
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Remove the runtime directory, but only when this run is the one that created it.

        The guard is the whole point. Runtime directories are shared between deployments by
        design — two sites on the same Node version point at the same `node.exe` — so deleting one
        because *this* deployment failed would stop a site that has been running for months. When
        the step skipped because the runtime was already present, its undo is nothing.

        TAGS: rollback, runtime, node, safety, retention
        """
        started = self._started()
        if not self._installed_here:
            return self._skipped(
                started,
                f"Node {self.version} was already installed before this run; another deployment "
                "may be using it, so it is left in place",
            )
        if not path_exists(ctx, self.install_dir):
            return self._skipped(started, f"{self.install_dir} is already gone")
        result = ctx.run(f'Remove-Item -Path "{self.install_dir}" -Recurse -Force')
        if result.failed:
            return self._failed(started, f"Could not remove {self.install_dir}", result)
        self._installed_here = False
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm the pinned interpreter is on disk.

        TAGS: verification, node, runtime, filesystem
        """
        started = self._started()
        if path_exists(ctx, self.interpreter_path):
            return self._succeeded(started)
        return self._failed(started, f"{self.interpreter_path} is not present on the server")

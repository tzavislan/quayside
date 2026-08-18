"""
The executable half of a plan: one class per action, each of which can run, undo, and check itself.

`core/models/plan.py` holds the inert description an operator reads and approves. This package
holds the things that actually touch a server, paired to those descriptions by step id. Keeping
the two apart is what lets a plan be serialised, hashed and rendered without importing a transport
— and it is why the UI can show a deployment without being able to perform one.

Import from this package rather than from its modules, so a step can move between families without
a repository-wide edit.

TAGS: step, plan-step, execution, rollback, verification, package, re-export
LINKS:
- src/quayside/core/planner/steps/base.py — the Step contract and the shared command helpers
- src/quayside/core/planner/steps/prereq.py — the IIS module and the Node runtime
- src/quayside/core/planner/steps/transfer.py — the layout, the upload, and the expansion
- src/quayside/core/planner/steps/iis.py — the backup, the pool, the site, bindings, web.config
- src/quayside/core/planner/steps/swap.py — the cutover, the recycle, the warm-up, the prune
- src/quayside/core/planner/steps/README.md — the order these run in and why it is that order
"""

from quayside.core.planner.steps.base import (
    APPCMD,
    CONFIG_LOCK_MARKERS,
    DEFAULT_MSIEXEC_PATH,
    DEFAULT_TAR_PATH,
    IIS_BACKUP_ROOT,
    NODE_INSTALL_ROOT,
    STAGING_ROOT,
    Step,
    StepContext,
    commit_delay_batch,
    digest_output,
    looks_like_config_lock,
    path_exists,
    run_iis_batch,
    safe_argument,
    windows_path,
)
from quayside.core.planner.steps.iis import (
    BackupServerConfigStep,
    ConfigureBindingsStep,
    CreateAppPoolStep,
    CreateSiteStep,
    StartSiteStep,
    WriteWebConfigStep,
    binding_specification,
    safe_address,
    site_bindings,
    site_state,
)
from quayside.core.planner.steps.prereq import (
    HTTP_PLATFORM_MODULE,
    EnsureHttpPlatformHandlerStep,
    EnsureNodeRuntimeStep,
)
from quayside.core.planner.steps.swap import (
    PruneReleasesStep,
    RecycleAppPoolStep,
    SwapCurrentJunctionStep,
    WarmUpStep,
)
from quayside.core.planner.steps.transfer import (
    ExtractReleaseStep,
    PrepareDeployRootStep,
    UploadReleaseArchiveStep,
)

__all__ = [
    # the contract and its helpers
    "APPCMD",
    "CONFIG_LOCK_MARKERS",
    "DEFAULT_MSIEXEC_PATH",
    "DEFAULT_TAR_PATH",
    "HTTP_PLATFORM_MODULE",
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
    "safe_address",
    "safe_argument",
    "windows_path",
    # prerequisites
    "EnsureHttpPlatformHandlerStep",
    "EnsureNodeRuntimeStep",
    # getting the release there
    "ExtractReleaseStep",
    "PrepareDeployRootStep",
    "UploadReleaseArchiveStep",
    # IIS objects
    "BackupServerConfigStep",
    "ConfigureBindingsStep",
    "CreateAppPoolStep",
    "CreateSiteStep",
    "StartSiteStep",
    "WriteWebConfigStep",
    "binding_specification",
    "site_bindings",
    "site_state",
    # cutover and afterwards
    "PruneReleasesStep",
    "RecycleAppPoolStep",
    "SwapCurrentJunctionStep",
    "WarmUpStep",
]

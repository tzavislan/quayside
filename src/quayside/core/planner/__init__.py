"""
The planner: a request and a snapshot in, an ordered and reversible plan out.

Today this package is the step layer — the executable actions a plan is made of, each able to run
itself, undo itself and check itself. The plan-building side is described in the package README
and its modules land beside `steps/` as they are written; a name asked for before its module
exists raises `AttributeError` saying which module owes it, which is a readable answer rather than
an import traceback from three frames down.

Nothing in this package performs I/O while a plan is being *built*. That rule is carried by the
type system: a `StepContext` with no transport is exactly a planning context, and a step that
reached for a channel while describing itself gets a `PlanError` naming the rule it broke rather
than a connection nobody asked for.

TAGS: planning, plan, step, package, re-export, deployment-engine
LINKS:
- src/quayside/core/planner/steps/__init__.py — the step surface re-exported here
- src/quayside/core/planner/README.md — the package map and the canonical step order
- src/quayside/core/models/plan.py — DeploymentPlan and PlanStep, the inert descriptions
- CODING_RULES.md — the plan/apply separation this package is the planning half of
"""

from __future__ import annotations

import importlib
from typing import Any

from quayside.core.planner.steps import (
    APPCMD,
    DEFAULT_MSIEXEC_PATH,
    DEFAULT_TAR_PATH,
    HTTP_PLATFORM_MODULE,
    IIS_BACKUP_ROOT,
    NODE_INSTALL_ROOT,
    STAGING_ROOT,
    BackupServerConfigStep,
    ConfigureBindingsStep,
    CreateAppPoolStep,
    CreateSiteStep,
    EnsureHttpPlatformHandlerStep,
    EnsureNodeRuntimeStep,
    ExtractReleaseStep,
    PrepareDeployRootStep,
    PruneReleasesStep,
    RecycleAppPoolStep,
    StartSiteStep,
    Step,
    StepContext,
    SwapCurrentJunctionStep,
    UploadReleaseArchiveStep,
    WarmUpStep,
    WriteWebConfigStep,
    commit_delay_batch,
    run_iis_batch,
    safe_argument,
    windows_path,
)

__all__ = [
    "APPCMD",
    "DEFAULT_MSIEXEC_PATH",
    "DEFAULT_TAR_PATH",
    "HTTP_PLATFORM_MODULE",
    "IIS_BACKUP_ROOT",
    "NODE_INSTALL_ROOT",
    "STAGING_ROOT",
    "BackupServerConfigStep",
    "ConfigureBindingsStep",
    "CreateAppPoolStep",
    "CreateSiteStep",
    "EnsureHttpPlatformHandlerStep",
    "EnsureNodeRuntimeStep",
    "ExtractReleaseStep",
    "PrepareDeployRootStep",
    "PruneReleasesStep",
    "RecycleAppPoolStep",
    "StartSiteStep",
    "Step",
    "StepContext",
    "SwapCurrentJunctionStep",
    "UploadReleaseArchiveStep",
    "WarmUpStep",
    "WriteWebConfigStep",
    "build_plan",
    "commit_delay_batch",
    "run_iis_batch",
    "safe_argument",
    "windows_path",
]

# Public name -> the module that must define it. Declaring the surface up front means each module
# drops into place as it appears, with no edit here and no window during which half the package is
# missing.
_LAZY_EXPORTS = {
    "build_plan": "quayside.core.planner.builder",
}


def __getattr__(name: str) -> Any:
    """
    Resolve a name whose module is written separately, the first time it is asked for.

    A `ModuleNotFoundError` naming the declared module itself means that module does not exist
    yet, and is reported as an `AttributeError` saying which one owes the name. Any other
    `ModuleNotFoundError` is re-raised untouched, because "the file is missing" and "a dependency
    is not installed" are different problems and collapsing them sends the reader to the wrong
    place.

    TAGS: planning, package, re-export, imports
    """
    module_name = _LAZY_EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name != module_name:
            raise
        raise AttributeError(
            f"{name!r} is declared by {__name__} but {module_name} does not exist yet"
        ) from exc
    value = getattr(module, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(__all__)

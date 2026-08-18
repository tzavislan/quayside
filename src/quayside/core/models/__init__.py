"""
The data model layer: every type the rest of quayside is written against.

Importing from this package rather than from the individual modules keeps call sites short and
lets a type move between modules without a repo-wide edit. Nothing here performs I/O, talks to a
server, or imports Qt — these are value objects and enums only.

TAGS: data-layer, value-object, re-export, package
LINKS:
- src/quayside/core/models/README.md — what each module in this package covers
- src/quayside/core/models/server.py — connection identity for a deployment target
- src/quayside/core/models/inventory.py — the parsed read-only view of a server
- src/quayside/core/models/project.py — the local Next.js project, build, and artifact
- src/quayside/core/models/project_profile.py — one site's redeployable identity, saved between runs
- src/quayside/core/models/deployment.py — the request and the ownership registry record
- src/quayside/core/models/plan.py — plan steps, gates, and execution results
- src/quayside/core/models/checks.py — preflight results and their aggregation
"""

from quayside.core.models.checks import (
    CheckResult,
    Evidence,
    PreflightReport,
    Severity,
    evidence_from,
)
from quayside.core.models.deployment import (
    BUILD_TIME_ENV_PREFIX,
    DEFAULT_RELEASES_TO_RETAIN,
    BindingRequest,
    DeploymentRecord,
    DeploymentSpec,
    EnvPartition,
    EnvVar,
    HealthState,
    Release,
    env_vars_from,
)
from quayside.core.models.inventory import (
    WILDCARD_IPS,
    AppPool,
    ArrState,
    Binding,
    Certificate,
    CollectorInfo,
    DiskInfo,
    GlobalModule,
    HostingPattern,
    IisApplication,
    IisSite,
    InventoryError,
    InventorySnapshot,
    ManagedPipelineMode,
    NodeProcess,
    NodeRuntimeInfo,
    NodeService,
    PortClaim,
    PortSource,
    RunState,
    ServiceManager,
    SslBinding,
    SslFlags,
    SystemInfo,
    VirtualDirectory,
    WebConfigInfo,
    is_path_within,
    normalize_windows_path,
)
from quayside.core.models.plan import (
    ApplyResult,
    DeploymentPlan,
    GateId,
    PlanStep,
    RiskLevel,
    StepKind,
    StepResult,
    StepStatus,
    StepTarget,
    compute_plan_hash,
)
from quayside.core.models.project import (
    RELEASE_ID_FORMAT,
    STANDALONE_ENTRY_POINT,
    BuildResult,
    NextProject,
    PackageManager,
    ReleaseArtifact,
    new_release_id,
    parse_release_id,
)
from quayside.core.models.project_profile import (
    PROJECT_ID_PATTERN,
    DeploymentProfile,
)
from quayside.core.models.server import (
    CREDENTIAL_KEY_PREFIX,
    DEFAULT_SSH_PORT,
    DEFAULT_WINRM_HTTP_PORT,
    DEFAULT_WINRM_HTTPS_PORT,
    ConnectionSettings,
    ServerProfile,
    TransportKind,
)

__all__ = [
    # server
    "CREDENTIAL_KEY_PREFIX",
    "DEFAULT_SSH_PORT",
    "DEFAULT_WINRM_HTTP_PORT",
    "DEFAULT_WINRM_HTTPS_PORT",
    "ConnectionSettings",
    "ServerProfile",
    "TransportKind",
    # inventory
    "WILDCARD_IPS",
    "AppPool",
    "ArrState",
    "Binding",
    "Certificate",
    "CollectorInfo",
    "DiskInfo",
    "GlobalModule",
    "HostingPattern",
    "IisApplication",
    "IisSite",
    "InventoryError",
    "InventorySnapshot",
    "ManagedPipelineMode",
    "NodeProcess",
    "NodeRuntimeInfo",
    "NodeService",
    "PortClaim",
    "PortSource",
    "RunState",
    "ServiceManager",
    "SslBinding",
    "SslFlags",
    "SystemInfo",
    "VirtualDirectory",
    "WebConfigInfo",
    "is_path_within",
    "normalize_windows_path",
    # project
    "RELEASE_ID_FORMAT",
    "STANDALONE_ENTRY_POINT",
    "BuildResult",
    "NextProject",
    "PackageManager",
    "ReleaseArtifact",
    "new_release_id",
    "parse_release_id",
    # project profile
    "PROJECT_ID_PATTERN",
    "DeploymentProfile",
    # deployment
    "BUILD_TIME_ENV_PREFIX",
    "DEFAULT_RELEASES_TO_RETAIN",
    "BindingRequest",
    "DeploymentRecord",
    "DeploymentSpec",
    "EnvPartition",
    "EnvVar",
    "HealthState",
    "Release",
    "env_vars_from",
    # plan
    "ApplyResult",
    "DeploymentPlan",
    "GateId",
    "PlanStep",
    "RiskLevel",
    "StepKind",
    "StepResult",
    "StepStatus",
    "StepTarget",
    "compute_plan_hash",
    # checks
    "CheckResult",
    "Evidence",
    "PreflightReport",
    "Severity",
    "evidence_from",
]

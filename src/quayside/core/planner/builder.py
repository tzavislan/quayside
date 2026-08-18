"""
The planner: a request and a snapshot in, an ordered and reversible plan out.

**Nothing here performs I/O.** `build_plan` is given what the operator asked for, one immutable
picture of the server, and the registry of what this tool owns; it returns a plan. There is no
transport handle in this module and no way to obtain one. When a decision needs a fact the
snapshot does not carry, the answer is a new preflight check or a new field on the snapshot —
never a call from here. The rule is not discipline, it is arithmetic: a plan an operator approves
has to describe the same deployment when it runs a minute later, and a planner that asked the
server one more question mid-build would be describing a server that no longer exists.

Three plans come out of this module, and which one you get is mostly *derived* rather than chosen.
A **fresh deploy** is what a site the registry has never seen produces. A **redeploy** is what a
site with a release already live produces, and the difference is not a shorter list — it is that
the cutover now has somewhere to fall back to, and that retention has a release it must protect.
A **rollback** is the one that is asked for explicitly, and it is deliberately three steps:
repoint the junction at a release that is already on disk with the `web.config` it was deployed
with, recycle our own pool, and wait for something below 500. No upload, no re-render, no prune.

What the snapshot *does* remove from a plan is the two steps that install software. A server that
already has the HttpPlatformHandler module never sees the step that recycles every application
pool on the machine, and a runtime that is already installed is not installed again. Everything
else stays: the layout, the pool, the site and its bindings are cheap, site-local and idempotent,
and a snapshot cannot prove a directory still exists — a pool deleted between collection and apply
must still be created rather than assumed.

TAGS: planning, plan, ordering, gate, content-hash, deployment-spec, snapshot, ownership-registry
LINKS:
- src/quayside/core/planner/steps/README.md — the canonical order this assembles, and why
- src/quayside/core/planner/webconfig.py — renders the config this hands to the web.config step
- src/quayside/core/models/plan.py — DeploymentPlan and compute_plan_hash, which pins an approval
- src/quayside/core/safety/gates.py — GateRequest, the typed confirmation attached to gated steps
- src/quayside/core/safety/ownership.py — decides fresh from redeploy, and ours from theirs
- docs/hosting-httpplatform.md — section 7, why the module step disappears once the module exists
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path, PureWindowsPath

from quayside.core.errors import ConfigurationError, PlanError
from quayside.core.models import (
    BindingRequest,
    DeploymentPlan,
    DeploymentRecord,
    DeploymentSpec,
    GateId,
    InventorySnapshot,
    ReleaseArtifact,
    is_path_within,
    normalize_windows_path,
)
from quayside.core.planner.steps import (
    HTTP_PLATFORM_MODULE,
    NODE_INSTALL_ROOT,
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
)
from quayside.core.planner.webconfig import interpreter_path, render_web_config
from quayside.core.safety import GateRequest, OwnershipRegistry

__all__ = [
    "GATE_DETAIL_LIMIT",
    "PlanRequest",
    "PlanShape",
    "PlannedDeployment",
    "build_plan",
    "deployment_digest",
    "gate_request_for",
    "plan_deployment",
    "plan_shape",
    "resolve_interpreter",
    "warm_up_url",
]

# How many neighbouring site names a gate lists before it summarises. A gate that named all nine
# sites on a crowded box would be read; one that named ninety would not.
GATE_DETAIL_LIMIT = 12


class PlanShape(Enum):
    """
    Which of the three plans was built, as a fact about the estate rather than a mode.

    FRESH_DEPLOY and REDEPLOY are derived from the ownership registry: a site with a release
    already live is a redeployment, whatever the operator believes. ROLLBACK is the one shape
    that is asked for, because "go back" is an intent no snapshot can infer.

    TAGS: planning, plan, deployment, rollback, enum
    """

    FRESH_DEPLOY = "fresh_deploy"
    REDEPLOY = "redeploy"
    ROLLBACK = "rollback"

    @property
    def label(self) -> str:
        """
        The shape as a phrase for the plan header.

        TAGS: planning, presentation
        """
        return {
            PlanShape.FRESH_DEPLOY: "First deployment of this site",
            PlanShape.REDEPLOY: "Redeployment over a live release",
            PlanShape.ROLLBACK: "Rollback to a previous release",
        }[self]

    @property
    def is_deploy(self) -> bool:
        """
        True for the two shapes that put a new release on the server.

        TAGS: planning, deployment
        """
        return self is not PlanShape.ROLLBACK


@dataclass(frozen=True)
class PlanRequest:
    """
    Everything one plan needs that is neither the request nor the server: the release and its parts.

    `release_id` is supplied rather than minted here, and that is deliberate. Planning has to be
    deterministic — the same inputs must produce the same content hash, or an operator gets asked
    to approve an unchanged plan again — and a clock read inside the planner would make that
    impossible. `created_at` is stamped onto the plan and is excluded from the hash for the same
    reason.

    For a rollback, `release_id` is the release being **restored**: the plan points `current` at
    it, and the release that was live becomes what its own undo would restore.

    TAGS: planning, plan, release-id, artifact, request, value-object
    """

    release_id: str
    artifact: ReleaseArtifact | None = None
    node_path: str = ""
    node_archive: Path | None = None
    module_package: Path | None = None
    warm_up_url: str = ""
    rollback: bool = False
    tool_version: str = ""
    created_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.release_id.strip():
            raise PlanError(
                "A plan needs the id of the release it is for. Mint one with new_release_id() "
                "and pass it in, so the plan's content hash is a property of the request rather "
                "than of the moment it was built."
            )


@dataclass(frozen=True)
class PlannedDeployment:
    """
    One built plan and everything built alongside it.

    `plan` is the inert description an operator approves; `steps` are the executable counterparts,
    in the same order and paired by id. Both come out of one call because they must agree: a step
    list assembled separately from the plan it was hashed into is the failure the content hash
    exists to catch.

    TAGS: planning, plan, step, gate, web-config, value-object
    """

    shape: PlanShape
    plan: DeploymentPlan
    steps: tuple[Step, ...]
    gates: tuple[GateRequest, ...]
    web_config: str = ""
    interpreter: str = ""

    def step(self, step_id: str) -> Step | None:
        """
        The executable step with this id, or None.

        TAGS: planning, step, lookup
        """
        return next((item for item in self.steps if item.step_id == step_id), None)

    def gate_for(self, step_id: str) -> GateRequest | None:
        """
        The confirmation a given step is waiting on, or None when it needs none.

        TAGS: planning, gate, lookup
        """
        return next((item for item in self.gates if item.step_id == step_id), None)

    @property
    def web_config_digest(self) -> str:
        """
        SHA-256 of the rendered configuration, empty when this plan renders none.

        Worth having separately: `WriteWebConfigStep` previews the destination path rather than
        the file, so the config's *content* reaches the plan only through `spec_digest`.

        TAGS: web-config, sha256, content-hash
        """
        if not self.web_config:
            return ""
        return hashlib.sha256(self.web_config.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------------------
# Derived facts
# --------------------------------------------------------------------------------------


def plan_shape(
    spec: DeploymentSpec, ownership: OwnershipRegistry, request: PlanRequest
) -> PlanShape:
    """
    Decide which of the three plans this request produces.

    TAGS: planning, plan, ownership-registry, deployment
    """
    if request.rollback:
        return PlanShape.ROLLBACK
    record = ownership.find(spec.site_name)
    if record is None or not record.current_release_id:
        return PlanShape.FRESH_DEPLOY
    return PlanShape.REDEPLOY


def warm_up_url(spec: DeploymentSpec) -> str:
    """
    The address the warm-up asks for, derived from the bindings the site will answer on.

    HTTPS bindings are preferred because a site that answers on TLS has proved the certificate is
    bound as well as that Node started. A binding with no host header cannot be reached by name at
    all, so the fallback addresses the machine itself on that binding's port.

    TAGS: health, binding, host-header, deployment-spec
    """
    ordered: tuple[BindingRequest, ...] = (
        *spec.https_bindings,
        *(binding for binding in spec.bindings if not binding.is_https),
    )
    for binding in ordered:
        host = binding.host_header.strip() or spec.host_header.strip()
        if not host:
            continue
        scheme = "https" if binding.is_https else "http"
        suffix = "" if binding.port in (80, 443) else f":{binding.port}"
        return f"{scheme}://{host}{suffix}/"
    if not spec.bindings:
        return ""
    first = spec.bindings[0]
    suffix = "" if first.port in (80, 443) else f":{first.port}"
    return f"{'https' if first.is_https else 'http'}://localhost{suffix}/"


def _warm_up(spec: DeploymentSpec, request: PlanRequest) -> str:
    """
    The warm-up address for this plan, refusing a plan that could not check its own work.

    A deployment whose last step cannot ask the site for a page is a deployment declared
    successful on faith, which on a shared server means the next person to find out is a visitor.

    TAGS: health, verification, planning, validation
    """
    url = request.warm_up_url.strip() or warm_up_url(spec)
    if url:
        return url
    raise PlanError(
        "No address could be derived to warm this site up on: its bindings carry no host header "
        "and the request named no URL. Give the deployment a host header, or name warm_up_url on "
        "the request, so the plan can prove the site answered before it reports success."
    )


def deployment_digest(spec: DeploymentSpec, web_config: str = "") -> str:
    """
    A stable fingerprint of what was asked for, including the configuration it renders to.

    The `web.config` is folded in because no step description carries it: `WriteWebConfigStep`
    previews "(upload) generated web.config -> <path>", so a plan whose environment changed and
    whose steps did not would otherwise hash identically. Bindings and environment variables are
    sorted, so two specs describing the same deployment in a different order agree.

    TAGS: content-hash, sha256, deployment-spec, web-config, normalization
    """
    payload = {
        "server": spec.server_profile_id,
        "site": spec.site_name,
        "appPool": spec.app_pool_name,
        "deployRoot": normalize_windows_path(str(spec.deploy_root)),
        "hostHeader": spec.host_header,
        "nodeVersion": spec.node_version,
        "releasesToRetain": spec.releases_to_retain,
        "bindings": sorted(
            "|".join(
                (
                    binding.protocol.lower(),
                    binding.binding_information,
                    str(binding.ssl_flags.value),
                    binding.certificate_thumbprint.lower(),
                )
            )
            for binding in spec.bindings
        ),
        "environment": {
            var.name: var.value for var in sorted(spec.environment, key=lambda item: item.name)
        },
        "webConfigSha256": (
            hashlib.sha256(web_config.encode("utf-8")).hexdigest() if web_config else ""
        ),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _version_number(version: str) -> str:
    """
    Strip the leading `v` Node reports on some surfaces and not others.

    `node --version` says `v22.20.0` while the registry entry says `22.20.0`, and a comparison
    that missed that would reinstall a runtime the server already has.

    TAGS: node, version, normalization
    """
    return version.strip().lstrip("vV")


def _as_interpreter(path: str) -> str:
    """
    Read an installation path as a `node.exe` path, tolerating a directory.

    The collector reports MSI installs by their install directory and side-by-side installs by
    whatever the archive expanded into, so both shapes arrive here.

    TAGS: node, runtime, path, defensive
    """
    text = path.strip().rstrip("\\/")
    if not text:
        return ""
    candidate = text if text.lower().endswith(".exe") else f"{text}\\node.exe"
    try:
        return interpreter_path(candidate)
    except ConfigurationError:
        return ""


def _tool_owned_interpreter(snapshot: InventorySnapshot, version: str) -> str:
    """
    A side-by-side runtime this tool already installed at the requested version, if there is one.

    Containment under the tool's own root is what makes it ours: an interpreter somewhere else on
    the disk may be a machine install, an nvm target, or a vendor's private copy, and pinning a
    site to one of those hands its runtime to whoever maintains it.

    TAGS: node, runtime, ownership-registry, path, skip-conditions
    """
    root = normalize_windows_path(NODE_INSTALL_ROOT)
    for path, reported in snapshot.node_runtime.installations:
        if _version_number(reported) != version:
            continue
        if not is_path_within(normalize_windows_path(path), root):
            continue
        found = _as_interpreter(path)
        if found:
            return found
    return ""


def _machine_interpreter(snapshot: InventorySnapshot, *, wanted: str) -> str:
    """
    The server's own Node, when pinning it is defensible — and "" when it is not.

    Refused outright when nvm is installed. The path `nvm` leaves on disk is a symlink, and
    `nvm use` repoints it for every service on the machine; a `web.config` pinned to it would
    change runtime version because somebody upgraded an unrelated application.

    TAGS: node, runtime, nvm, symlink, safety
    """
    runtime = snapshot.node_runtime
    if not runtime.is_installed or runtime.nvm_present:
        return ""
    if wanted and _version_number(runtime.version) != wanted:
        return ""
    return _as_interpreter(runtime.node_path)


def resolve_interpreter(
    spec: DeploymentSpec, snapshot: InventorySnapshot, request: PlanRequest
) -> tuple[str, EnsureNodeRuntimeStep | None]:
    """
    Decide which `node.exe` this site is pinned to, and whether a step has to install it.

    Four sources in order: the interpreter named on the request, a side-by-side runtime this tool
    already installed at the requested version, an install step built from a supplied archive, and
    finally the server's own Node when its version matches and nvm is absent. Every one of them
    yields an absolute path, because that is the only property `web.config` actually depends on.

    TAGS: node, runtime, planning, install, version, path
    """
    if request.node_path.strip():
        return interpreter_path(request.node_path), None

    version = _version_number(spec.node_version)
    if not version:
        found = _machine_interpreter(snapshot, wanted="")
        if found:
            return found, None
        raise PlanError(
            "No Node interpreter could be pinned for this site. The server reports no usable "
            "Node install, or reports one managed by nvm, whose symlink moves for every service "
            "on the machine when somebody runs `nvm use`. Set node_version on the deployment and "
            "supply the matching archive so the plan can install a side-by-side runtime, or name "
            "an absolute interpreter path on the request."
        )

    owned = _tool_owned_interpreter(snapshot, version)
    if owned:
        return owned, None
    if request.node_archive is not None:
        step = EnsureNodeRuntimeStep(version, request.node_archive)
        return step.interpreter_path, step
    machine = _machine_interpreter(snapshot, wanted=version)
    if machine:
        return machine, None
    raise PlanError(
        f"Node {version} is not installed on this server and no archive was supplied, so the "
        f"plan cannot put it there. Download the Windows x64 archive for {version} and pass it "
        "as the request's node_archive, or point node_path at an interpreter that is already on "
        "the server."
    )


# --------------------------------------------------------------------------------------
# Refusals — the questions answered before a plan is described at all
# --------------------------------------------------------------------------------------


def _refuse_unusable_inputs(
    spec: DeploymentSpec, snapshot: InventorySnapshot, shape: PlanShape
) -> None:
    """
    Reject a request that cannot produce an honest plan, whatever the server looks like.

    A snapshot of the wrong server is the dangerous one: every ownership and collision decision
    below is made against it, so planning from a picture of a different machine would produce a
    plan that reads as safe and is not.

    TAGS: planning, validation, snapshot, deployment-spec, safety
    """
    if snapshot.server_profile_id != spec.server_profile_id:
        raise PlanError(
            f"This snapshot was collected from {snapshot.server_profile_id!r} but the deployment "
            f"names {spec.server_profile_id!r}. Every decision in a plan is made against the "
            "snapshot, so planning across the two would describe a server nobody looked at."
        )
    if snapshot.fatal_errors:
        stages = ", ".join(error.stage for error in snapshot.fatal_errors)
        raise PlanError(
            f"The inventory failed to collect {stages}. Absence of data is not evidence of "
            "absence: a plan built on a snapshot with holes in it would treat a port, a site, or "
            "a module that could not be read as one that is not there. Re-run the inventory."
        )

    root = PureWindowsPath(spec.deploy_root)
    if not root.is_absolute():
        raise PlanError(
            f"The deploy root {str(spec.deploy_root)!r} is not an absolute Windows path. Every "
            "path in a plan is sent to the server verbatim, and a relative one resolves against "
            "whatever directory the remote shell happened to start in."
        )
    if root.parent == root:
        raise PlanError(
            f"{str(spec.deploy_root)!r} is the root of a volume. A deploy root is created, "
            "written into, and removed again when a first deployment unwinds, and none of those "
            "is something to do to an entire drive."
        )
    if shape.is_deploy and not spec.bindings:
        raise PlanError(
            f"Site {spec.site_name!r} was requested with no bindings, so nothing could reach it. "
            "Give it at least one binding before planning a deployment."
        )


def _refuse_foreign_objects(
    spec: DeploymentSpec, snapshot: InventorySnapshot, ownership: OwnershipRegistry
) -> None:
    """
    Refuse to plan anything against a site or pool this tool did not create.

    There is no adoption path here, and there must not be one. Adoption happens once, explicitly,
    against the registry, with a phrase somebody typed — and by the time a plan is built an
    adopted object is simply owned. Everything else is somebody's running business, and a name
    collision is not consent.

    TAGS: safety, ownership-registry, site, app-pool, veto, planning
    """
    if snapshot.site(spec.site_name) is not None and not ownership.owns_site(spec.site_name):
        raise PlanError(
            f"A site named {spec.site_name!r} already exists on this server and quayside did not "
            "create it. Deploying onto it would reconfigure somebody else's site. Choose another "
            "name, or adopt this one explicitly through the ownership registry first — adoption "
            "is a decision, not a side effect of a matching name."
        )
    pool = spec.app_pool_name
    if snapshot.app_pool(pool) is not None and not ownership.owns_app_pool(pool):
        raise PlanError(
            f"Application pool {pool!r} already exists on this server and quayside did not create "
            "it. Whatever runs in it would be recycled by this deployment and nothing here can "
            "find out what that is. Use a pool of this deployment's own, or adopt that one first."
        )


def _rollback_target(
    spec: DeploymentSpec, ownership: OwnershipRegistry, request: PlanRequest
) -> DeploymentRecord:
    """
    Confirm a rollback has somewhere to go, and return the record that says so.

    A release the registry has never recorded is not a release this tool put there. Pointing the
    live junction at a directory of unknown provenance is how a rollback becomes an outage.

    TAGS: rollback, ownership-registry, release-id, validation, safety
    """
    record = ownership.find(spec.site_name)
    if record is None:
        raise PlanError(
            f"There is no deployment record for site {spec.site_name!r} on this server, so there "
            "is no release history to roll back to."
        )
    if record.release(request.release_id) is None:
        known = ", ".join(release.id for release in record.releases_newest_first) or "none"
        raise PlanError(
            f"Release {request.release_id!r} is not in this site's history, so quayside cannot "
            f"confirm it put that directory there. Recorded releases: {known}."
        )
    if record.current_release_id == request.release_id:
        raise PlanError(
            f"Release {request.release_id!r} is already the one being served. A rollback to the "
            "live release would recycle the pool for no change at all."
        )
    return record


# --------------------------------------------------------------------------------------
# Gates
# --------------------------------------------------------------------------------------


def _phrase(*candidates: str) -> str:
    """
    The first non-empty candidate, because a gate nobody can fail is not a gate.

    TAGS: gate, confirmation, validation
    """
    for candidate in candidates:
        if candidate and candidate.strip():
            return candidate.strip()
    raise PlanError(
        "A gate needs a phrase for the operator to type, and every candidate name for this one "
        "was empty. Give the server profile a hostname."
    )


def _named(names: Sequence[str]) -> str:
    """
    Render a list of site names for a gate's detail line, summarising past the limit.

    TAGS: gate, presentation, summary
    """
    listed = list(names)
    if len(listed) <= GATE_DETAIL_LIMIT:
        return ", ".join(listed)
    head = ", ".join(listed[:GATE_DETAIL_LIMIT])
    return f"{head}, and {len(listed) - GATE_DETAIL_LIMIT} more"


def gate_request_for(
    step: Step, spec: DeploymentSpec, snapshot: InventorySnapshot
) -> GateRequest | None:
    """
    Build the typed confirmation one step needs, filled in with what this estate actually is.

    The specifics are the point. "This is risky" teaches nothing and gets clicked through; the
    names of the eight other sites that drop their connections when this module registers do not.
    Every detail here comes out of the snapshot rather than out of a template.

    TAGS: gate, confirmation, safety, server-global, presentation
    """
    gate = step.requires_gate
    if gate is None:
        return None

    if gate is GateId.MAINTENANCE_WINDOW_MODULE_INSTALL:
        others = tuple(site.name for site in snapshot.sites)
        details = [
            f"IIS recycles every application pool on {snapshot.system.hostname or 'this server'}, "
            f"so all {len(others)} site(s) hosted here drop their in-flight requests.",
            f"Sites affected: {_named(others)}." if others else "No other site is hosted here.",
            "This happens once per machine. A server that already has the module never sees this "
            "step, so installing it by hand in your own window removes it from every future plan.",
        ]
        return GateRequest(
            gate_id=gate,
            expected_phrase=_phrase(snapshot.system.hostname, spec.server_profile_id),
            step_id=step.step_id,
            details=tuple(details),
        )

    if gate is GateId.NODE_RUNTIME_INSTALL and isinstance(step, EnsureNodeRuntimeStep):
        return GateRequest(
            gate_id=gate,
            expected_phrase=_phrase(f"node {step.version}", f"node {spec.node_version}"),
            step_id=step.step_id,
            details=(
                f"Unpacks into {step.install_dir}, a directory quayside owns.",
                f"Pins {step.interpreter_path} in this site's web.config and nowhere else.",
                "PATH, the machine's own Node install and any nvm symlink are left untouched, so "
                "every other service on this server keeps the runtime it already uses.",
            ),
        )

    if gate is GateId.SHARED_APP_POOL_CHANGE:
        neighbours = tuple(
            site.name
            for site in snapshot.sites_using_pool(spec.app_pool_name)
            if site.name.strip().lower() != spec.site_name.strip().lower()
        )
        return GateRequest(
            gate_id=gate,
            expected_phrase=_phrase(spec.app_pool_name),
            step_id=step.step_id,
            details=(
                f"Recycling {spec.app_pool_name!r} restarts the worker every site in it shares.",
                f"Also in this pool: {_named(neighbours)}."
                if neighbours
                else "No other site is in this pool according to the snapshot.",
                "A pool of this deployment's own would make the recycle site-local.",
            ),
        )

    # Every gate quayside can reach is handled above. The remaining GateIds belong to actions
    # this planner does not produce — adopting a site, enabling the ARR proxy, restoring a
    # configuration backup — and a request built here for one of them would describe a step that
    # does not exist in the plan.
    raise PlanError(
        f"Step {step.step_id!r} asks for gate {gate.value!r}, which the planner does not issue. "
        "Adoption, ARR and configuration restore are not steps a deployment plan contains."
    )


# --------------------------------------------------------------------------------------
# Assembly
# --------------------------------------------------------------------------------------


def _pool_is_shared(spec: DeploymentSpec, snapshot: InventorySnapshot) -> bool:
    """
    Whether recycling this deployment's pool would interrupt somebody else.

    TAGS: app-pool, risk, server-global, inventory
    """
    ours = spec.site_name.strip().lower()
    return any(
        site.name.strip().lower() != ours
        for site in snapshot.sites_using_pool(spec.app_pool_name)
    )


def _deploy_steps(
    spec: DeploymentSpec,
    snapshot: InventorySnapshot,
    request: PlanRequest,
    *,
    record: DeploymentRecord | None,
    web_config: str,
    node_step: EnsureNodeRuntimeStep | None,
) -> tuple[Step, ...]:
    """
    Assemble the full deployment in the canonical order, minus the installs already done.

    The order is not arrangeable. The backup precedes every IIS mutation because it is the
    before-picture; the `web.config` goes into the release before the cutover so it travels with
    it; the pool exists before the site that names it; and the prune runs last, after something
    has answered, so the release it may delete is never the one that just failed to start.

    TAGS: planning, ordering, deployment, rollback, retention
    """
    previous = record.current_release_id if record else None
    protected = (previous,) if previous else ()

    steps: list[Step] = []
    if not snapshot.has_global_module(HTTP_PLATFORM_MODULE):
        if request.module_package is None:
            raise PlanError(
                f"This server does not have the {HTTP_PLATFORM_MODULE} IIS module and no "
                "installer was supplied, so no plan can host a Node site on it. Download the "
                "HttpPlatformHandler 1.2 x64 package and pass it as the request's "
                "module_package, or install it during your own maintenance window — the step "
                "disappears from the plan once the module is registered."
            )
        steps.append(EnsureHttpPlatformHandlerStep(request.module_package))
    if node_step is not None:
        steps.append(node_step)

    steps += [
        BackupServerConfigStep(),
        PrepareDeployRootStep(),
        UploadReleaseArchiveStep(),
        ExtractReleaseStep(),
        WriteWebConfigStep(web_config),
        SwapCurrentJunctionStep(previous_release_id=previous),
        CreateAppPoolStep(),
        CreateSiteStep(),
        ConfigureBindingsStep(),
        StartSiteStep(),
        RecycleAppPoolStep(shared=_pool_is_shared(spec, snapshot)),
        WarmUpStep(_warm_up(spec, request)),
        PruneReleasesStep(protected=protected),
    ]
    return tuple(steps)


def _rollback_steps(
    spec: DeploymentSpec,
    snapshot: InventorySnapshot,
    request: PlanRequest,
    *,
    record: DeploymentRecord,
) -> tuple[Step, ...]:
    """
    Assemble a rollback: repoint, recycle, wait for an answer. Nothing else.

    Everything the previous release needs is already on the server, including the `web.config` it
    was deployed with — which is the whole reason the config lives inside a release rather than at
    the site's physical path. There is deliberately no prune: the release being left behind is the
    one somebody may need again in ten minutes.

    TAGS: rollback, junction, app-pool, health, ordering
    """
    return (
        SwapCurrentJunctionStep(previous_release_id=record.current_release_id),
        RecycleAppPoolStep(shared=_pool_is_shared(spec, snapshot)),
        WarmUpStep(_warm_up(spec, request)),
    )


def plan_deployment(
    spec: DeploymentSpec,
    snapshot: InventorySnapshot,
    ownership: OwnershipRegistry,
    *,
    request: PlanRequest,
) -> PlannedDeployment:
    """
    Build one plan, its executable steps, its gates, and the configuration it deploys.

    The richer half of `build_plan`, for callers that have to *run* the plan rather than only show
    it. Both come out of one call on purpose: steps assembled separately from the plan they were
    hashed into can disagree with it, and the content hash exists to catch exactly that.

    TAGS: planning, plan, step, gate, web-config, content-hash
    """
    shape = plan_shape(spec, ownership, request)
    _refuse_unusable_inputs(spec, snapshot, shape)
    _refuse_foreign_objects(spec, snapshot, ownership)

    interpreter = ""
    web_config = ""
    if shape is PlanShape.ROLLBACK:
        record = _rollback_target(spec, ownership, request)
        steps = _rollback_steps(spec, snapshot, request, record=record)
    else:
        record = ownership.find(spec.site_name)
        interpreter, node_step = resolve_interpreter(spec, snapshot, request)
        web_config = render_web_config(
            spec,
            node_path=interpreter,
            release_id=request.release_id,
            tool_version=request.tool_version,
        )
        steps = _deploy_steps(
            spec,
            snapshot,
            request,
            record=record,
            web_config=web_config,
            node_step=node_step,
        )

    # A planning context is exactly a context with no transport: a step that reached for a channel
    # while describing itself raises PlanError here rather than opening a connection.
    context = StepContext(
        spec=spec,
        ownership=ownership,
        release_id=request.release_id,
        artifact=request.artifact,
    )
    described = tuple(step.as_plan_step(context) for step in steps)
    gates = tuple(
        gate
        for gate in (gate_request_for(step, spec, snapshot) for step in steps)
        if gate is not None
    )
    plan = DeploymentPlan.build(
        described,
        created_at=request.created_at,
        spec_digest=deployment_digest(spec, web_config),
        server_profile_id=spec.server_profile_id,
    )
    return PlannedDeployment(
        shape=shape,
        plan=plan,
        steps=steps,
        gates=gates,
        web_config=web_config,
        interpreter=interpreter,
    )


def build_plan(
    spec: DeploymentSpec,
    snapshot: InventorySnapshot,
    ownership: OwnershipRegistry,
    *,
    request: PlanRequest,
) -> DeploymentPlan:
    """
    Turn a request and a snapshot into an ordered, hashed, approvable plan.

    Pure: no transport handle, no file read, no clock. Everything the plan says about the server
    comes from the snapshot it was given, which is what lets an operator approve a plan and an
    executor prove, by re-deriving the hash, that it is running the one that was approved.

    TAGS: planning, plan, content-hash, approval, side-effect-free
    LINKS:
    - src/quayside/core/planner/builder.py — plan_deployment, for callers that also need the steps
    """
    return plan_deployment(spec, snapshot, ownership, request=request).plan

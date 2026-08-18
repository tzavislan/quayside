"""
What the operator asked for, and what the tool owns as a result.

Two halves live here. DeploymentSpec is the request — a description of the site the operator
wants, written before anything is known about whether it can be built. DeploymentRecord is the
consequence — the registry entry saying "quayside created and manages this site on this
server", which every mutating step consults before it touches anything.

TAGS: deployment-spec, ownership-registry, deployment, environment, value-object
LINKS:
- src/quayside/core/models/server.py — server_profile_id names the target profile
- src/quayside/core/models/project.py — release ids and artifact digests originate there
- src/quayside/core/models/inventory.py — a spec is diffed against a snapshot to build a plan
- CODING_RULES.md — rule 6: never operate on a site the registry does not list as tool-owned
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from pathlib import Path

from quayside.core.models.inventory import SslFlags
from quayside.core.models.project import parse_release_id

# Next.js inlines variables with this prefix into the client bundle at build time. Changing one
# after the fact has no effect until the project is rebuilt, which is why the GUI has to label
# them differently from runtime variables.
BUILD_TIME_ENV_PREFIX = "NEXT_PUBLIC_"

DEFAULT_RELEASES_TO_RETAIN = 5


class HealthState(Enum):
    """
    The last known health of a deployed site.

    NOT_DEPLOYED and UNKNOWN are different answers: the first means nothing was ever released
    here, the second means the tool has not been able to check since it was.

    TAGS: verification, deployment, enum
    """

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    DOWN = "down"
    NOT_DEPLOYED = "not_deployed"
    UNKNOWN = "unknown"

    @property
    def is_serving(self) -> bool:
        """
        True when the site last answered requests, even if imperfectly.

        TAGS: verification, deployment
        """
        return self in (HealthState.HEALTHY, HealthState.DEGRADED)

    @property
    def label(self) -> str:
        """
        Human-readable state for the site list.

        TAGS: verification, presentation
        """
        return self.value.replace("_", " ").capitalize()


@dataclass(frozen=True, slots=True)
class EnvVar:
    """
    One environment variable destined for the deployed site.

    TAGS: environment, build-time, nextjs, value-object
    """

    name: str
    value: str

    @property
    def is_build_time(self) -> bool:
        """
        True when Next.js bakes this variable into the client bundle during the build.

        TAGS: environment, build-time, nextjs
        """
        return self.name.upper().startswith(BUILD_TIME_ENV_PREFIX)

    @property
    def requires_rebuild(self) -> bool:
        """
        True when editing this variable has no effect until the project is rebuilt.

        The GUI labels these explicitly. Silently accepting a change that does nothing until
        the next build is the kind of surprise that costs an afternoon.

        TAGS: environment, build-time, presentation
        """
        return self.is_build_time


@dataclass(frozen=True, slots=True)
class EnvPartition:
    """
    An environment split into the half that needs a rebuild and the half that does not.

    TAGS: environment, build-time, value-object
    """

    build_time: tuple[EnvVar, ...] = ()
    runtime: tuple[EnvVar, ...] = ()

    @property
    def has_build_time_vars(self) -> bool:
        """
        True when at least one variable is baked in at build time.

        TAGS: environment, build-time
        """
        return bool(self.build_time)

    @property
    def runtime_mapping(self) -> dict[str, str]:
        """
        The runtime half as a plain mapping, which is what the process environment needs.

        TAGS: environment, runtime, httpplatform
        """
        return {var.name: var.value for var in self.runtime}


def env_vars_from(mapping: Mapping[str, str]) -> tuple[EnvVar, ...]:
    """
    Turn a plain mapping into the ordered, immutable form a spec stores.

    Sorting by name keeps the spec's digest stable: two specs built from the same variables in
    different insertion orders must hash alike, or the plan would look changed when it is not.

    TAGS: environment, normalization, content-hash
    """
    return tuple(EnvVar(name=key, value=mapping[key]) for key in sorted(mapping))


@dataclass(frozen=True, slots=True)
class BindingRequest:
    """
    A binding the operator wants created, as opposed to one already observed on the server.

    This is separate from `inventory.Binding` on purpose: that type records what IIS reports,
    including fields only a live server can fill in. Mixing the two would let unverified request
    data be mistaken for observed state in a conflict check.

    TAGS: binding, request, ssl, sni, value-object
    """

    port: int
    protocol: str = "http"
    ip: str = "*"
    host_header: str = ""
    ssl_flags: SslFlags = SslFlags.IP_BASED
    certificate_thumbprint: str = ""

    def __post_init__(self) -> None:
        if not 1 <= self.port <= 65535:
            raise ValueError(f"binding port must be between 1 and 65535, got {self.port}")
        if self.is_https and not self.ssl_flags.uses_sni and not self.host_header:
            # A non-SNI HTTPS binding seizes the certificate for the whole IP:port and breaks
            # every other HTTPS site sharing it. Refuse to represent one at all.
            raise ValueError("HTTPS bindings must use SNI with a host header")

    @property
    def is_https(self) -> bool:
        """
        True for an HTTPS binding request.

        TAGS: binding, ssl
        """
        return self.protocol.lower() == "https"

    @property
    def binding_information(self) -> str:
        """
        The request in IIS's `ip:port:hostheader` form, as appcmd expects it.

        TAGS: binding, iis, appcmd
        """
        return f"{self.ip or '*'}:{self.port}:{self.host_header}"


@dataclass(frozen=True, slots=True)
class DeploymentSpec:
    """
    The operator's request: the site they want, on which server, with what settings.

    A spec is pure intent. It is written before the server is inspected, so nothing here is
    verified — the planner is what reconciles it against an InventorySnapshot, and preflight is
    what decides whether the request is safe to carry out.

    TAGS: deployment-spec, request, environment, binding, value-object
    """

    server_profile_id: str
    site_name: str
    app_pool_name: str
    deploy_root: Path
    host_header: str = ""
    bindings: tuple[BindingRequest, ...] = ()
    certificate_thumbprint: str = ""
    node_version: str = ""
    releases_to_retain: int = DEFAULT_RELEASES_TO_RETAIN
    environment: tuple[EnvVar, ...] = ()

    def __post_init__(self) -> None:
        if not self.site_name.strip():
            raise ValueError("DeploymentSpec.site_name must not be empty")
        if not self.app_pool_name.strip():
            raise ValueError("DeploymentSpec.app_pool_name must not be empty")
        if self.releases_to_retain < 1:
            raise ValueError("at least one release must be retained for rollback")

    @property
    def partitioned_environment(self) -> EnvPartition:
        """
        The environment split into build-time and runtime halves.

        The GUI needs both sides labelled: a NEXT_PUBLIC_ variable is compiled into the client
        bundle and will not change behaviour until the project is rebuilt, while a runtime
        variable takes effect on the next process start.

        TAGS: environment, build-time, nextjs, presentation
        """
        build_time = tuple(var for var in self.environment if var.is_build_time)
        runtime = tuple(var for var in self.environment if not var.is_build_time)
        return EnvPartition(build_time=build_time, runtime=runtime)

    @property
    def build_time_environment(self) -> tuple[EnvVar, ...]:
        """
        Only the variables that require a rebuild to take effect.

        TAGS: environment, build-time, nextjs
        """
        return self.partitioned_environment.build_time

    @property
    def runtime_environment(self) -> tuple[EnvVar, ...]:
        """
        Only the variables applied to the process at start time.

        TAGS: environment, runtime, httpplatform
        """
        return self.partitioned_environment.runtime

    @property
    def environment_mapping(self) -> dict[str, str]:
        """
        The whole environment as a plain mapping, for diffing against a deployed web.config.

        TAGS: environment, web-config, diff
        """
        return {var.name: var.value for var in self.environment}

    @property
    def https_bindings(self) -> tuple[BindingRequest, ...]:
        """
        The requested bindings that need a certificate.

        TAGS: binding, ssl, deployment-spec
        """
        return tuple(binding for binding in self.bindings if binding.is_https)

    @property
    def requested_ports(self) -> tuple[int, ...]:
        """
        Every distinct port the request needs, in first-asked order.

        TAGS: binding, port-conflict, deployment-spec
        """
        ports: list[int] = []
        for binding in self.bindings:
            if binding.port not in ports:
                ports.append(binding.port)
        return tuple(ports)

    def release_path(self, release_id: str) -> Path:
        """
        Where a given release unpacks under the deploy root.

        Releases live side by side in dated directories so a rollback is a pointer change
        rather than a re-upload.

        TAGS: deployment, retention, rollback
        """
        return self.deploy_root / "releases" / release_id

    @property
    def current_link_path(self) -> Path:
        """
        The stable path IIS points at, which is repointed to swap releases.

        TAGS: deployment, iis, retention
        """
        return self.deploy_root / "current"

    @property
    def shared_path(self) -> Path:
        """
        Where state that must outlive a single release is kept, such as uploads or logs.

        TAGS: deployment, retention
        """
        return self.deploy_root / "shared"


@dataclass(frozen=True, slots=True)
class Release:
    """
    One release that was deployed to a server, identified by its timestamp id.

    TAGS: deployment, artifact, record, value-object
    """

    id: str
    path: Path
    deployed_at: datetime | None = None
    artifact_sha256: str = ""
    size_bytes: int = 0
    notes: str = ""

    @property
    def timestamp(self) -> datetime | None:
        """
        The moment encoded in the release id, or None when it was not minted by this tool.

        TAGS: deployment, retention
        """
        return parse_release_id(self.id)

    @property
    def short_digest(self) -> str:
        """
        The first twelve characters of the artifact digest, for the release list.

        TAGS: deployment, presentation
        """
        return self.artifact_sha256[:12]


@dataclass(frozen=True, slots=True)
class DeploymentRecord:
    """
    What quayside owns on one server: the site, the pool, the deploy root, and its releases.

    **This record is the ownership registry's source of truth.** Before any mutating step runs,
    the executor looks the target up here; a site, pool, or path that no record claims is
    treated as someone else's and is never modified, even when the operator names it directly.
    That is what keeps a mistyped site name from reconfiguring a production application.

    Records are immutable. Registry updates go through the `with_*` helpers, which return a new
    record — so a half-applied change can never leave a torn entry behind.

    TAGS: ownership-registry, source-of-truth, record, safety, deployment
    LINKS:
    - src/quayside/core/models/plan.py — every mutating step declares the risk this gates
    """

    server_profile_id: str
    site_name: str
    app_pool_name: str
    deploy_root: Path
    releases: tuple[Release, ...] = ()
    current_release_id: str | None = None
    health: HealthState = HealthState.NOT_DEPLOYED
    created_at: datetime | None = None
    updated_at: datetime | None = None
    tool_version: str = ""

    @property
    def current_release(self) -> Release | None:
        """
        The release currently being served, or None when nothing is live.

        TAGS: ownership-registry, deployment, rollback
        """
        if self.current_release_id is None:
            return None
        return self.release(self.current_release_id)

    @property
    def previous_release(self) -> Release | None:
        """
        The most recent release before the current one, which is what a rollback targets.

        Ordering is by release id, which sorts chronologically by construction, so this holds
        even when the history was reloaded from disk in arbitrary order.

        TAGS: ownership-registry, rollback, ordering
        """
        ordered = self.releases_newest_first
        for index, release in enumerate(ordered):
            if release.id == self.current_release_id:
                return ordered[index + 1] if index + 1 < len(ordered) else None
        return ordered[0] if ordered else None

    @property
    def releases_newest_first(self) -> tuple[Release, ...]:
        """
        Release history ordered newest first, as the UI lists it.

        TAGS: ownership-registry, ordering, presentation
        """
        return tuple(sorted(self.releases, key=lambda release: release.id, reverse=True))

    def release(self, release_id: str) -> Release | None:
        """
        Find one release in the history by id.

        TAGS: ownership-registry, lookup
        """
        for candidate in self.releases:
            if candidate.id == release_id:
                return candidate
        return None

    def owns_site(self, site_name: str) -> bool:
        """
        True when this record claims a site by name, matched the way IIS matches it.

        TAGS: ownership-registry, safety, site
        """
        return self.site_name.strip().lower() == site_name.strip().lower()

    def owns_app_pool(self, pool_name: str) -> bool:
        """
        True when this record claims an application pool by name.

        TAGS: ownership-registry, safety, app-pool
        """
        return self.app_pool_name.strip().lower() == pool_name.strip().lower()

    def releases_to_prune(self, retain: int) -> tuple[Release, ...]:
        """
        The releases retention would delete, oldest first.

        The live release is never returned, however old it is, and neither is the one a rollback
        would fall back to — retention exists to reclaim disk, not to remove the escape hatch.

        TAGS: ownership-registry, retention, rollback, safety
        """
        keep = max(retain, 1)
        protected = {self.current_release_id}
        previous = self.previous_release
        if previous is not None:
            protected.add(previous.id)
        ordered = self.releases_newest_first
        prunable = [release for release in ordered[keep:] if release.id not in protected]
        return tuple(reversed(prunable))

    def with_release(self, release: Release, *, make_current: bool = True) -> DeploymentRecord:
        """
        Return a copy of this record with a release added, replacing any entry with its id.

        TAGS: ownership-registry, record, immutability
        """
        kept = tuple(existing for existing in self.releases if existing.id != release.id)
        return replace(
            self,
            releases=(*kept, release),
            current_release_id=release.id if make_current else self.current_release_id,
            updated_at=release.deployed_at or self.updated_at,
        )

    def with_health(
        self, health: HealthState, *, checked_at: datetime | None = None
    ) -> DeploymentRecord:
        """
        Return a copy of this record carrying a new health state.

        TAGS: ownership-registry, verification, immutability
        """
        return replace(self, health=health, updated_at=checked_at or self.updated_at)

    def without_releases(self, release_ids: tuple[str, ...]) -> DeploymentRecord:
        """
        Return a copy with the named releases dropped from the history.

        Called after a retention sweep has actually deleted the directories, so the registry
        never claims a release that is no longer on disk.

        TAGS: ownership-registry, retention, immutability
        """
        dropped = set(release_ids)
        kept = tuple(release for release in self.releases if release.id not in dropped)
        current = None if self.current_release_id in dropped else self.current_release_id
        return replace(self, releases=kept, current_release_id=current)

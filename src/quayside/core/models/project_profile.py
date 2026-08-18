"""
One site, remembered: which server, which project on disk, and what it becomes over there.

A `ServerProfile` answers *how do I reach that machine*. It is deliberately not enough to redeploy
anything, because one server hosts many sites and one site may be staged onto several servers. A
`DeploymentProfile` is the other half — the site's own identity — and the two are joined by
`server_profile_id` rather than by copying the connection details into every site that uses them.
Change the SSH port on a server and every site deployed to it follows; delete a site and the
server is untouched.

**A profile holds no secret and no environment.** The connection secret already lives in Windows
Credential Manager, referenced from the server profile. Environment variables are the other place
a secret reliably turns up — a database URL, a signing key — so they are deliberately not part of
this object. They belong to a deployment run, are collected in the deploy stage, and are written
to the site's `web.config` on the server; keeping them out of a cleartext file in the user's
profile directory means there is nothing here that a support thread could not be shown.

**Timestamps are timezone-aware or absent, never naive.** These files are compared to decide which
project to reopen, and a naive datetime written on a machine in one zone and read on another sorts
wrongly, which would silently reopen the wrong site.

TAGS: deployment, project, server-profile, configuration, value-object, immutability, timestamp
LINKS:
- src/quayside/core/models/server.py — ServerProfile, the machine half `server_profile_id` names
- src/quayside/core/models/deployment.py — DeploymentSpec, which `to_spec` produces for the planner
- src/quayside/core/config/deployments.py — the store that persists one of these per file
- src/quayside/controllers/project_controller.py — opens, stamps and deletes these for the interface
- CODING_RULES.md — rule 4: this module stays free of Qt, transport, and controller imports
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from quayside.core.models.deployment import (
    DEFAULT_RELEASES_TO_RETAIN,
    BindingRequest,
    DeploymentSpec,
    EnvVar,
)

__all__ = ["PROJECT_ID_PATTERN", "DeploymentProfile"]

# A profile id names a file on disk, so it is restricted to the characters that are safe in one on
# every filesystem this tool runs on — and to a shape a human can retype from a support thread.
# `core/config/profiles.py::slugify_profile_id` produces exactly this shape.
PROJECT_ID_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _require_aware(label: str, moment: datetime | None) -> None:
    """
    Reject a naive datetime on a profile field, naming the field that carries one.

    Recency is how the launch screen decides which project "continue" reopens. A naive value
    written in one timezone and compared against an aware value written in another does not
    merely sort oddly — it sorts *plausibly*, and the operator reopens a different site.

    TAGS: timestamp, timezone, validation, invariant
    """
    if moment is None:
        return
    if moment.tzinfo is None or moment.tzinfo.utcoffset(moment) is None:
        raise ValueError(
            f"DeploymentProfile.{label} must be timezone-aware; got a naive datetime. "
            "Use datetime.now(timezone.utc)."
        )


@dataclass(frozen=True, slots=True)
class DeploymentProfile:
    """
    Everything needed to redeploy one site, minus the secrets and minus the environment.

    Frozen, like every other model in this package: the launch screen, the deploy stage and the
    store all hold the same instance, and a profile that could be edited in place would let the
    list on screen disagree with the file on disk with nothing to say when they diverged. The
    three stamping helpers — `opened`, `deployed`, `renamed` — return a new profile instead.

    **Invariant: `id` is filename-safe.** The store writes one file per profile and names it after
    the id, so an id carrying a separator or a drive letter would write outside the store.

    TAGS: deployment, project, value-object, invariant, immutability
    LINKS:
    - src/quayside/core/config/deployments.py — DeploymentProfileStore, which names files by `id`
    - src/quayside/core/models/deployment.py — DeploymentSpec, the request `to_spec` builds
    """

    id: str
    display_name: str
    server_profile_id: str
    project_root: Path
    site_name: str
    app_pool_name: str
    deploy_root: Path
    host_header: str = ""
    bindings: tuple[BindingRequest, ...] = ()
    node_version: str = ""
    certificate_thumbprint: str = ""
    releases_to_retain: int = DEFAULT_RELEASES_TO_RETAIN
    created_at: datetime | None = None
    last_opened_at: datetime | None = None
    last_deployed_at: datetime | None = None

    def __post_init__(self) -> None:
        if not PROJECT_ID_PATTERN.match(self.id):
            raise ValueError(
                f"DeploymentProfile.id must be lowercase, hyphenated and non-empty; got "
                f"{self.id!r}. It names a file in the project store."
            )
        for label, value in (
            ("display_name", self.display_name),
            ("server_profile_id", self.server_profile_id),
            ("site_name", self.site_name),
            ("app_pool_name", self.app_pool_name),
        ):
            if not value.strip():
                raise ValueError(f"DeploymentProfile.{label} must not be empty")
        for label, path in (("project_root", self.project_root), ("deploy_root", self.deploy_root)):
            if not str(path).strip():
                raise ValueError(f"DeploymentProfile.{label} must be a non-empty path")
        if self.releases_to_retain < 1:
            raise ValueError("at least one release must be retained for rollback")
        for label, moment in (
            ("created_at", self.created_at),
            ("last_opened_at", self.last_opened_at),
            ("last_deployed_at", self.last_deployed_at),
        ):
            _require_aware(label, moment)

    # ----------------------------------------------------------------------------------
    # Derived facts
    # ----------------------------------------------------------------------------------

    @property
    def has_been_deployed(self) -> bool:
        """
        True once this project has reached a server at least once.

        The launch screen reads differently for the two cases: a project that has never deployed
        is unfinished setup, not a stale deployment.

        TAGS: deployment, project, presentation
        """
        return self.last_deployed_at is not None

    @property
    def recency(self) -> datetime:
        """
        The moment this profile was last touched, for ordering the saved-project list.

        Falls back through last-opened, last-deployed and created, and finally to the epoch, so a
        profile written by hand with no timestamps at all still sorts — at the bottom, which is
        the honest place for a project nobody has opened.

        TAGS: deployment, project, timestamp, comparison
        """
        for moment in (self.last_opened_at, self.last_deployed_at, self.created_at):
            if moment is not None:
                return moment
        return datetime.fromtimestamp(0, tz=timezone.utc)

    @property
    def project_root_exists(self) -> bool:
        """
        True when the local project directory this profile names is still there.

        A saved project whose source folder was moved or deleted is the most common way a
        redeploy fails, and the launch screen can say so before anything is opened.

        TAGS: project, filesystem, defensive
        """
        return Path(self.project_root).is_dir()

    def describe_last_deployed(self) -> str:
        """
        A short phrase for the saved-project list: when this site last reached a server.

        Rendered in the operator's own timezone, because they are comparing it against their own
        clock and against the release folders in Explorer on the far side.

        TAGS: deployment, presentation, timestamp
        """
        if self.last_deployed_at is None:
            return "never deployed"
        return "deployed " + self.last_deployed_at.astimezone().strftime("%Y-%m-%d %H:%M")

    def summary(self) -> str:
        """
        One line naming the site, the server it goes to, and when it last went there.

        The server appears as its id rather than its display name because this module has no
        access to the server profile list; the controller substitutes the friendly name.

        TAGS: deployment, project, summary, presentation
        """
        return f"{self.site_name} - {self.server_profile_id} - {self.describe_last_deployed()}"

    # ----------------------------------------------------------------------------------
    # Stamping — each returns a new profile
    # ----------------------------------------------------------------------------------

    def opened(self, moment: datetime | None = None) -> DeploymentProfile:
        """
        A copy stamped as opened now, which is what makes "continue" mean the last one.

        TAGS: deployment, project, timestamp, immutability
        """
        return replace(self, last_opened_at=moment or datetime.now(timezone.utc))

    def deployed(self, moment: datetime | None = None) -> DeploymentProfile:
        """
        A copy stamped as deployed now.

        Recorded only after an apply succeeds. Stamping on the attempt would make the list claim
        a deployment that failed halfway and was rolled back.

        TAGS: deployment, project, timestamp, immutability
        """
        return replace(self, last_deployed_at=moment or datetime.now(timezone.utc))

    def renamed(self, display_name: str) -> DeploymentProfile:
        """
        A copy under a new display name, keeping the id.

        The id is deliberately not re-derived. It names the file on disk and is referenced by
        anything that recorded this project, so a rename that changed it would orphan both.

        TAGS: deployment, project, naming, immutability
        """
        return replace(self, display_name=display_name)

    # ----------------------------------------------------------------------------------
    # Handing off to the engine
    # ----------------------------------------------------------------------------------

    def to_spec(self, environment: Sequence[EnvVar] = ()) -> DeploymentSpec:
        """
        The deployment request this profile describes, with an environment supplied by the caller.

        The environment is a parameter rather than a field for the reason given at the top of this
        module: it is where secrets turn up, and this object is written to disk in cleartext. The
        deploy stage collects it per run and hands it in here.

        TAGS: deployment, deployment-spec, project, environment, factory
        """
        return DeploymentSpec(
            server_profile_id=self.server_profile_id,
            site_name=self.site_name,
            app_pool_name=self.app_pool_name,
            deploy_root=Path(self.deploy_root),
            host_header=self.host_header,
            bindings=tuple(self.bindings),
            certificate_thumbprint=self.certificate_thumbprint,
            node_version=self.node_version,
            releases_to_retain=self.releases_to_retain,
            environment=tuple(environment),
        )

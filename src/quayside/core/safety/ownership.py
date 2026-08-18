"""
The ownership registry: the record of what this tool created, and therefore what it may touch.

It answers one question, asked before every mutation — *did we create this?* — and the answer is
never inferred. There is no naming-convention heuristic, no "it looks like ours", no matching on
a prefix somebody chose. An object is owned because a previous run wrote it down, or it is not
owned. On a machine hosting other people's production sites, a clever guess is worse than no
answer at all.

The registry lives on the **server**, at `C:\\ProgramData\\quayside\\ownership.json`, not only on
the operator's workstation. A laptop gets rebuilt, a second person joins, or somebody inherits the
box in three years — and in every one of those cases the question "what did this tool create?"
still needs an answer. A local mirror exists so a plan can be reviewed offline, but the server
copy is authoritative, because it is the one that survives the operator.

Drift — live state that no longer matches the record — is **reported, never corrected**. Someone
editing our site by hand is information about the world, not an error to paper over.

TAGS: safety, ownership-registry, drift-detection, source-of-truth, serialization, deployment
LINKS:
- src/quayside/core/models/deployment.py — DeploymentRecord, the entry this registry stores
- src/quayside/core/safety/banned.py — consumes this through the OwnershipView protocol
- src/quayside/core/errors.py — OwnershipError, raised when a claim is missing or conflicting
- docs/safety-model.md — section 5, the registry's rules and rationale
- tests/unit/test_ownership.py — asserts the "no" is reliable, which is the half that matters
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from quayside.core.errors import OwnershipError
from quayside.core.models import (
    DeploymentRecord,
    HealthState,
    InventorySnapshot,
    Release,
    is_path_within,
    normalize_windows_path,
)

__all__ = [
    "ADOPTION_CONFIRMATION",
    "DriftFinding",
    "OwnershipRegistry",
    "REGISTRY_SCHEMA_VERSION",
    "SERVER_REGISTRY_PATH",
    "load_registry",
    "save_registry",
]

REGISTRY_SCHEMA_VERSION = "1.0"

# Deliberately under ProgramData rather than a user profile: the registry has to outlive the
# operator who created it, and a per-user location silently answers "we own nothing" for the
# next person.
SERVER_REGISTRY_PATH = r"C:\ProgramData\quayside\ownership.json"

# Adoption takes something that already exists — someone else's site — under management. It is
# the single most consequential thing the registry can do, so the caller types this exact phrase.
# A boolean would be one careless default away from adopting a stranger's production site.
ADOPTION_CONFIRMATION = "ADOPT THIS EXISTING SITE"


@dataclass(frozen=True)
class DriftFinding:
    """
    One divergence between what the registry claims and what the server actually shows.

    Carries both sides rather than a message, so a check can render it and a test can assert on
    it without parsing prose.

    TAGS: safety, drift-detection, ownership-registry, value-object
    """

    site_name: str
    field: str
    recorded: str
    observed: str

    @property
    def summary(self) -> str:
        """
        A one-line description for a check message or a log line.

        TAGS: presentation, drift-detection
        """
        return (
            f"{self.site_name}: {self.field} was recorded as {self.recorded!r} "
            f"but the server reports {self.observed!r}"
        )


def _now() -> datetime:
    """
    Current UTC time, as the registry's timestamps are compared across machines.

    TAGS: timestamp, timezone
    """
    return datetime.now(timezone.utc)


class OwnershipRegistry:
    """
    Every object this tool created on one server, and the questions asked about them.

    Implements the `OwnershipView` protocol that `banned.py` consumes, which is why the two
    ownership questions are plain predicates returning `bool` rather than raising: the lint asks
    them for every candidate object in a command, and most answers are legitimately "no".

    Mutating methods return a **new** registry rather than editing in place. A plan is reviewed
    before it is applied, and a registry that mutated during planning would make the reviewed plan
    and the applied one disagree.

    TAGS: safety, ownership-registry, immutability, source-of-truth
    """

    def __init__(
        self,
        server_profile_id: str,
        records: Iterable[DeploymentRecord] = (),
    ) -> None:
        self.server_profile_id = server_profile_id
        self._records: tuple[DeploymentRecord, ...] = tuple(records)

    # -- reading ------------------------------------------------------------------------

    def __iter__(self) -> Iterator[DeploymentRecord]:
        return iter(self._records)

    def __len__(self) -> int:
        return len(self._records)

    @property
    def records(self) -> tuple[DeploymentRecord, ...]:
        """
        Every deployment this registry holds, oldest claim first.

        TAGS: ownership-registry, lookup
        """
        return self._records

    def owns_site(self, name: str) -> bool:
        """
        Whether the named IIS site was created or explicitly adopted by this tool.

        TAGS: safety, ownership-registry, lookup
        """
        return any(record.owns_site(name) for record in self._records)

    def owns_app_pool(self, name: str) -> bool:
        """
        Whether the named application pool was created or explicitly adopted by this tool.

        TAGS: safety, ownership-registry, lookup
        """
        return any(record.owns_app_pool(name) for record in self._records)

    def owns_path(self, path: str | Path) -> bool:
        """
        Whether `path` lies inside a deploy root this tool created.

        Containment, not equality, because a deployment writes releases, logs and a junction
        beneath its root. The inverse is the load-bearing half: everywhere else on the disk is
        somewhere this tool may not write, and this is the predicate that says so.

        TAGS: safety, ownership-registry, path, traversal
        """
        candidate = normalize_windows_path(str(path))
        return any(
            is_path_within(candidate, normalize_windows_path(str(record.deploy_root)))
            for record in self._records
        )

    def find(self, site_name: str) -> DeploymentRecord | None:
        """
        The record for one site, or None when it is not ours.

        TAGS: ownership-registry, lookup
        """
        for record in self._records:
            if record.owns_site(site_name):
                return record
        return None

    def require(self, site_name: str) -> DeploymentRecord:
        """
        The record for one site, raising `OwnershipError` when it is not ours.

        Used by code that has already established ownership and would have a bug if it had not.

        TAGS: ownership-registry, lookup, invariant
        """
        record = self.find(site_name)
        if record is None:
            raise OwnershipError(site_name, kind="site")
        return record

    # -- writing ------------------------------------------------------------------------

    def claim(
        self,
        record: DeploymentRecord,
        *,
        adopting: str | None = None,
    ) -> OwnershipRegistry:
        """
        Record a new deployment, returning the updated registry.

        `adopting` must carry `ADOPTION_CONFIRMATION` when the site or pool already exists on the
        server and was not created by this tool. That is the only path from unowned to owned, and
        it exists so adoption is a decision somebody made rather than a side effect of a name
        collision.

        TAGS: safety, ownership-registry, deployment, gate
        """
        if record.server_profile_id != self.server_profile_id:
            raise OwnershipError(
                record.site_name,
                kind=(
                    f"site (its record names server {record.server_profile_id!r}, but this "
                    f"registry is for {self.server_profile_id!r})"
                ),
            )

        existing = self.find(record.site_name)
        if existing is not None:
            raise OwnershipError(
                record.site_name,
                kind="site (already claimed; update the existing record rather than re-claiming)",
            )

        if adopting is not None and adopting != ADOPTION_CONFIRMATION:
            raise OwnershipError(
                record.site_name,
                kind=(
                    "site (adoption requires the exact confirmation phrase; a near miss is "
                    "treated as no confirmation at all)"
                ),
            )

        stamped = replace(
            record,
            created_at=record.created_at or _now(),
            updated_at=_now(),
        )
        return OwnershipRegistry(self.server_profile_id, (*self._records, stamped))

    def update(self, record: DeploymentRecord) -> OwnershipRegistry:
        """
        Replace the record for a site already in the registry.

        TAGS: ownership-registry, immutability
        """
        if self.find(record.site_name) is None:
            raise OwnershipError(record.site_name, kind="site")
        stamped = replace(record, updated_at=_now())
        return OwnershipRegistry(
            self.server_profile_id,
            tuple(
                stamped if item.owns_site(record.site_name) else item for item in self._records
            ),
        )

    def add_release(self, site_name: str, release: Release) -> OwnershipRegistry:
        """
        Append a release to a site's history and make it current.

        The release list *is* the rollback capability — rollback repoints to a previous entry —
        so losing it loses the ability to undo, not merely some history.

        TAGS: ownership-registry, deployment, rollback
        """
        return self.update(self.require(site_name).with_release(release))

    def set_health(self, site_name: str, health: HealthState) -> OwnershipRegistry:
        """
        Record the last observed health of a deployed site.

        TAGS: ownership-registry, health-check
        """
        return self.update(self.require(site_name).with_health(health))

    def release_claim(self, site_name: str) -> OwnershipRegistry:
        """
        Drop a site's claim, for use in the same transaction that removes the objects.

        Removing the objects without removing the claim leaves the registry asserting ownership of
        something that no longer exists, and the drift check would then report a phantom forever.

        TAGS: ownership-registry, drift-detection, invariant
        """
        self.require(site_name)
        return OwnershipRegistry(
            self.server_profile_id,
            tuple(item for item in self._records if not item.owns_site(site_name)),
        )

    # -- drift --------------------------------------------------------------------------

    def detect_drift(self, snapshot: InventorySnapshot) -> tuple[DriftFinding, ...]:
        """
        Compare every claim against a live snapshot and report the differences.

        Nothing is corrected here, on purpose. A site of ours whose physical path changed means a
        human edited it, and silently putting it back would destroy whatever they were doing and
        hide that it ever happened. The `ownership-drift` preflight check surfaces these; what to
        do about them is the operator's call.

        TAGS: safety, drift-detection, ownership-registry, inventory
        """
        by_name = {site.name.lower(): site for site in snapshot.sites}
        findings: list[DriftFinding] = []

        for record in self._records:
            site = by_name.get(record.site_name.lower())
            if site is None:
                findings.append(
                    DriftFinding(
                        site_name=record.site_name,
                        field="existence",
                        recorded="present",
                        observed="not found on the server",
                    )
                )
                continue

            observed_pool = site.app_pool_name or ""
            if observed_pool and observed_pool.lower() != record.app_pool_name.lower():
                findings.append(
                    DriftFinding(
                        site_name=record.site_name,
                        field="app pool",
                        recorded=record.app_pool_name,
                        observed=observed_pool,
                    )
                )

            observed_path = normalize_windows_path(site.physical_path or "")
            expected_root = normalize_windows_path(str(record.deploy_root))
            if observed_path and not is_path_within(observed_path, expected_root):
                findings.append(
                    DriftFinding(
                        site_name=record.site_name,
                        field="physical path",
                        recorded=f"inside {expected_root}",
                        observed=observed_path,
                    )
                )

        return tuple(findings)


# --------------------------------------------------------------------------------------
# Persistence
# --------------------------------------------------------------------------------------


def _release_to_json(release: Release) -> dict[str, object]:
    """
    TAGS: serialization, json, deployment
    """
    return {
        "id": release.id,
        "path": str(release.path),
        "deployedAt": release.deployed_at.isoformat() if release.deployed_at else None,
        "artifactSha256": release.artifact_sha256,
        "sizeBytes": release.size_bytes,
        "notes": release.notes,
    }


def _release_from_json(raw: dict[str, object]) -> Release:
    """
    TAGS: serialization, json, deployment, defensive
    """
    stamp = raw.get("deployedAt")
    return Release(
        id=str(raw.get("id", "")),
        path=Path(str(raw.get("path", ""))),
        deployed_at=datetime.fromisoformat(str(stamp)) if stamp else None,
        artifact_sha256=str(raw.get("artifactSha256") or ""),
        size_bytes=int(raw.get("sizeBytes") or 0),
        notes=str(raw.get("notes") or ""),
    )


def _record_to_json(record: DeploymentRecord) -> dict[str, object]:
    """
    TAGS: serialization, json, ownership-registry
    """
    return {
        "serverProfileId": record.server_profile_id,
        "siteName": record.site_name,
        "appPoolName": record.app_pool_name,
        "deployRoot": str(record.deploy_root),
        "releases": [_release_to_json(release) for release in record.releases],
        "currentReleaseId": record.current_release_id,
        "health": record.health.value,
        "createdAt": record.created_at.isoformat() if record.created_at else None,
        "updatedAt": record.updated_at.isoformat() if record.updated_at else None,
        "toolVersion": record.tool_version,
    }


def _record_from_json(raw: dict[str, object]) -> DeploymentRecord:
    """
    TAGS: serialization, json, ownership-registry, defensive
    """
    created = raw.get("createdAt")
    updated = raw.get("updatedAt")
    releases_raw = raw.get("releases") or []
    if not isinstance(releases_raw, list):
        raise OwnershipError(str(raw.get("siteName", "?")), kind="record (releases is not a list)")

    return DeploymentRecord(
        server_profile_id=str(raw.get("serverProfileId", "")),
        site_name=str(raw.get("siteName", "")),
        app_pool_name=str(raw.get("appPoolName", "")),
        deploy_root=Path(str(raw.get("deployRoot", ""))),
        releases=tuple(_release_from_json(item) for item in releases_raw),
        current_release_id=(
            str(raw["currentReleaseId"]) if raw.get("currentReleaseId") else None
        ),
        health=HealthState(str(raw.get("health") or HealthState.UNKNOWN.value)),
        created_at=datetime.fromisoformat(str(created)) if created else None,
        updated_at=datetime.fromisoformat(str(updated)) if updated else None,
        tool_version=str(raw.get("toolVersion") or ""),
    )


def registry_to_json(registry: OwnershipRegistry) -> str:
    """
    Serialize a registry to the document stored on the server.

    Indented rather than compressed: an administrator who finds this file three years from now
    should be able to read it without tooling, which is most of why it is on the server at all.

    TAGS: serialization, json, ownership-registry
    """
    document = {
        "schemaVersion": REGISTRY_SCHEMA_VERSION,
        "serverProfileId": registry.server_profile_id,
        "records": [_record_to_json(record) for record in registry.records],
    }
    return json.dumps(document, indent=2) + "\n"


def registry_from_json(text: str, *, server_profile_id: str | None = None) -> OwnershipRegistry:
    """
    Parse a registry document.

    An unreadable registry raises rather than degrading to an empty one. "We own nothing" is the
    answer that permits every mutation, so it must never be produced by accident.

    TAGS: serialization, json, ownership-registry, safety
    """
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise OwnershipError(
            "registry", kind=f"document (not valid JSON: {error})"
        ) from error

    if not isinstance(document, dict):
        raise OwnershipError("registry", kind="document (expected an object at the top level)")

    found_version = str(document.get("schemaVersion", ""))
    if found_version.split(".")[0] != REGISTRY_SCHEMA_VERSION.split(".")[0]:
        raise OwnershipError(
            "registry",
            kind=(
                f"document (schema version {found_version!r} is not supported by this build, "
                f"which writes {REGISTRY_SCHEMA_VERSION!r})"
            ),
        )

    records_raw = document.get("records") or []
    if not isinstance(records_raw, list):
        raise OwnershipError("registry", kind="document (records is not a list)")

    return OwnershipRegistry(
        server_profile_id or str(document.get("serverProfileId", "")),
        tuple(_record_from_json(item) for item in records_raw),
    )


def load_registry(path: Path, *, server_profile_id: str) -> OwnershipRegistry:
    """
    Read a registry from disk, treating a missing file as a genuinely empty registry.

    Absent and unreadable are handled differently on purpose. A server this tool has never touched
    has no file, and an empty registry is the correct answer. A file that exists but will not
    parse means the answer is unknown, and `registry_from_json` raises rather than guessing.

    TAGS: ownership-registry, serialization, filesystem, defensive
    """
    if not path.is_file():
        return OwnershipRegistry(server_profile_id)
    return registry_from_json(
        path.read_text(encoding="utf-8-sig"), server_profile_id=server_profile_id
    )


def save_registry(registry: OwnershipRegistry, path: Path) -> None:
    """
    Write a registry to disk atomically.

    Written to a sibling temp file and moved into place, because a half-written registry read by
    the next run would parse as fewer claims than exist — and a claim this tool cannot see is an
    object it will decline to manage while still, on the server, being ours.

    TAGS: ownership-registry, serialization, filesystem, atomicity
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(registry_to_json(registry), encoding="utf-8")
    temporary.replace(path)


def merge_for_review(
    server: OwnershipRegistry, mirror: OwnershipRegistry
) -> tuple[OwnershipRegistry, Sequence[str]]:
    """
    Reconcile the server registry with the local mirror, preferring the server.

    The server copy wins every disagreement, because it is the one that saw the deployments. The
    mirror exists so a plan can be reviewed on a plane, not to be a second source of truth. Claims
    present only in the mirror are returned as warnings rather than merged in: they usually mean a
    deploy failed after the local write and before the remote one, which is worth a human's
    attention rather than silent adoption.

    TAGS: ownership-registry, drift-detection, cache
    """
    server_sites = {record.site_name.lower() for record in server.records}
    only_local = [
        record.site_name
        for record in mirror.records
        if record.site_name.lower() not in server_sites
    ]
    warnings = [
        f"{name}: claimed in the local mirror but absent from the server registry; "
        "a previous deployment may have failed part-way"
        for name in only_local
    ]
    return server, warnings

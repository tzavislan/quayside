"""
Saved projects on disk: one JSON file per site, in a directory that is safe to read aloud.

The sibling of `profiles.py`, and it follows the same three rules for the same reasons: the field
list written out is explicit and closed, a document carrying anything that looks like a secret is
refused rather than read past, and a malformed file is an error naming itself rather than an entry
that quietly disappears.

**One file per project, not one file holding all of them.** Two windows open on the same machine
saving different projects into one list would have the second write erase the first; separate
files cannot collide. And when a document is refused, the refusal names a file the operator can
move aside and reopen the application, rather than a single list they must now hand-edit around
with every other project inside it.

**The filename is the id.** `<id>.json`, with the id validated on the way in and cross-checked
against the filename on the way out. A copied file — `acme-www - Copy.json` — would otherwise
shadow the original in the list with nothing to say which was which.

**A project references a server; it never copies one.** `serverProfileId` is a lookup key into
`profiles.json`, so the credential and the connection details stay in exactly one place and a
project file has nothing worth stealing in it.

TAGS: deployment, project, configuration, serialization, json, filesystem, security, windows
LINKS:
- src/quayside/core/models/project_profile.py — DeploymentProfile, the shape stored here
- src/quayside/core/config/profiles.py — the server half, and SECRET_FIELD_NAMES shared with it
- src/quayside/core/credentials/store.py — where the secrets these files refuse to hold live
- src/quayside/core/errors.py — ConfigurationError, raised for every malformed document
- src/quayside/controllers/project_controller.py — the caller that loads, opens and deletes these
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from quayside.core.config.profiles import (
    APP_DIRECTORY_NAME,
    SECRET_FIELD_NAMES,
    slugify_profile_id,
)
from quayside.core.errors import ConfigurationError
from quayside.core.models import (
    DEFAULT_RELEASES_TO_RETAIN,
    BindingRequest,
    DeploymentProfile,
    SslFlags,
)
from quayside.core.models.project_profile import PROJECT_ID_PATTERN

__all__ = [
    "PROJECTS_DIRECTORY_NAME",
    "PROJECT_FILE_SUFFIX",
    "PROJECT_STORE_VERSION",
    "DeploymentProfileStore",
    "binding_from_dict",
    "binding_to_dict",
    "default_projects_root",
    "project_from_dict",
    "project_to_dict",
    "unique_project_id",
]

PROJECTS_DIRECTORY_NAME = "projects"
PROJECT_FILE_SUFFIX = ".json"

# Bumped when the envelope changes shape. A document written by a different version is refused by
# name rather than guessed at: a half-understood project is a deployment aimed at a site nobody
# chose, on a machine that is hosting other people's businesses.
PROJECT_STORE_VERSION = 1

_SEPARATORS = re.compile(r"[^a-z0-9]+")


def default_projects_root() -> Path:
    """
    The per-user directory saved projects are kept in.

    `%LOCALAPPDATA%` rather than `%APPDATA%`, matching the server profiles and the snapshot cache.
    The roaming profile follows a domain user onto every machine they sign into, and the site
    names and deployment paths of somebody else's production estate are not something to spread
    around a network by default.

    TAGS: deployment, project, filesystem, windows, security, defaults
    """
    base = os.environ.get("LOCALAPPDATA", "").strip()
    root = Path(base) if base else Path.home() / "AppData" / "Local"
    return root / APP_DIRECTORY_NAME / PROJECTS_DIRECTORY_NAME


def unique_project_id(display_name: str, existing: Iterable[str]) -> str:
    """
    A filename-safe project id derived from a display name that no saved project already uses.

    Collisions take a numeric suffix rather than a random one, because the id is the filename an
    operator will eventually see in Explorer: `acme-www-2` is answerable, a hash is not.

    TAGS: deployment, project, naming, normalization, invariant
    """
    taken = {str(value).strip().lower() for value in existing}
    base = slugify_profile_id(display_name)
    if base not in taken:
        return base
    for suffix in range(2, 1000):
        candidate = f"{base}-{suffix}"
        if candidate not in taken:
            return candidate
    raise ConfigurationError(
        f"Could not derive a unique project id from {display_name!r}: 999 saved projects already "
        "use that name. Give this project a more specific name."
    )


# --------------------------------------------------------------------------------------
# Serialization
# --------------------------------------------------------------------------------------


def binding_to_dict(binding: BindingRequest) -> dict[str, Any]:
    """
    Render one requested binding as the JSON object written to disk.

    TAGS: binding, serialization, json, ssl
    """
    return {
        "port": binding.port,
        "protocol": binding.protocol,
        "ip": binding.ip,
        "hostHeader": binding.host_header,
        "sslFlags": int(binding.ssl_flags),
        "certificateThumbprint": binding.certificate_thumbprint,
    }


def binding_from_dict(data: Mapping[str, Any]) -> BindingRequest:
    """
    Rebuild one requested binding from stored JSON.

    The `BindingRequest` constructor is the validator, and its refusal to represent a non-SNI
    HTTPS binding is the point: a hand-edited file that asks for one is rejected here rather than
    seizing the certificate for every other HTTPS site sharing that address.

    TAGS: binding, serialization, json, validation, sni, safety
    """
    if not isinstance(data, Mapping):
        raise ConfigurationError("A stored binding must be a JSON object.")
    try:
        return BindingRequest(
            port=int(data.get("port", 0)),
            protocol=str(data.get("protocol", "http")).strip() or "http",
            ip=str(data.get("ip", "*")).strip() or "*",
            host_header=str(data.get("hostHeader", "") or "").strip(),
            ssl_flags=SslFlags(int(data.get("sslFlags", SslFlags.IP_BASED))),
            certificate_thumbprint=str(data.get("certificateThumbprint", "") or "").strip(),
        )
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"A stored binding is malformed: {exc}") from exc


def _moment_to_text(moment: datetime | None) -> str:
    """
    Render a timestamp as ISO 8601 with its offset, or an empty string when there is none.

    TAGS: timestamp, serialization, json
    """
    return moment.isoformat() if moment is not None else ""


def _moment_from_text(label: str, value: Any) -> datetime | None:
    """
    Read a stored timestamp back, insisting it carries an offset.

    A trailing `Z` is translated first: `datetime.fromisoformat` on Python 3.10 does not accept
    it, and it is what a hand-edited file or another tool will most likely contain.

    A naive value is refused rather than assumed to be UTC. Assuming would silently reorder the
    saved-project list against profiles written on a machine in another timezone, and the visible
    symptom — "continue" reopening the wrong site — looks like anything but a parsing decision.

    TAGS: timestamp, timezone, serialization, validation
    """
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ConfigurationError(f"{label} is not an ISO 8601 timestamp: {value!r}") from exc
    if moment.tzinfo is None:
        raise ConfigurationError(
            f"{label} carries no UTC offset: {value!r}. Write it as 2026-08-17T09:30:00+00:00."
        )
    return moment


def project_to_dict(profile: DeploymentProfile) -> dict[str, Any]:
    """
    Render one project as the JSON object written to disk.

    The field list is explicit and closed. Dumping the dataclass generically would mean that
    adding a field to `DeploymentProfile` silently starts writing it here — which is exactly how
    something that should never have been persisted ends up in a cleartext file in the user's
    profile directory with nobody aware it is there.

    TAGS: deployment, project, serialization, json, security, invariant
    """
    return {
        "id": profile.id,
        "displayName": profile.display_name,
        "serverProfileId": profile.server_profile_id,
        "projectRoot": str(profile.project_root),
        "siteName": profile.site_name,
        "appPoolName": profile.app_pool_name,
        "deployRoot": str(profile.deploy_root),
        "hostHeader": profile.host_header,
        "bindings": [binding_to_dict(binding) for binding in profile.bindings],
        "nodeVersion": profile.node_version,
        "certificateThumbprint": profile.certificate_thumbprint,
        "releasesToRetain": profile.releases_to_retain,
        "createdAt": _moment_to_text(profile.created_at),
        "lastOpenedAt": _moment_to_text(profile.last_opened_at),
        "lastDeployedAt": _moment_to_text(profile.last_deployed_at),
    }


def project_from_dict(data: Mapping[str, Any]) -> DeploymentProfile:
    """
    Rebuild one project from stored JSON, refusing anything that carries a secret.

    Built through the `DeploymentProfile` constructor rather than around it, so a hand-edited file
    is held to the same invariants as one the interface wrote: a filename-safe id, a named server,
    a site and pool, and timestamps that carry an offset.

    TAGS: deployment, project, serialization, json, validation, security
    """
    if not isinstance(data, Mapping):
        raise ConfigurationError("A stored project must be a JSON object.")

    refuse_secret_fields(data)
    raw_bindings = data.get("bindings") or ()
    if isinstance(raw_bindings, (str, bytes)) or not isinstance(raw_bindings, Sequence):
        raise ConfigurationError("'bindings' must be a JSON list.")

    try:
        return DeploymentProfile(
            id=str(data.get("id", "")).strip(),
            display_name=str(data.get("displayName", "")).strip(),
            server_profile_id=str(data.get("serverProfileId", "")).strip(),
            project_root=Path(str(data.get("projectRoot", "")).strip()),
            site_name=str(data.get("siteName", "")).strip(),
            app_pool_name=str(data.get("appPoolName", "")).strip(),
            deploy_root=Path(str(data.get("deployRoot", "")).strip()),
            host_header=str(data.get("hostHeader", "") or "").strip(),
            bindings=tuple(binding_from_dict(entry) for entry in raw_bindings),
            node_version=str(data.get("nodeVersion", "") or "").strip(),
            certificate_thumbprint=str(data.get("certificateThumbprint", "") or "").strip(),
            releases_to_retain=int(data.get("releasesToRetain", DEFAULT_RELEASES_TO_RETAIN)),
            created_at=_moment_from_text("createdAt", data.get("createdAt")),
            last_opened_at=_moment_from_text("lastOpenedAt", data.get("lastOpenedAt")),
            last_deployed_at=_moment_from_text("lastDeployedAt", data.get("lastDeployedAt")),
        )
    except ConfigurationError:
        raise
    except (TypeError, ValueError) as exc:
        name = data.get("id") or data.get("displayName") or "<unnamed>"
        raise ConfigurationError(f"The stored project {name!r} is malformed: {exc}") from exc


def refuse_secret_fields(data: Any, trail: str = "") -> None:
    """
    Raise if a stored project carries any key, at any depth, that looks like it holds a secret.

    The same vocabulary the server profiles use, compared without case or separators, so
    `db_password`, `dbPassword` and `DBPASSWORD` are all caught. The walk goes through nested
    objects and lists because the obvious place somebody will paste one is inside an `env` block
    they added by hand.

    Refusing rather than reading past is the whole point: a project file sits in a per-user
    directory, is hand-editable, and gets pasted into support threads. Ignoring a password
    somebody added would leave it on disk indefinitely with nothing to say so.

    TAGS: deployment, project, security, secrets, validation, invariant
    """
    if isinstance(data, Mapping):
        for key, value in data.items():
            flattened = _SEPARATORS.sub("", str(key).lower())
            path = f"{trail}.{key}" if trail else str(key)
            if any(banned in flattened for banned in SECRET_FIELD_NAMES):
                raise ConfigurationError(
                    f"The stored project carries a {path!r} field. Project files are written to "
                    "disk in cleartext and must hold no secret: remove that field. Connection "
                    "passwords belong in Windows Credential Manager, and application environment "
                    "variables are collected per deployment rather than saved here."
                )
            refuse_secret_fields(value, path)
    elif isinstance(data, Sequence) and not isinstance(data, (str, bytes)):
        for index, value in enumerate(data):
            refuse_secret_fields(value, f"{trail}[{index}]")


# --------------------------------------------------------------------------------------
# The directory
# --------------------------------------------------------------------------------------


class DeploymentProfileStore:
    """
    The saved-project list, one JSON file per project under a single directory.

    Stateless between calls: `load` re-reads the directory every time rather than caching. The
    files are small, hand-editable, and may be changed by a second instance of the application
    while this one is open — and a cached list would offer to redeploy a project that has been
    deleted.

    TAGS: deployment, project, configuration, filesystem, json, source-of-truth
    LINKS:
    - src/quayside/controllers/project_controller.py — owns one of these per session
    """

    def __init__(self, root: Path | None = None) -> None:
        self._root = Path(root) if root is not None else default_projects_root()

    @property
    def root(self) -> Path:
        """
        The directory project files are read from and written to.

        TAGS: deployment, project, filesystem
        """
        return self._root

    @property
    def exists(self) -> bool:
        """
        True once the project directory has been created, which happens on the first save.

        TAGS: deployment, project, filesystem
        """
        return self._root.is_dir()

    def path_for(self, project_id: str) -> Path:
        """
        The file one project is stored in, without asserting that it exists.

        The id is validated first. It arrives from a caller and is about to be joined onto a
        directory path, so an id carrying a separator would write outside the store entirely.

        TAGS: deployment, project, filesystem, path, validation
        """
        cleaned = str(project_id).strip()
        if not cleaned:
            raise ConfigurationError("A project id must not be empty.")
        if not PROJECT_ID_PATTERN.match(cleaned):
            raise ConfigurationError(
                f"{project_id!r} is not a usable project id: it must be lowercase, hyphenated, "
                "and free of path separators, because it names a file in the project store."
            )
        return self._root / f"{cleaned}{PROJECT_FILE_SUFFIX}"

    def load(self) -> tuple[DeploymentProfile, ...]:
        """
        Read every saved project, most recently opened first.

        A missing directory is an empty list, not an error: that is what a first run looks like.
        A file that exists and cannot be understood *is* an error naming that file, because the
        remedy is to go and look at it, and the alternative is a launch screen that quietly
        forgets a site somebody spent an afternoon configuring.

        TAGS: deployment, project, configuration, json, filesystem, error-handling
        """
        if not self._root.is_dir():
            return ()
        try:
            files = sorted(
                path for path in self._root.iterdir()
                if path.is_file() and path.suffix.lower() == PROJECT_FILE_SUFFIX
            )
        except OSError as exc:
            raise ConfigurationError(
                f"The saved projects in {self._root} could not be listed: {exc}"
            ) from exc

        projects = [self._read_file(path) for path in files]
        projects.sort(key=lambda project: project.recency, reverse=True)
        return tuple(projects)

    def _read_file(self, path: Path) -> DeploymentProfile:
        """
        Parse one project file, naming it in every failure it can produce.

        The id is cross-checked against the filename. A duplicated file — the `- Copy.json` an
        operator makes before editing something — would otherwise appear twice in the list under
        one name, and saving either would silently overwrite the original.

        TAGS: deployment, project, serialization, failure-messages, error-handling
        """
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigurationError(
                f"The saved project at {path} could not be read: {exc}"
            ) from exc

        if not isinstance(payload, Mapping):
            raise ConfigurationError(f"The saved project at {path} is not a JSON object.")

        version = payload.get("version")
        if version != PROJECT_STORE_VERSION:
            raise ConfigurationError(
                f"The saved project at {path} declares version {version!r}, and this build writes "
                f"version {PROJECT_STORE_VERSION}."
            )

        entry = payload.get("project")
        if not isinstance(entry, Mapping):
            raise ConfigurationError(f"The saved project at {path} carries no 'project' object.")

        try:
            profile = project_from_dict(entry)
        except ConfigurationError as exc:
            raise ConfigurationError(
                f"The saved project at {path} could not be read: {exc}"
            ) from exc

        if profile.id != path.stem:
            raise ConfigurationError(
                f"The saved project at {path} declares the id {profile.id!r}, which does not match "
                f"its filename. Rename the file to {profile.id}{PROJECT_FILE_SUFFIX}, or give the "
                "project inside it a different id."
            )
        return profile

    def get(self, project_id: str) -> DeploymentProfile | None:
        """
        The saved project with this id, or None when there is no file for it.

        TAGS: deployment, project, lookup
        """
        path = self.path_for(project_id)
        return self._read_file(path) if path.is_file() else None

    def save(self, profile: DeploymentProfile) -> DeploymentProfile:
        """
        Write one project, replacing whatever was stored under its id, and return what was saved.

        `created_at` is stamped here when the profile has none, so a caller building a profile by
        hand does not have to remember to — and so a project always sorts somewhere rather than
        falling to the bottom of the list forever.

        The write goes to a temporary file in the same directory and is moved into place with
        `os.replace`, which is atomic on Windows and on POSIX alike. The interface saves on every
        edit, and a half-written project read at the next launch would leave an operator staring
        at an error about a site they had just finished setting up.

        TAGS: deployment, project, serialization, json, filesystem, windows
        """
        stamped = (
            profile if profile.created_at is not None
            else _with_created_at(profile, datetime.now(timezone.utc))
        )
        document = {"version": PROJECT_STORE_VERSION, "project": project_to_dict(stamped)}
        text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"

        path = self.path_for(stamped.id)
        self._root.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        try:
            temporary.write_text(text, encoding="utf-8")
            os.replace(temporary, path)
        except OSError as exc:
            temporary.unlink(missing_ok=True)
            raise ConfigurationError(f"The project could not be written to {path}: {exc}") from exc
        return stamped

    def delete(self, project_id: str) -> bool:
        """
        Remove one project file, reporting whether there was one to remove.

        Deleting a project deletes nothing on any server. The site, its app pool and every release
        it deployed stay exactly where they are; what is discarded is this machine's memory of how
        to redeploy it. Any interface offering this has to say so.

        TAGS: deployment, project, filesystem, safety
        """
        path = self.path_for(project_id)
        if not path.is_file():
            return False
        try:
            path.unlink()
        except OSError as exc:
            raise ConfigurationError(f"The project at {path} could not be removed: {exc}") from exc
        return True

    def most_recent(self) -> DeploymentProfile | None:
        """
        The project that was opened most recently, or None when nothing is saved.

        TAGS: deployment, project, lookup, timestamp
        """
        projects = self.load()
        return projects[0] if projects else None

    def mark_opened(
        self, profile: DeploymentProfile, moment: datetime | None = None
    ) -> DeploymentProfile:
        """
        Stamp a project as opened and persist it, returning the stamped copy.

        TAGS: deployment, project, timestamp, record
        """
        return self.save(profile.opened(moment))

    def mark_deployed(
        self, profile: DeploymentProfile, moment: datetime | None = None
    ) -> DeploymentProfile:
        """
        Stamp a project as deployed and persist it, returning the stamped copy.

        TAGS: deployment, project, timestamp, record
        """
        return self.save(profile.deployed(moment))


def _with_created_at(profile: DeploymentProfile, moment: datetime) -> DeploymentProfile:
    """
    A copy of a profile carrying a creation timestamp.

    TAGS: deployment, project, timestamp, immutability
    """
    return replace(profile, created_at=moment)

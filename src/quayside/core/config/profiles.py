"""
Saved deployment targets on disk, in a file that is safe to read aloud.

A profile records where a server is, who connects, over which channel, and with what timeouts.
It records **no secret**. The password lives in Windows Credential Manager and is looked up by
`credential_lookup_key`; the SSH key lives on disk and is named by path. That split is the whole
design of this module, and it is enforced in both directions: nothing here writes a field that
could hold a secret, and `load` refuses a file that has grown one, rather than reading past it.

The refusal on load matters more than it looks. This file is hand-editable, sits in a per-user
directory, and gets pasted into support threads. Someone will eventually try `"password": "..."`
in it because that is what most tools want. Reading it and ignoring it would leave that secret on
disk forever with nothing to say so; refusing names the key and tells them where it belongs.

A malformed entry is an error, not a skip. Silently dropping one leaves an operator looking at a
list with a target missing — and the neighbouring target selected instead, which on a box shared
with nine live sites is the wrong server, not merely a missing one.

Writes are atomic: a temporary file in the same directory, then `os.replace`. The interface saves
this file on every edit, and a half-written profile list read at the next launch would be an
outage in the tool with no way to tell what happened.

TAGS: server-profile, configuration, serialization, json, filesystem, security, windows
LINKS:
- src/quayside/core/models/server.py — ServerProfile and ConnectionSettings, the shapes stored here
- src/quayside/core/credentials/store.py — where the password this file refuses to hold lives
- src/quayside/core/errors.py — ConfigurationError, raised for every malformed document
- src/quayside/core/inventory/cache.py — the sibling per-user store, and the %LOCALAPPDATA% rule
- src/quayside/controllers/connection_controller.py — the caller that loads and saves profiles
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from quayside.core.errors import ConfigurationError
from quayside.core.models import (
    DEFAULT_SSH_PORT,
    DEFAULT_WINRM_HTTP_PORT,
    ConnectionSettings,
    ServerProfile,
    TransportKind,
)

__all__ = [
    "APP_DIRECTORY_NAME",
    "PROFILES_FILENAME",
    "PROFILE_STORE_VERSION",
    "SECRET_FIELD_NAMES",
    "ProfileStore",
    "connection_from_dict",
    "connection_to_dict",
    "default_profiles_path",
    "profile_from_dict",
    "profile_to_dict",
    "slugify_profile_id",
    "unique_profile_id",
]

APP_DIRECTORY_NAME = "quayside"
PROFILES_FILENAME = "profiles.json"

# Bumped when the envelope changes shape. A document written by a different version is refused by
# name rather than guessed at, for the same reason the snapshot cache refuses one: a
# half-understood profile is a connection to a server nobody chose.
PROFILE_STORE_VERSION = 1

# Keys that must never appear on a stored profile. Compared case-insensitively and without
# separators, so `ssh_password`, `sshPassword` and `SSHPASSWORD` are all caught.
SECRET_FIELD_NAMES = (
    "password",
    "passphrase",
    "secret",
    "privatekey",
    "keymaterial",
    "token",
    "apikey",
)

_SEPARATORS = re.compile(r"[^a-z0-9]+")
_ID_MAX_CHARS = 48


def default_profiles_path() -> Path:
    """
    The per-user file saved targets are kept in.

    `%LOCALAPPDATA%` rather than `%APPDATA%`, matching the snapshot cache: the roaming profile
    follows a domain user onto every machine they sign into, and the hostnames of somebody else's
    production servers are not something to spread around a network by default.

    TAGS: server-profile, filesystem, windows, security, defaults
    """
    base = os.environ.get("LOCALAPPDATA", "").strip()
    root = Path(base) if base else Path.home() / "AppData" / "Local"
    return root / APP_DIRECTORY_NAME / PROFILES_FILENAME


def slugify_profile_id(display_name: str) -> str:
    """
    Reduce a display name to a stable, filename-safe profile id.

    Ids appear in journal entries, in cache filenames and in the ownership registry, so they are
    ASCII, lowercase and hyphenated rather than whatever the operator typed.

    TAGS: server-profile, naming, normalization
    """
    cleaned = _SEPARATORS.sub("-", display_name.strip().lower()).strip("-")
    return cleaned[:_ID_MAX_CHARS] or "server"


def unique_profile_id(display_name: str, existing: Iterable[str]) -> str:
    """
    A profile id derived from a display name that no existing profile already uses.

    Collisions get a numeric suffix rather than a random one, because the id ends up in file
    names and journal entries that a human reads: `web-01-2` is answerable, a hash is not.

    TAGS: server-profile, naming, normalization, invariant
    """
    taken = {value.strip().lower() for value in existing}
    base = slugify_profile_id(display_name)
    if base not in taken:
        return base
    for suffix in range(2, 1000):
        candidate = f"{base}-{suffix}"
        if candidate not in taken:
            return candidate
    raise ConfigurationError(
        f"Could not derive a unique profile id from {display_name!r}: 999 profiles already use "
        "that name. Give this target a more specific display name."
    )


# --------------------------------------------------------------------------------------
# Serialization
# --------------------------------------------------------------------------------------


def connection_to_dict(settings: ConnectionSettings) -> dict[str, Any]:
    """
    Render connection timeouts and retry policy as JSON-safe values.

    TAGS: connection-settings, serialization, json
    """
    return {
        "connectTimeoutSeconds": settings.connect_timeout_seconds,
        "commandTimeoutSeconds": settings.command_timeout_seconds,
        "retryAttempts": settings.retry_attempts,
        "retryBackoffSeconds": settings.retry_backoff_seconds,
        "backoffMultiplier": settings.backoff_multiplier,
        "keepaliveSeconds": settings.keepalive_seconds,
    }


def connection_from_dict(data: Mapping[str, Any] | None) -> ConnectionSettings:
    """
    Rebuild connection settings from stored JSON, defaulting anything absent.

    Every field is optional on the way in. A profile written by an earlier build must keep
    working, and `ConnectionSettings` already validates whatever does arrive.

    TAGS: connection-settings, serialization, json, defaults, defensive
    """
    if not data:
        return ConnectionSettings()
    try:
        return ConnectionSettings(
            connect_timeout_seconds=float(data.get("connectTimeoutSeconds", 15.0)),
            command_timeout_seconds=float(data.get("commandTimeoutSeconds", 600.0)),
            retry_attempts=int(data.get("retryAttempts", 2)),
            retry_backoff_seconds=float(data.get("retryBackoffSeconds", 2.0)),
            backoff_multiplier=float(data.get("backoffMultiplier", 2.0)),
            keepalive_seconds=float(data.get("keepaliveSeconds", 30.0)),
        )
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"The stored connection settings are malformed: {exc}") from exc


def profile_to_dict(profile: ServerProfile) -> dict[str, Any]:
    """
    Render one profile as the JSON object written to disk.

    The field list is explicit and closed. Serializing the dataclass generically would mean that
    adding a field to `ServerProfile` silently starts writing it here — which is exactly how a
    secret ends up in a cleartext file that nobody thought to re-check.

    TAGS: server-profile, serialization, json, security, invariant
    """
    return {
        "id": profile.id,
        "displayName": profile.display_name,
        "host": profile.host,
        "username": profile.username,
        "sshPort": profile.ssh_port,
        "winrmPort": profile.winrm_port,
        "transport": profile.transport.value,
        "sshKeyPath": str(profile.ssh_key_path) if profile.ssh_key_path else "",
        "useStoredCredential": profile.use_stored_credential,
        "credentialKey": profile.credential_key or "",
        "connection": connection_to_dict(profile.connection),
    }


def profile_from_dict(data: Mapping[str, Any]) -> ServerProfile:
    """
    Rebuild one profile from stored JSON, refusing anything that carries a secret.

    The `ServerProfile` constructor is the validator: it rejects an empty id or host, an
    out-of-range port, and an `ssh_key_path` holding inlined key material. Building through it
    rather than around it means a hand-edited file is held to the same invariants as one the
    interface wrote.

    TAGS: server-profile, serialization, json, validation, security
    """
    if not isinstance(data, Mapping):
        raise ConfigurationError("A stored profile must be a JSON object.")

    _refuse_secret_fields(data)
    key_path = str(data.get("sshKeyPath", "") or "").strip()
    try:
        return ServerProfile(
            id=str(data.get("id", "")).strip(),
            display_name=str(data.get("displayName", "")).strip(),
            host=str(data.get("host", "")).strip(),
            username=str(data.get("username", "")).strip(),
            ssh_port=int(data.get("sshPort", DEFAULT_SSH_PORT)),
            winrm_port=int(data.get("winrmPort", DEFAULT_WINRM_HTTP_PORT)),
            transport=_transport_from(str(data.get("transport", TransportKind.AUTO.value))),
            ssh_key_path=Path(key_path) if key_path else None,
            use_stored_credential=bool(data.get("useStoredCredential", True)),
            credential_key=str(data.get("credentialKey", "") or "").strip() or None,
            connection=connection_from_dict(data.get("connection")),
        )
    except ConfigurationError:
        raise
    except (TypeError, ValueError) as exc:
        name = data.get("id") or data.get("displayName") or "<unnamed>"
        raise ConfigurationError(f"The stored profile {name!r} is malformed: {exc}") from exc


def _transport_from(value: str) -> TransportKind:
    """
    Read a stored transport name, naming the valid values when it is not one of them.

    TAGS: transport, serialization, validation, failure-messages
    """
    try:
        return TransportKind(value.strip().lower())
    except ValueError as exc:
        valid = ", ".join(kind.value for kind in TransportKind)
        raise ConfigurationError(
            f"{value!r} is not a transport this build knows. Use one of: {valid}."
        ) from exc


def _refuse_secret_fields(data: Mapping[str, Any]) -> None:
    """
    Raise if a stored profile carries a key that looks like it holds a secret.

    Comparison ignores case and separators, so `ssh_password` and `sshPassword` are both caught.
    A profile file is hand-editable and gets pasted into support threads; reading past a password
    somebody added would leave it on disk indefinitely with nothing to say so.

    TAGS: server-profile, security, secrets, validation, invariant
    """
    for key in data:
        flattened = _SEPARATORS.sub("", str(key).lower())
        for banned in SECRET_FIELD_NAMES:
            if banned in flattened:
                raise ConfigurationError(
                    f"The stored profile carries a {key!r} field. Profiles are written to disk in "
                    "cleartext and must hold no secret: remove that field, and store the password "
                    "with the Connections page, which writes it to Windows Credential Manager."
                )


# --------------------------------------------------------------------------------------
# The file
# --------------------------------------------------------------------------------------


class ProfileStore:
    """
    The saved-target list, read from and written to one JSON file.

    Stateless between calls: `load` reads the file every time rather than caching, because the
    file is small, hand-editable, and may be changed by a second instance of the application while
    this one is open. A cached list would show a target that is no longer there.

    TAGS: server-profile, configuration, filesystem, json, source-of-truth
    LINKS:
    - src/quayside/controllers/connection_controller.py — owns one of these per session
    """

    def __init__(self, path: Path | None = None) -> None:
        self._path = Path(path) if path is not None else default_profiles_path()

    @property
    def path(self) -> Path:
        """
        The file profiles are read from and written to.

        TAGS: server-profile, filesystem
        """
        return self._path

    @property
    def exists(self) -> bool:
        """
        True when the profile file has been written at least once.

        TAGS: server-profile, filesystem
        """
        return self._path.is_file()

    def load(self) -> tuple[ServerProfile, ...]:
        """
        Read every saved profile, in the order they were written.

        A missing file is an empty list, not an error: that is what a first run looks like. A file
        that exists and cannot be understood *is* an error, naming the path, because the remedy is
        to look at it and the alternative is an interface that quietly forgets a target.

        TAGS: server-profile, configuration, json, filesystem, error-handling
        """
        if not self._path.is_file():
            return ()

        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigurationError(
                f"The saved server profiles at {self._path} could not be read: {exc}"
            ) from exc

        if not isinstance(payload, Mapping):
            raise ConfigurationError(
                f"The saved server profiles at {self._path} are not a JSON object."
            )

        version = payload.get("version")
        if version != PROFILE_STORE_VERSION:
            raise ConfigurationError(
                f"The saved server profiles at {self._path} declare version {version!r}, and this "
                f"build writes version {PROFILE_STORE_VERSION}."
            )

        entries = payload.get("profiles")
        if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
            raise ConfigurationError(
                f"The saved server profiles at {self._path} carry no 'profiles' list."
            )

        return tuple(self._read_entry(index, entry) for index, entry in enumerate(entries))

    def _read_entry(self, index: int, entry: Any) -> ServerProfile:
        """
        Parse one entry, naming its position when it cannot be read.

        The index is in the message because a malformed entry usually has no usable id or name to
        identify it by, and "the third profile" is something an operator can find in the file.

        TAGS: server-profile, serialization, failure-messages, error-handling
        """
        try:
            return profile_from_dict(entry)
        except ConfigurationError as exc:
            raise ConfigurationError(
                f"Profile {index + 1} in {self._path} could not be read: {exc}"
            ) from exc

    def save(self, profiles: Sequence[ServerProfile]) -> None:
        """
        Write the whole profile list, replacing whatever is there.

        The write goes to a temporary file in the same directory and is then moved into place with
        `os.replace`, which is atomic on Windows and on POSIX alike. The interface saves on every
        edit, and a half-written list read at the next launch would leave the operator with no
        targets and no explanation.

        TAGS: server-profile, serialization, json, filesystem, windows
        """
        document = {
            "version": PROFILE_STORE_VERSION,
            "profiles": [profile_to_dict(profile) for profile in profiles],
        }
        text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"

        self._path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._path.with_name(self._path.name + ".tmp")
        try:
            temporary.write_text(text, encoding="utf-8")
            os.replace(temporary, self._path)
        except OSError as exc:
            temporary.unlink(missing_ok=True)
            raise ConfigurationError(
                f"The server profiles could not be written to {self._path}: {exc}"
            ) from exc

    def upsert(self, profile: ServerProfile) -> tuple[ServerProfile, ...]:
        """
        Add a profile, or replace the one already saved under its id, and return the new list.

        Replacement keeps the original position. A list that reordered itself whenever a target
        was edited would move the row under the operator's cursor.

        TAGS: server-profile, configuration, immutability
        """
        current = list(self.load())
        for index, existing in enumerate(current):
            if existing.id == profile.id:
                current[index] = profile
                break
        else:
            current.append(profile)
        self.save(current)
        return tuple(current)

    def delete(self, profile_id: str) -> tuple[ServerProfile, ...]:
        """
        Remove the profile with this id and return what is left.

        Removing an id that is not there rewrites the file unchanged rather than raising: the
        caller wanted it gone, and it is.

        TAGS: server-profile, configuration, immutability, defensive
        """
        remaining = tuple(p for p in self.load() if p.id != profile_id)
        self.save(remaining)
        return remaining

    def get(self, profile_id: str) -> ServerProfile | None:
        """
        The saved profile with this id, or None when there is none.

        TAGS: server-profile, lookup
        """
        return next((p for p in self.load() if p.id == profile_id), None)

"""
On-disk settings: the saved deployment targets, and the guarantee that they hold no secret.

One store, `ProfileStore`, over one JSON file in the user's local application data. A profile
says where a server is and how to reach it; the password lives in Windows Credential Manager and
the SSH key lives on disk, both referenced rather than copied.

Import from this package rather than from `profiles`, so the module can be split later without a
repo-wide edit.

TAGS: configuration, server-profile, package, re-export
LINKS:
- src/quayside/core/config/README.md — the file format and the no-secrets rule
- src/quayside/core/config/profiles.py — the implementation these names come from
- src/quayside/core/credentials/store.py — where the secrets this file refuses to hold live
- src/quayside/core/models/server.py — ServerProfile, the shape being stored
"""

from quayside.core.config.profiles import (
    APP_DIRECTORY_NAME,
    PROFILE_STORE_VERSION,
    PROFILES_FILENAME,
    SECRET_FIELD_NAMES,
    ProfileStore,
    connection_from_dict,
    connection_to_dict,
    default_profiles_path,
    profile_from_dict,
    profile_to_dict,
    slugify_profile_id,
    unique_profile_id,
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

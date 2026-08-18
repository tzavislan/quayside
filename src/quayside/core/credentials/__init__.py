"""
Secrets: where they are kept, what may be kept there, and what may never be.

One class, `CredentialStore`, wrapping Windows Credential Manager through `keyring`. It holds
passwords and nothing else — an SSH private key is referenced by path because a Credential
Manager blob is capped near 1280 characters and a key does not fit, failing with a message that
explains nothing.

Import from this package rather than from `store`, so the module can be split later without a
repo-wide edit.

TAGS: credentials, keyring, security, package, re-export
LINKS:
- src/quayside/core/credentials/README.md — what is stored, what is refused, and why
- src/quayside/core/credentials/store.py — the implementation these names come from
- src/quayside/core/config/profiles.py — the cleartext file this exists to keep secrets out of
- src/quayside/core/errors.py — CredentialError, the single failure type this package raises
"""

from quayside.core.credentials.store import (
    FAIL_BACKEND_MODULE,
    MAX_SECRET_CHARS,
    PRIVATE_KEY_MARKERS,
    SERVICE_NAME,
    CredentialStore,
    KeyringBackend,
    scrub,
    validate_secret,
)

__all__ = [
    "FAIL_BACKEND_MODULE",
    "MAX_SECRET_CHARS",
    "PRIVATE_KEY_MARKERS",
    "SERVICE_NAME",
    "CredentialStore",
    "KeyringBackend",
    "scrub",
    "validate_secret",
]

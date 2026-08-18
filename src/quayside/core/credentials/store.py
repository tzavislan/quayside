"""
Passwords in Windows Credential Manager, and the two things that must never go in beside them.

A `ServerProfile` is written to disk as cleartext JSON, so it holds only a *reference* to a
secret. This module is the other half of that arrangement: the reference resolves here, at connect
time, and the secret exists in memory for as long as one connection takes.

**Only passwords are stored.** A Credential Manager blob is capped near 1280 characters, and an
SSH private key is several times that. Writing one produces `The stub received bad data` — an
error from deep inside the DPAPI plumbing that names neither the field nor the limit, and which
has cost people an afternoon more than once. So a key is referenced by path, always, and
`validate_secret` refuses anything carrying a PEM or OpenSSH header before the backend can
produce that message. The length ceiling is enforced here for the same reason: our refusal names
the limit and the actual length, and the operator learns something.

**No secret ever reaches a message.** Not an exception, not a log line, not a repr. That rule
extends to failures raised by the backend: `set_password` scrubs the secret out of any text it
propagates and suppresses the exception chain, because a controller writes `format_traceback` of
a failure into the log pane, and a chained backend error would carry its own text there with it.

The backend is injected and resolved lazily. `import keyring` probes the platform's credential
backends as a side effect of the import, which is not something the engine should do merely
because a module was loaded — and it lets the test suite substitute a fake with no real store
anywhere near it.

TAGS: credentials, keyring, security, secrets, windows, error-handling, validation
LINKS:
- src/quayside/core/models/server.py — credential_lookup_key, the key every entry is filed under
- src/quayside/core/config/profiles.py — the cleartext profile file this keeps secrets out of
- src/quayside/core/errors.py — CredentialError, the only failure this module raises
- src/quayside/core/transport/detect.py — TransportCredentials, where a retrieved password goes
- docs/server-prep.md — the key-based sshd setup that makes password storage optional
"""

from __future__ import annotations

from typing import Any, Protocol

from quayside.core.errors import CredentialError
from quayside.core.models import ServerProfile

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

# The Credential Manager service name every entry is filed under. Windows shows it in the
# "Generic Credentials" list, so it is the word an operator will look for when auditing what this
# tool left on their machine.
SERVICE_NAME = "quayside"

# A DPAPI-protected Credential Manager blob tops out near 2560 bytes, which is 1280 UTF-16 code
# units. Past that the write fails with "The stub received bad data" and nothing says why.
MAX_SECRET_CHARS = 1280

# Fragments that appear at the head of a private key in every format sshd accepts. A value
# carrying one of these is key material pasted into a password field.
PRIVATE_KEY_MARKERS = (
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN DSA PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
    "PuTTY-User-Key-File",
)

# keyring installs this backend when the platform offers no usable store — every call against it
# raises. Naming the module is the only reliable way to tell it apart from a real backend, since
# it implements the same interface and advertises itself the same way.
FAIL_BACKEND_MODULE = "keyring.backends.fail"

_REDACTION = "***"


class KeyringBackend(Protocol):
    """
    The three calls this module makes against a credential store.

    Declared as a protocol rather than taken as `Any` so a fake in the test suite is checked
    against the same shape the real backend satisfies, and so the dependency on `keyring` is one
    import inside one function rather than a type spread through the module.

    TAGS: credentials, keyring, value-object
    """

    def get_password(self, service_name: str, username: str) -> str | None:
        """
        Return the stored secret, or None when there is no entry.

        TAGS: credentials, keyring, lookup
        """
        ...

    def set_password(self, service_name: str, username: str, password: str) -> None:
        """
        Write a secret, replacing whatever was filed under the same pair.

        TAGS: credentials, keyring
        """
        ...

    def delete_password(self, service_name: str, username: str) -> None:
        """
        Remove an entry, raising when there is none to remove.

        TAGS: credentials, keyring
        """
        ...


def scrub(text: str, secret: str) -> str:
    """
    Replace every occurrence of `secret` in `text` with a redaction marker.

    Applied to text that came from somewhere this module does not control, on the assumption that
    a backend may quote what it was handed. A short secret is left alone rather than redacted
    everywhere it coincidentally matches — blanking every `a` in a message would destroy the
    message and protect nothing, since a one-character secret is already lost.

    TAGS: credentials, security, sanitization, defensive
    """
    if len(secret) < 4:
        return text
    return text.replace(secret, _REDACTION)


def validate_secret(secret: str) -> None:
    """
    Raise `CredentialError` unless this value is something the credential store can hold.

    Three refusals, in the order that produces the most useful message. Empty, because an entry
    that exists and is blank reads as "a password is configured" and then fails authentication
    with a message about the credential rather than about the gap. Key material, because a private
    key belongs on disk and is referenced by path. Over-long, because the backend's own complaint
    about the blob ceiling names neither the limit nor the field.

    The value itself never appears in what this raises.

    TAGS: credentials, security, validation, secrets, keyring
    """
    if not secret:
        raise CredentialError(
            "Refusing to store an empty password. An empty entry looks like a configured "
            "credential and then fails to authenticate, which sends the operator looking in the "
            "wrong place. Remove the entry instead."
        )

    upper = secret.upper()
    if any(marker.upper() in upper for marker in PRIVATE_KEY_MARKERS):
        raise CredentialError(
            "Refusing to store private key material. Windows Credential Manager caps an entry "
            "near 1280 characters, so a key does not fit and the failure surfaces as 'The stub "
            "received bad data'. Point the profile's SSH key path at the key file instead; "
            "quayside reads keys by path and never copies them into the credential store."
        )

    if len(secret) > MAX_SECRET_CHARS:
        raise CredentialError(
            f"Refusing to store a {len(secret)}-character secret: Windows Credential Manager "
            f"entries are limited to about {MAX_SECRET_CHARS} characters, and a longer value is "
            "rejected by the backend with a message that names neither the limit nor the field."
        )


class CredentialStore:
    """
    Reads and writes one secret per profile, against Windows Credential Manager by default.

    Construct it with no arguments for the real store, or with a `backend` for a test. The
    backend is resolved on first use rather than in `__init__`, so building a controller — which
    every widget test does — never touches the platform's credential subsystem.

    Every failure leaves here as `CredentialError`. Callers above this layer have no reason to
    know that `keyring` exists, let alone which of its several error types a given platform
    raises.

    TAGS: credentials, keyring, security, windows, error-handling
    LINKS:
    - src/quayside/controllers/connection_controller.py — the one caller in the application
    """

    def __init__(self, backend: KeyringBackend | None = None, service: str = SERVICE_NAME) -> None:
        self._backend = backend
        self._service = service

    @property
    def service(self) -> str:
        """
        The Credential Manager service name entries are filed under.

        TAGS: credentials, keyring
        """
        return self._service

    @property
    def backend(self) -> KeyringBackend:
        """
        The credential backend, importing `keyring` and asking it for one on first use.

        TAGS: credentials, keyring, windows
        """
        if self._backend is None:
            self._backend = _default_backend()
        return self._backend

    @property
    def backend_name(self) -> str:
        """
        A short name for the backend in use, for a status line or a diagnostic report.

        TAGS: credentials, keyring, presentation
        """
        backend: Any = self.backend
        name = getattr(backend, "name", "") or type(backend).__name__
        return str(name)

    @property
    def is_usable(self) -> bool:
        """
        True when the platform offered a real credential store rather than the failing stub.

        keyring installs a backend that raises on every call when it finds nothing usable — on a
        headless Linux box with no keyring daemon, most often. Asking first lets the interface say
        so plainly instead of presenting a "store password" button that cannot work.

        TAGS: credentials, keyring, detection, defensive
        """
        try:
            backend = self.backend
        except CredentialError:
            return False
        return type(backend).__module__ != FAIL_BACKEND_MODULE

    # ----------------------------------------------------------------------------------
    # Entries, by key
    # ----------------------------------------------------------------------------------

    def get_password(self, key: str) -> str | None:
        """
        Return the secret filed under `key`, or None when there is no entry.

        TAGS: credentials, keyring, lookup, error-handling
        """
        _require_key(key)
        try:
            return self.backend.get_password(self._service, key)
        except CredentialError:
            raise
        except Exception as exc:
            raise CredentialError(
                f"Could not read the stored password for {key!r} from "
                f"{self._describe_backend()}: {exc}"
            ) from exc

    def set_password(self, key: str, secret: str) -> None:
        """
        Store `secret` under `key`, replacing any entry already there.

        The exception chain is deliberately suppressed on failure. A controller writes the full
        traceback of a failed operation into the log pane, and a chained backend error would carry
        its own text — possibly quoting what it was handed — into that log. The scrubbed message
        raised here says everything an operator can act on.

        TAGS: credentials, keyring, security, secrets, error-handling
        """
        _require_key(key)
        validate_secret(secret)
        try:
            self.backend.set_password(self._service, key, secret)
        except Exception as exc:
            detail = scrub(str(exc), secret)
            raise CredentialError(
                f"Could not store the password for {key!r} in {self._describe_backend()}: "
                f"{type(exc).__name__}: {detail}"
            ) from None

    def delete_password(self, key: str) -> bool:
        """
        Remove the entry under `key`, reporting whether there was one to remove.

        The entry is read before it is deleted so that "there was nothing there" is an answer
        rather than an exception: backends disagree about what they raise for a missing entry, and
        a caller clearing a credential should not have to catch the difference.

        TAGS: credentials, keyring, error-handling, defensive
        """
        _require_key(key)
        if self.get_password(key) is None:
            return False
        try:
            self.backend.delete_password(self._service, key)
        except CredentialError:
            raise
        except Exception as exc:
            raise CredentialError(
                f"Could not remove the stored password for {key!r} from "
                f"{self._describe_backend()}: {exc}"
            ) from exc
        return True

    def has_password(self, key: str) -> bool:
        """
        True when an entry exists under `key`.

        TAGS: credentials, keyring, lookup
        """
        return self.get_password(key) is not None

    # ----------------------------------------------------------------------------------
    # Entries, by profile
    # ----------------------------------------------------------------------------------

    def password_for(self, profile: ServerProfile) -> str | None:
        """
        The stored password for a profile, or None when it does not use one.

        `use_stored_credential` is honoured here rather than at the call site so that a profile
        configured for key authentication cannot accidentally have a stale password offered on
        its behalf — which, against a server that belongs to someone else, would mean
        authenticating as an identity the operator did not choose.

        TAGS: credentials, keyring, server-profile, security
        """
        if not profile.use_stored_credential:
            return None
        return self.get_password(profile.credential_lookup_key)

    def store_for(self, profile: ServerProfile, secret: str) -> None:
        """
        Store a password for a profile under its own lookup key.

        TAGS: credentials, keyring, server-profile
        """
        self.set_password(profile.credential_lookup_key, secret)

    def forget_for(self, profile: ServerProfile) -> bool:
        """
        Remove a profile's stored password, reporting whether there was one.

        TAGS: credentials, keyring, server-profile
        """
        return self.delete_password(profile.credential_lookup_key)

    def has_password_for(self, profile: ServerProfile) -> bool:
        """
        True when a password is on file for this profile.

        TAGS: credentials, keyring, server-profile, lookup
        """
        return self.has_password(profile.credential_lookup_key)

    def _describe_backend(self) -> str:
        """
        Name the backend in a failure message, without letting that lookup fail in turn.

        TAGS: credentials, keyring, failure-messages, defensive
        """
        try:
            return self.backend_name
        except Exception:
            return "the credential store"


def _require_key(key: str) -> None:
    """
    Reject an empty lookup key before it reaches a backend.

    An empty username is accepted by some backends and silently shared by every profile that
    passes one, which would hand one server's password to another.

    TAGS: credentials, validation, security, defensive
    """
    if not key or not key.strip():
        raise CredentialError(
            "A credential lookup key is required. ServerProfile.credential_lookup_key derives "
            "one from the profile id, so an empty key means the profile itself is malformed."
        )


def _default_backend() -> KeyringBackend:
    """
    Import `keyring` and return the backend it selected for this platform.

    Imported here rather than at module scope because the import itself probes the platform's
    credential subsystem, and neither a unit test with a fake nor a simulated session has any
    business doing that.

    TAGS: credentials, keyring, windows, error-handling
    """
    try:
        import keyring
    except ImportError as exc:
        raise CredentialError(
            "The 'keyring' package is not installed, so passwords cannot be stored or read. "
            "Install the project's dependencies, or configure the profile to authenticate with "
            "an SSH key instead."
        ) from exc
    return keyring.get_keyring()

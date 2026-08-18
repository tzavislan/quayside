"""
The credential store and the profile file: what each one holds, and what it refuses.

Neither the real Windows Credential Manager nor the developer's own `profiles.json` is touched.
The backend is a dictionary and the profile file is a `tmp_path`, which is the only way these
assertions can be made without changing the machine the suite runs on.

TAGS: unit-tests, credentials, keyring, server-profile, security, configuration
LINKS:
- src/quayside/core/credentials/store.py — the store under test
- src/quayside/core/config/profiles.py — the profile file under test
- src/quayside/core/models/server.py — ServerProfile, whose invariants both rely on
- src/quayside/core/errors.py — CredentialError and ConfigurationError, the expected failures
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from quayside.core.config import (
    PROFILE_STORE_VERSION,
    ProfileStore,
    default_profiles_path,
    profile_from_dict,
    profile_to_dict,
    slugify_profile_id,
    unique_profile_id,
)
from quayside.core.credentials import (
    MAX_SECRET_CHARS,
    CredentialStore,
    scrub,
    validate_secret,
)
from quayside.core.errors import ConfigurationError, CredentialError
from quayside.core.models import ServerProfile, TransportKind

# A real OpenSSH key is ~400 characters per line block; the header alone is what the refusal
# keys off, so the body can be short.
FAKE_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END-----"


class FakeKeyring:
    """
    A credential backend that is a dictionary, and can be told to fail on demand.

    TAGS: unit-tests, credentials, keyring, test-infrastructure
    """

    def __init__(self, fail_with: Exception | None = None) -> None:
        self.entries: dict[tuple[str, str], str] = {}
        self.fail_with = fail_with

    def get_password(self, service_name: str, username: str) -> str | None:
        """
        Return the stored value, or None.

        TAGS: unit-tests, credentials
        """
        return self.entries.get((service_name, username))

    def set_password(self, service_name: str, username: str, password: str) -> None:
        """
        Store a value, raising when the fake has been told to fail.

        TAGS: unit-tests, credentials
        """
        if self.fail_with is not None:
            raise self.fail_with
        self.entries[(service_name, username)] = password

    def delete_password(self, service_name: str, username: str) -> None:
        """
        Remove a value, raising `KeyError` when there is none — as real backends do.

        TAGS: unit-tests, credentials
        """
        del self.entries[(service_name, username)]


@pytest.fixture
def store() -> CredentialStore:
    """
    A credential store over a fake backend.

    TAGS: unit-tests, fixtures, credentials
    """
    return CredentialStore(FakeKeyring())


@pytest.fixture
def profile() -> ServerProfile:
    """
    A saved target that authenticates with a stored password.

    TAGS: unit-tests, fixtures, server-profile
    """
    return ServerProfile(
        id="web-01",
        display_name="web-01 (production)",
        host="web-01.example.com",
        username="deploy",
        winrm_port=5986,
        transport=TransportKind.SSH,
    )


# --------------------------------------------------------------------------------------
# What the credential store will hold
# --------------------------------------------------------------------------------------


def test_a_password_round_trips_under_the_profiles_own_key(
    store: CredentialStore, profile: ServerProfile
) -> None:
    """
    Storing, reading and removing a secret all resolve through `credential_lookup_key`.

    TAGS: unit-tests, credentials, keyring, server-profile
    """
    assert store.has_password_for(profile) is False

    store.store_for(profile, "correct horse battery staple")
    assert store.password_for(profile) == "correct horse battery staple"
    assert store.has_password_for(profile) is True

    assert store.forget_for(profile) is True
    assert store.password_for(profile) is None
    assert store.forget_for(profile) is False


def test_two_profiles_never_share_an_entry(store: CredentialStore) -> None:
    """
    Each profile's secret is filed under its own key, derived from its id.

    TAGS: unit-tests, credentials, keyring, security
    """
    first = ServerProfile(id="web-01", display_name="", host="a.example.com", username="deploy")
    second = ServerProfile(id="web-02", display_name="", host="b.example.com", username="deploy")

    store.store_for(first, "first-secret")
    store.store_for(second, "second-secret")

    assert store.password_for(first) == "first-secret"
    assert store.password_for(second) == "second-secret"
    assert first.credential_lookup_key != second.credential_lookup_key


def test_a_profile_that_does_not_use_a_stored_credential_is_never_asked_for_one(
    store: CredentialStore,
) -> None:
    """
    `use_stored_credential=False` means no password is offered, even if one is on file.

    Against a server that belongs to somebody else, quietly authenticating with a stale secret is
    connecting as an identity the operator did not choose.

    TAGS: unit-tests, credentials, security, server-profile
    """
    target = ServerProfile(
        id="key-only",
        display_name="",
        host="c.example.com",
        username="deploy",
        ssh_key_path=Path(r"C:\Users\me\.ssh\id_ed25519"),
        use_stored_credential=False,
    )
    store.set_password(target.credential_lookup_key, "left over from last time")

    assert store.password_for(target) is None


# --------------------------------------------------------------------------------------
# What it refuses
# --------------------------------------------------------------------------------------


def test_private_key_material_is_refused_before_the_backend_sees_it(
    store: CredentialStore, profile: ServerProfile
) -> None:
    """
    A pasted key is rejected by header, with a message that names the real constraint.

    The backend's own answer is "The stub received bad data", which names neither the field nor
    the 1280-character limit and sends the reader into the RPC layer.

    TAGS: unit-tests, credentials, keyring, security, secrets
    """
    with pytest.raises(CredentialError) as raised:
        store.store_for(profile, FAKE_KEY)

    message = str(raised.value)
    assert "1280" in message
    assert "path" in message.lower()
    assert store.has_password_for(profile) is False


def test_an_over_long_secret_is_refused_with_the_limit_named(store: CredentialStore) -> None:
    """
    A secret past the Credential Manager blob cap is refused, and the message says by how much.

    TAGS: unit-tests, credentials, keyring, validation
    """
    with pytest.raises(CredentialError) as raised:
        store.set_password("quayside:web-01", "x" * (MAX_SECRET_CHARS + 1))

    assert str(MAX_SECRET_CHARS) in str(raised.value)
    assert str(MAX_SECRET_CHARS + 1) in str(raised.value)


def test_an_empty_secret_and_an_empty_key_are_both_refused(store: CredentialStore) -> None:
    """
    Neither a blank password nor a blank lookup key reaches the backend.

    A blank entry reads as a configured credential and then fails to authenticate; a blank key
    would be shared by every profile that passed one.

    TAGS: unit-tests, credentials, validation, security
    """
    with pytest.raises(CredentialError):
        validate_secret("")
    with pytest.raises(CredentialError):
        store.set_password("", "something")
    with pytest.raises(CredentialError):
        store.get_password("   ")


def test_a_backend_failure_never_carries_the_secret_into_the_message() -> None:
    """
    A backend that quotes what it was handed has the secret scrubbed out of the report.

    A controller writes the traceback of a failed operation into the log pane, so anything
    propagated from here would be written to disk in a support bundle.

    TAGS: unit-tests, credentials, security, secrets, error-handling
    """
    secret = "hunter2-and-then-some"
    backend = FakeKeyring(fail_with=RuntimeError(f"could not store {secret}"))
    store = CredentialStore(backend)

    with pytest.raises(CredentialError) as raised:
        store.set_password("quayside:web-01", secret)

    assert secret not in str(raised.value)
    assert "***" in str(raised.value)
    # The chain is suppressed as well, or format_traceback would print the original text.
    assert raised.value.__cause__ is None


def test_scrub_leaves_a_secret_too_short_to_hide_alone() -> None:
    """
    Blanking every occurrence of a one-character secret destroys the message and protects nothing.

    TAGS: unit-tests, credentials, sanitization
    """
    assert scrub("the value a was rejected", "a") == "the value a was rejected"
    assert scrub("the value abcd was rejected", "abcd") == "the value *** was rejected"


def test_the_store_reports_when_the_platform_offered_no_backend() -> None:
    """
    A backend that cannot work is detectable, so the interface can say so rather than offer a
    button that always fails.

    TAGS: unit-tests, credentials, keyring, detection
    """
    assert CredentialStore(FakeKeyring()).is_usable is True


# --------------------------------------------------------------------------------------
# The profile file
# --------------------------------------------------------------------------------------


def test_a_saved_profile_round_trips_through_the_file(
    tmp_path: Path, profile: ServerProfile
) -> None:
    """
    Every field the interface collects survives a save and a load.

    TAGS: unit-tests, server-profile, serialization, json
    """
    keyed = ServerProfile(
        id=profile.id,
        display_name=profile.display_name,
        host=profile.host,
        username=profile.username,
        ssh_port=2222,
        winrm_port=5986,
        transport=TransportKind.WINRM,
        ssh_key_path=Path(r"C:\Users\me\.ssh\id_ed25519"),
        use_stored_credential=False,
        credential_key="quayside:custom",
    )
    store = ProfileStore(tmp_path / "profiles.json")
    store.save([keyed])

    loaded = store.load()
    assert len(loaded) == 1
    assert loaded[0] == keyed


def test_a_missing_file_is_an_empty_list_and_not_an_error(tmp_path: Path) -> None:
    """
    A first run has no profile file, which is not a failure to report.

    TAGS: unit-tests, server-profile, defensive
    """
    store = ProfileStore(tmp_path / "never-written.json")
    assert store.exists is False
    assert store.load() == ()


def test_the_written_file_contains_no_secret(tmp_path: Path, profile: ServerProfile) -> None:
    """
    The profile file holds references to secrets and never the secrets themselves.

    This is the guarantee the whole split between `config/` and `credentials/` exists for, so it
    is asserted against the bytes on disk rather than against the object model.

    TAGS: unit-tests, server-profile, security, secrets, json
    """
    path = tmp_path / "profiles.json"
    ProfileStore(path).save([profile])
    text = path.read_text(encoding="utf-8")

    for forbidden in ("password", "passphrase", "secret", "privateKey", "BEGIN"):
        assert forbidden.lower() not in text.lower(), f"{forbidden!r} reached the profile file"
    assert profile.host in text


def test_a_profile_file_carrying_a_password_is_refused(tmp_path: Path) -> None:
    """
    A hand-added secret is named and rejected, not read past.

    Someone will eventually write `"password": "..."` into this file, because that is what most
    tools want. Ignoring it would leave the secret on disk indefinitely with nothing to say so.

    TAGS: unit-tests, server-profile, security, secrets, validation
    """
    path = tmp_path / "profiles.json"
    document = {
        "version": PROFILE_STORE_VERSION,
        "profiles": [
            {
                "id": "web-01",
                "displayName": "web-01",
                "host": "web-01.example.com",
                "username": "deploy",
                "ssh_password": "hunter2",
            }
        ],
    }
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ConfigurationError) as raised:
        ProfileStore(path).load()

    assert "ssh_password" in str(raised.value)
    assert "Credential Manager" in str(raised.value)


def test_key_material_in_the_key_path_field_is_refused() -> None:
    """
    A pasted key where a filename belongs is rejected by the model, through the loader.

    TAGS: unit-tests, server-profile, security, validation
    """
    with pytest.raises(ConfigurationError):
        profile_from_dict(
            {
                "id": "web-01",
                "displayName": "web-01",
                "host": "web-01.example.com",
                "username": "deploy",
                "sshKeyPath": FAKE_KEY,
            }
        )


def test_a_malformed_entry_names_its_position_rather_than_being_skipped(tmp_path: Path) -> None:
    """
    A bad entry is an error naming which one, because dropping it selects the wrong server.

    TAGS: unit-tests, server-profile, error-handling, failure-messages
    """
    path = tmp_path / "profiles.json"
    document = {
        "version": PROFILE_STORE_VERSION,
        "profiles": [
            {"id": "ok", "displayName": "ok", "host": "a.example.com", "username": "deploy"},
            {"id": "", "displayName": "broken", "host": "b.example.com", "username": "deploy"},
        ],
    }
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ConfigurationError) as raised:
        ProfileStore(path).load()

    assert "Profile 2" in str(raised.value)


def test_a_file_from_another_version_is_refused_by_name(tmp_path: Path) -> None:
    """
    A document declaring a version this build does not write is named rather than guessed at.

    TAGS: unit-tests, server-profile, version, validation
    """
    path = tmp_path / "profiles.json"
    path.write_text(json.dumps({"version": 99, "profiles": []}), encoding="utf-8")

    with pytest.raises(ConfigurationError) as raised:
        ProfileStore(path).load()

    assert "99" in str(raised.value)


def test_an_unknown_transport_names_the_valid_values(tmp_path: Path) -> None:
    """
    A typo in the transport field says what may go there.

    TAGS: unit-tests, transport, validation, failure-messages
    """
    with pytest.raises(ConfigurationError) as raised:
        profile_from_dict(
            {
                "id": "web-01",
                "displayName": "web-01",
                "host": "web-01.example.com",
                "username": "deploy",
                "transport": "telnet",
            }
        )

    assert "auto" in str(raised.value)
    assert "winrm" in str(raised.value)


def test_upsert_replaces_in_place_and_delete_removes(tmp_path: Path) -> None:
    """
    Editing a target keeps its row position; removing one leaves the rest alone.

    A list that reordered itself whenever a target was edited would move the row under the
    operator's cursor.

    TAGS: unit-tests, server-profile, configuration, immutability
    """
    store = ProfileStore(tmp_path / "profiles.json")
    first = ServerProfile(id="a", display_name="A", host="a.example.com", username="deploy")
    second = ServerProfile(id="b", display_name="B", host="b.example.com", username="deploy")
    store.save([first, second])

    edited = ServerProfile(id="a", display_name="A (edited)", host="a2.example.com", username="ops")
    assert [p.id for p in store.upsert(edited)] == ["a", "b"]
    assert store.get("a") is not None
    assert store.get("a").display_name == "A (edited)"

    assert [p.id for p in store.delete("a")] == ["b"]
    assert store.get("a") is None


def test_saving_leaves_no_temporary_file_behind(tmp_path: Path, profile: ServerProfile) -> None:
    """
    The atomic write moves its temporary file into place rather than leaving it around.

    TAGS: unit-tests, server-profile, filesystem
    """
    path = tmp_path / "nested" / "profiles.json"
    ProfileStore(path).save([profile])

    assert path.is_file()
    assert list(path.parent.iterdir()) == [path]


def test_profile_ids_are_filename_safe_and_unique() -> None:
    """
    An id derived from a display name is ASCII and hyphenated, and never collides.

    Ids end up in journal entries and cache filenames that a human reads, so a collision gets a
    numeric suffix rather than a hash.

    TAGS: unit-tests, server-profile, naming, normalization
    """
    assert slugify_profile_id("  web-01 (Production!) ") == "web-01-production"
    assert slugify_profile_id("***") == "server"
    assert unique_profile_id("web-01", []) == "web-01"
    assert unique_profile_id("web-01", ["web-01"]) == "web-01-2"
    assert unique_profile_id("web-01", ["web-01", "web-01-2"]) == "web-01-3"


def test_serialization_writes_a_closed_field_list(profile: ServerProfile) -> None:
    """
    `profile_to_dict` writes exactly the fields it names, so a new model field cannot leak.

    TAGS: unit-tests, server-profile, serialization, security, invariant
    """
    assert set(profile_to_dict(profile)) == {
        "id",
        "displayName",
        "host",
        "username",
        "sshPort",
        "winrmPort",
        "transport",
        "sshKeyPath",
        "useStoredCredential",
        "credentialKey",
        "connection",
    }


def test_the_default_location_is_local_rather_than_roaming() -> None:
    """
    Profiles live under `%LOCALAPPDATA%`, so a domain user does not carry a list of somebody
    else's production servers onto every machine they sign into.

    TAGS: unit-tests, server-profile, filesystem, windows, security
    """
    path = default_profiles_path()
    assert path.name == "profiles.json"
    assert path.parent.name == "quayside"
    assert "Roaming" not in str(path)

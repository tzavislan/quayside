"""
Deployment profiles and the directory they live in: what is stored, and what is refused.

Every test here runs against a `tmp_path` directory, so the developer's own saved projects are
never read and never written. The four things pinned hardest are the four that would hurt: a
profile that carries a secret is refused rather than read past, a file that cannot be understood
names itself rather than vanishing from the list, the written document holds exactly the closed
field list, and a project id can never name a file outside the store.

TAGS: unit-tests, project, deployment, configuration, json, security, filesystem, timestamp
LINKS:
- src/quayside/core/models/project_profile.py — DeploymentProfile, the shape under test
- src/quayside/core/config/deployments.py — DeploymentProfileStore, the directory under test
- src/quayside/core/config/profiles.py — the server half, whose no-secrets rule this follows
- src/quayside/core/errors.py — ConfigurationError, raised for every malformed document
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath

import pytest

from quayside.core.config.deployments import (
    PROJECT_STORE_VERSION,
    DeploymentProfileStore,
    default_projects_root,
    project_to_dict,
    unique_project_id,
)
from quayside.core.errors import ConfigurationError
from quayside.core.models import BindingRequest, DeploymentProfile, EnvVar, SslFlags

MOMENT = datetime(2026, 8, 15, 9, 30, tzinfo=timezone.utc)

# The exact set of keys a stored project may carry. A new field on DeploymentProfile that starts
# being written without a decision would show up here first, which is the point.
EXPECTED_KEYS = {
    "id",
    "displayName",
    "serverProfileId",
    "projectRoot",
    "siteName",
    "appPoolName",
    "deployRoot",
    "hostHeader",
    "bindings",
    "nodeVersion",
    "certificateThumbprint",
    "releasesToRetain",
    "createdAt",
    "lastOpenedAt",
    "lastDeployedAt",
}


def make_profile(project_id: str = "acme-www", **overrides: object) -> DeploymentProfile:
    """
    A valid profile, with any field replaced by a keyword argument.

    TAGS: unit-tests, fixtures, project
    """
    fields: dict[str, object] = {
        "id": project_id,
        "display_name": "Acme marketing site",
        "server_profile_id": "web-01",
        "project_root": Path(r"C:\dev\acme-www"),
        "site_name": "acme-www",
        "app_pool_name": "acme-www",
        "deploy_root": Path(r"C:\sites\acme-www"),
        "host_header": "www.acme.example",
        "bindings": (BindingRequest(port=80, host_header="www.acme.example"),),
        "node_version": "20.11.1",
    }
    fields.update(overrides)
    return DeploymentProfile(**fields)  # type: ignore[arg-type]


@pytest.fixture
def store(tmp_path: Path) -> DeploymentProfileStore:
    """
    A store over a directory that exists only for this test.

    TAGS: unit-tests, fixtures, filesystem
    """
    return DeploymentProfileStore(tmp_path / "projects")


def write_document(store: DeploymentProfileStore, name: str, payload: object) -> Path:
    """
    Put a document into the store's directory by hand, the way an operator or another tool would.

    TAGS: unit-tests, test-infrastructure, json
    """
    store.root.mkdir(parents=True, exist_ok=True)
    path = store.root / name
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------------------
# The profile itself
# ---------------------------------------------------------------------------------------


def test_a_profile_records_the_site_and_references_the_server() -> None:
    """
    The two halves are joined by id, and the profile carries no connection detail of its own.

    TAGS: unit-tests, project, server-profile
    """
    profile = make_profile()
    assert profile.server_profile_id == "web-01"
    assert not hasattr(profile, "host")
    assert not hasattr(profile, "credential_key")
    assert profile.has_been_deployed is False
    assert profile.describe_last_deployed() == "never deployed"


@pytest.mark.parametrize("bad_id", ["", "Acme WWW", "acme_www", "../evil", r"c:\evil", "acme/www"])
def test_an_id_that_could_name_another_file_is_refused(bad_id: str) -> None:
    """
    The id names a file in the store, so anything with a separator or a case is rejected.

    TAGS: unit-tests, project, invariant, security, filesystem
    """
    with pytest.raises(ValueError, match="lowercase, hyphenated"):
        make_profile(bad_id)


@pytest.mark.parametrize(
    "field", ["display_name", "server_profile_id", "site_name", "app_pool_name"]
)
def test_the_fields_a_redeploy_cannot_do_without_are_required(field: str) -> None:
    """
    A profile missing any of these could not produce a deployment request at all.

    TAGS: unit-tests, project, validation
    """
    with pytest.raises(ValueError, match=field):
        make_profile(**{field: "   "})


def test_a_naive_timestamp_is_refused_because_it_would_sort_plausibly() -> None:
    """
    Recency decides which project "continue" reopens, so a value with no offset is rejected.

    TAGS: unit-tests, project, timestamp, timezone, invariant
    """
    with pytest.raises(ValueError, match="timezone-aware"):
        make_profile(last_opened_at=datetime(2026, 8, 15, 9, 30))


def test_at_least_one_release_must_be_retained() -> None:
    """
    Retaining none would leave a deployment with nothing to roll back to.

    TAGS: unit-tests, project, retention, rollback
    """
    with pytest.raises(ValueError, match="at least one release"):
        make_profile(releases_to_retain=0)


def test_stamping_returns_a_new_profile_and_leaves_the_original_alone() -> None:
    """
    The model is frozen, so `opened` and `deployed` copy rather than mutate.

    TAGS: unit-tests, project, immutability, timestamp
    """
    profile = make_profile()
    opened = profile.opened(MOMENT)
    deployed = opened.deployed(MOMENT + timedelta(hours=2))

    assert profile.last_opened_at is None
    assert opened.last_opened_at == MOMENT
    assert deployed.last_opened_at == MOMENT
    assert deployed.has_been_deployed is True
    assert "2026-08-15" in deployed.describe_last_deployed()
    assert profile.renamed("Acme, renamed").id == profile.id


def test_recency_falls_back_through_the_timestamps_it_has() -> None:
    """
    A project nobody has opened still sorts, at the bottom, rather than raising.

    TAGS: unit-tests, project, timestamp, comparison
    """
    assert make_profile(created_at=MOMENT).recency == MOMENT
    assert make_profile(last_deployed_at=MOMENT).recency == MOMENT
    assert make_profile().recency.year == 1970


def test_to_spec_carries_the_site_and_takes_the_environment_from_the_caller() -> None:
    """
    The profile describes the site; the environment is per run, and is never stored.

    TAGS: unit-tests, project, deployment-spec, environment, security
    """
    profile = make_profile()
    spec = profile.to_spec((EnvVar(name="DATABASE_URL", value="postgres://x"),))

    assert spec.server_profile_id == profile.server_profile_id
    assert spec.site_name == profile.site_name
    assert spec.app_pool_name == profile.app_pool_name
    assert spec.deploy_root == profile.deploy_root
    assert spec.host_header == profile.host_header
    assert spec.bindings == profile.bindings
    assert spec.node_version == profile.node_version
    assert spec.environment_mapping == {"DATABASE_URL": "postgres://x"}
    assert profile.to_spec().environment == ()
    assert "DATABASE_URL" not in json.dumps(project_to_dict(profile))


# ---------------------------------------------------------------------------------------
# The store: round trip
# ---------------------------------------------------------------------------------------


def test_a_missing_directory_is_a_first_run_and_not_an_error(
    store: DeploymentProfileStore,
) -> None:
    """
    Nothing saved yet is an empty list, which is what the launch screen shows an invitation for.

    TAGS: unit-tests, project, filesystem, defensive
    """
    assert store.exists is False
    assert store.load() == ()
    assert store.most_recent() is None
    assert store.get("acme-www") is None
    assert store.delete("acme-www") is False


def test_a_saved_project_comes_back_intact(store: DeploymentProfileStore) -> None:
    """
    One file per project, named by id, and every field survives the round trip.

    TAGS: unit-tests, project, serialization, json, filesystem
    """
    saved = store.save(make_profile())
    path = store.root / "acme-www.json"

    assert path.is_file()
    assert store.load() == (saved,)
    assert store.get("acme-www") == saved
    assert saved.created_at is not None

    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["version"] == PROJECT_STORE_VERSION
    assert set(document["project"]) == EXPECTED_KEYS


def test_bindings_survive_including_their_ssl_flags(store: DeploymentProfileStore) -> None:
    """
    An SNI HTTPS binding comes back as one, rather than as an IP-based binding on 443.

    TAGS: unit-tests, project, binding, ssl, sni, serialization
    """
    binding = BindingRequest(
        port=443,
        protocol="https",
        host_header="www.acme.example",
        ssl_flags=SslFlags.SNI,
        certificate_thumbprint="AB" * 20,
    )
    store.save(make_profile(bindings=(binding,)))
    assert store.load()[0].bindings == (binding,)


def test_a_stored_https_binding_without_sni_is_refused(store: DeploymentProfileStore) -> None:
    """
    A hand-edited file asking for a non-SNI 443 binding is rejected on the way in.

    That binding would seize the certificate for every other HTTPS site sharing the address, so
    it must not be representable — not even by editing a file the interface wrote.

    TAGS: unit-tests, project, binding, ssl, sni, safety
    """
    document = {
        "version": PROJECT_STORE_VERSION,
        "project": project_to_dict(make_profile()) | {
            "bindings": [
                {"port": 443, "protocol": "https", "ip": "*", "hostHeader": "", "sslFlags": 0}
            ]
        },
    }
    write_document(store, "acme-www.json", document)
    with pytest.raises(ConfigurationError, match="SNI"):
        store.load()


def test_saving_again_keeps_the_original_creation_time(store: DeploymentProfileStore) -> None:
    """
    `created_at` is stamped once, on the first save, and never moved by a later one.

    TAGS: unit-tests, project, timestamp, record
    """
    first = store.save(make_profile())
    second = store.save(first.opened(MOMENT))
    assert second.created_at == first.created_at
    assert second.last_opened_at == MOMENT


def test_the_list_is_ordered_by_what_was_opened_most_recently(
    store: DeploymentProfileStore,
) -> None:
    """
    "Continue" means the last project opened, so the store hands the list back in that order.

    TAGS: unit-tests, project, timestamp, comparison
    """
    store.save(make_profile("acme-www", last_opened_at=MOMENT))
    store.save(make_profile("beta-shop", last_opened_at=MOMENT + timedelta(days=1)))
    store.save(make_profile("gamma-docs", last_opened_at=MOMENT - timedelta(days=1)))

    assert [project.id for project in store.load()] == ["beta-shop", "acme-www", "gamma-docs"]
    most_recent = store.most_recent()
    assert most_recent is not None and most_recent.id == "beta-shop"


def test_marking_opened_and_deployed_writes_through(store: DeploymentProfileStore) -> None:
    """
    The stamps are persisted, not merely returned; the next launch has to see them.

    TAGS: unit-tests, project, timestamp, record, filesystem
    """
    saved = store.save(make_profile())
    store.mark_opened(saved, MOMENT)
    store.mark_deployed(store.load()[0], MOMENT + timedelta(hours=1))

    reloaded = store.load()[0]
    assert reloaded.last_opened_at == MOMENT
    assert reloaded.last_deployed_at == MOMENT + timedelta(hours=1)


def test_deleting_removes_the_file_and_only_that_file(store: DeploymentProfileStore) -> None:
    """
    Removing one project leaves the others exactly where they were.

    TAGS: unit-tests, project, filesystem
    """
    store.save(make_profile("acme-www"))
    store.save(make_profile("beta-shop"))

    assert store.delete("acme-www") is True
    assert store.delete("acme-www") is False
    assert [project.id for project in store.load()] == ["beta-shop"]


def test_a_write_leaves_no_temporary_file_behind(store: DeploymentProfileStore) -> None:
    """
    The atomic write moves its temporary into place rather than leaving it in the directory.

    A stray `.tmp` would be skipped by the loader — it does not end in `.json` — but it would also
    be the visible residue of a write that half happened, and there is none.

    TAGS: unit-tests, project, filesystem, windows
    """
    store.save(make_profile())
    assert sorted(path.name for path in store.root.iterdir()) == ["acme-www.json"]


# ---------------------------------------------------------------------------------------
# The store: refusals
# ---------------------------------------------------------------------------------------


def test_a_project_carrying_a_secret_is_refused_by_name(store: DeploymentProfileStore) -> None:
    """
    A password added by hand is rejected, and the message says where it belongs instead.

    TAGS: unit-tests, project, security, secrets, validation
    """
    document = {
        "version": PROJECT_STORE_VERSION,
        "project": project_to_dict(make_profile()) | {"sshPassword": "hunter2"},
    }
    write_document(store, "acme-www.json", document)

    with pytest.raises(ConfigurationError) as caught:
        store.load()
    message = str(caught.value)
    assert "sshPassword" in message
    assert "Credential Manager" in message
    assert "hunter2" not in message


def test_a_secret_nested_inside_a_hand_added_block_is_still_refused(
    store: DeploymentProfileStore,
) -> None:
    """
    The walk goes through nested objects, which is where an `env` block would put one.

    TAGS: unit-tests, project, security, secrets, validation
    """
    document = {
        "version": PROJECT_STORE_VERSION,
        "project": project_to_dict(make_profile())
        | {"environment": [{"name": "X", "apiKey": "sk-live-1234"}]},
    }
    write_document(store, "acme-www.json", document)

    with pytest.raises(ConfigurationError) as caught:
        store.load()
    assert "apiKey" in str(caught.value)
    assert "sk-live-1234" not in str(caught.value)


def test_a_malformed_file_names_itself_rather_than_disappearing(
    store: DeploymentProfileStore,
) -> None:
    """
    Dropping the entry would look identical to never having saved it.

    TAGS: unit-tests, project, error-handling, failure-messages
    """
    store.root.mkdir(parents=True, exist_ok=True)
    (store.root / "acme-www.json").write_text("{not json", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="acme-www.json"):
        store.load()


def test_a_document_from_another_version_is_refused_rather_than_guessed_at(
    store: DeploymentProfileStore,
) -> None:
    """
    A half-understood project is a deployment aimed at a site nobody chose.

    TAGS: unit-tests, project, version, validation
    """
    write_document(
        store, "acme-www.json", {"version": 99, "project": project_to_dict(make_profile())}
    )
    with pytest.raises(ConfigurationError, match="version 99"):
        store.load()


def test_a_file_whose_name_disagrees_with_its_id_is_refused(
    store: DeploymentProfileStore,
) -> None:
    """
    The `- Copy.json` an operator makes before editing must not shadow the original.

    TAGS: unit-tests, project, filesystem, validation, failure-messages
    """
    write_document(
        store,
        "acme-www-copy.json",
        {"version": PROJECT_STORE_VERSION, "project": project_to_dict(make_profile())},
    )
    with pytest.raises(ConfigurationError, match="does not match"):
        store.load()


def test_a_project_missing_its_envelope_is_named(store: DeploymentProfileStore) -> None:
    """
    A document with no `project` object says so, with the path.

    TAGS: unit-tests, project, validation, failure-messages
    """
    write_document(store, "acme-www.json", {"version": PROJECT_STORE_VERSION})
    with pytest.raises(ConfigurationError, match="no 'project' object"):
        store.load()


@pytest.mark.parametrize("bad_id", ["", "  ", "../escape", r"..\escape", "acme/www"])
def test_an_id_can_never_name_a_path_outside_the_store(
    store: DeploymentProfileStore, bad_id: str
) -> None:
    """
    `path_for` validates before joining, so a caller cannot write through the store.

    TAGS: unit-tests, project, security, filesystem, path
    """
    with pytest.raises(ConfigurationError):
        store.path_for(bad_id)


def test_a_stored_timestamp_without_an_offset_is_refused(store: DeploymentProfileStore) -> None:
    """
    A hand-written local time is rejected rather than assumed to be UTC.

    TAGS: unit-tests, project, timestamp, timezone, validation
    """
    document = {
        "version": PROJECT_STORE_VERSION,
        "project": project_to_dict(make_profile()) | {"lastOpenedAt": "2026-08-15T09:30:00"},
    }
    write_document(store, "acme-www.json", document)
    with pytest.raises(ConfigurationError, match="UTC offset"):
        store.load()


def test_a_timestamp_written_with_a_trailing_z_is_read(store: DeploymentProfileStore) -> None:
    """
    `Z` is what another tool will write, and Python 3.10's parser does not accept it unaided.

    TAGS: unit-tests, project, timestamp, serialization, defensive
    """
    document = {
        "version": PROJECT_STORE_VERSION,
        "project": project_to_dict(make_profile()) | {"lastOpenedAt": "2026-08-15T09:30:00Z"},
    }
    write_document(store, "acme-www.json", document)
    assert store.load()[0].last_opened_at == MOMENT


# ---------------------------------------------------------------------------------------
# Ids and locations
# ---------------------------------------------------------------------------------------


def test_a_derived_id_avoids_one_that_is_already_taken() -> None:
    """
    Collisions get a numeric suffix, which is a name an operator can find in Explorer.

    TAGS: unit-tests, project, naming, normalization
    """
    assert unique_project_id("Acme marketing site", ()) == "acme-marketing-site"
    assert unique_project_id("Acme WWW", {"acme-www"}) == "acme-www-2"
    assert unique_project_id("Acme WWW", {"acme-www", "acme-www-2"}) == "acme-www-3"


def test_projects_live_under_local_appdata(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Local, not roaming: the site names of somebody else's estate do not follow a domain login.

    TAGS: unit-tests, project, filesystem, windows, security
    """
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\example\AppData\Local")
    root = default_projects_root()
    # PureWindowsPath, not root.parts: on the Linux engine job a PosixPath keeps a Windows
    # LOCALAPPDATA as one segment, which would make this assert the runner rather than the
    # rule that projects live under Local and not the roaming profile.
    assert PureWindowsPath(root).parts[-3:] == ("Local", "quayside", "projects")

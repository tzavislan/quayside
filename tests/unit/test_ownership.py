"""
The ownership registry decides what may be touched, so its "no" must be reliable.

The asymmetry these tests encode: a wrong *yes* lets the tool modify a stranger's production
site, and a wrong *no* costs one explicit adoption. Everything here is written with that
asymmetry in mind — the failure modes that produce a spurious yes get the most attention.

TAGS: unit-tests, safety, ownership-registry, drift-detection, serialization
LINKS:
- src/quayside/core/safety/ownership.py — the module under test
- src/quayside/core/safety/banned.py — the lint that consumes this through OwnershipView
- docs/safety-model.md — section 5, the rules these assertions encode
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from quayside.core.errors import BannedOperationError, OwnershipError
from quayside.core.models import DeploymentRecord, HealthState, Release
from quayside.core.safety.banned import lint_command
from quayside.core.safety.ownership import (
    ADOPTION_CONFIRMATION,
    OwnershipRegistry,
    load_registry,
    merge_for_review,
    registry_from_json,
    registry_to_json,
    save_registry,
)

SERVER = "vps-1"


def make_record(
    site: str = "zavventures",
    pool: str = "zavventures-pool",
    root: str = r"C:\sites\zavventures",
    server: str = SERVER,
) -> DeploymentRecord:
    """
    A minimal record for one deployment.

    TAGS: unit-tests, fixtures, deployment
    """
    return DeploymentRecord(
        server_profile_id=server,
        site_name=site,
        app_pool_name=pool,
        deploy_root=Path(root),
    )


@pytest.fixture()
def registry() -> OwnershipRegistry:
    """
    A registry owning one site.

    TAGS: unit-tests, fixtures, ownership-registry
    """
    return OwnershipRegistry(SERVER).claim(make_record())


# --------------------------------------------------------------------------------------
# The core question
# --------------------------------------------------------------------------------------


def test_an_empty_registry_owns_nothing() -> None:
    """
    A server this tool has never touched yields no on every question.

    TAGS: unit-tests, ownership-registry, safety
    """
    empty = OwnershipRegistry(SERVER)
    assert not empty.owns_site("zavventures")
    assert not empty.owns_app_pool("zavventures-pool")
    assert not empty.owns_path(r"C:\sites\zavventures")


def test_claimed_objects_are_owned(registry: OwnershipRegistry) -> None:
    """
    TAGS: unit-tests, ownership-registry
    """
    assert registry.owns_site("zavventures")
    assert registry.owns_app_pool("zavventures-pool")


@pytest.mark.parametrize("name", ["GammaWeb", "BetaApp", "Default Web Site", ""])
def test_foreign_sites_are_never_owned(registry: OwnershipRegistry, name: str) -> None:
    """
    Names of sites this tool did not create. A yes here would authorise modifying
    somebody else's live business.

    TAGS: unit-tests, ownership-registry, safety, veto
    """
    assert not registry.owns_site(name)


def test_ownership_is_not_inferred_from_a_similar_name(registry: OwnershipRegistry) -> None:
    """
    A name that merely resembles ours is not ours.

    This is the heuristic the design explicitly refuses: prefix or substring matching would make
    `zavventures-staging`, owned by somebody else, appear to be ours.

    TAGS: unit-tests, ownership-registry, safety, veto
    """
    assert not registry.owns_site("zavventures-staging")
    assert not registry.owns_site("zav")
    assert not registry.owns_app_pool("zavventures-pool-2")


def test_path_ownership_is_containment_not_equality(registry: OwnershipRegistry) -> None:
    """
    A deployment writes releases, logs and a junction beneath its root, so all of them are ours.

    TAGS: unit-tests, ownership-registry, path
    """
    assert registry.owns_path(r"C:\sites\zavventures")
    assert registry.owns_path(r"C:\sites\zavventures\releases\20260815")
    assert registry.owns_path(r"C:/sites/zavventures/logs/node.log")


@pytest.mark.parametrize(
    "path",
    [
        r"C:\inetpub\wwwroot",
        r"C:\sites",
        r"C:\sites\zavventures-other",
        r"C:\Windows\System32\inetsrv\config\applicationHost.config",
    ],
)
def test_paths_outside_the_deploy_root_are_not_owned(
    registry: OwnershipRegistry, path: str
) -> None:
    """
    The inverse is the load-bearing half: everywhere else is somewhere the tool may not write.

    `C:\\sites` matters most — the parent of our root is not ours, so a delete aimed at it is
    refused rather than taking every sibling deployment with it.

    TAGS: unit-tests, ownership-registry, path, traversal, safety
    """
    assert not registry.owns_path(path)


def test_the_registry_satisfies_the_lint_protocol(registry: OwnershipRegistry) -> None:
    """
    The registry is usable directly as the lint's `OwnershipView`.

    This is the seam the whole safety story runs through, so it is asserted end to end rather
    than assumed from matching method names.

    TAGS: unit-tests, ownership-registry, safety, banned-operation, contract
    """
    lint_command("Stop-Website zavventures", ownership=registry)
    with pytest.raises(BannedOperationError) as refused:
        lint_command("Stop-Website GammaWeb", ownership=registry)
    assert refused.value.rule == "foreign-object-mutation"


# --------------------------------------------------------------------------------------
# Claiming and adoption
# --------------------------------------------------------------------------------------


def test_claiming_returns_a_new_registry(registry: OwnershipRegistry) -> None:
    """
    Mutating methods do not edit in place, so a reviewed plan and an applied one cannot diverge.

    TAGS: unit-tests, ownership-registry, immutability
    """
    before = len(registry)
    extended = registry.claim(make_record(site="other", pool="other-pool", root=r"C:\sites\other"))
    assert len(registry) == before
    assert len(extended) == before + 1
    assert not registry.owns_site("other")


def test_claiming_the_same_site_twice_is_refused(registry: OwnershipRegistry) -> None:
    """
    A second claim would leave two records disagreeing about one site.

    TAGS: unit-tests, ownership-registry, invariant
    """
    with pytest.raises(OwnershipError):
        registry.claim(make_record())


def test_a_record_for_another_server_is_refused(registry: OwnershipRegistry) -> None:
    """
    Registries are per-server; a misfiled record would grant ownership on the wrong machine.

    TAGS: unit-tests, ownership-registry, safety
    """
    with pytest.raises(OwnershipError):
        registry.claim(make_record(site="elsewhere", server="vps-2"))


def test_adoption_requires_the_exact_confirmation_phrase() -> None:
    """
    A near miss counts as no confirmation at all.

    Adoption takes somebody else's existing site under management. Accepting anything truthy
    would put that behind a careless default.

    TAGS: unit-tests, ownership-registry, adoption, gate, safety
    """
    empty = OwnershipRegistry(SERVER)
    for wrong in ("yes", "adopt", ADOPTION_CONFIRMATION.lower(), ADOPTION_CONFIRMATION + "!"):
        with pytest.raises(OwnershipError):
            empty.claim(make_record(site="GammaWeb"), adopting=wrong)

    adopted = empty.claim(make_record(site="GammaWeb"), adopting=ADOPTION_CONFIRMATION)
    assert adopted.owns_site("GammaWeb")


def test_releasing_a_claim_removes_ownership(registry: OwnershipRegistry) -> None:
    """
    Removing the objects and removing the claim belong in one transaction.

    TAGS: unit-tests, ownership-registry, invariant
    """
    released = registry.release_claim("zavventures")
    assert not released.owns_site("zavventures")
    assert not released.owns_app_pool("zavventures-pool")


def test_releasing_something_we_do_not_own_is_refused(registry: OwnershipRegistry) -> None:
    """
    TAGS: unit-tests, ownership-registry
    """
    with pytest.raises(OwnershipError):
        registry.release_claim("GammaWeb")


def test_releases_accumulate_and_track_the_current_one(registry: OwnershipRegistry) -> None:
    """
    The release list is the rollback capability, not merely history.

    TAGS: unit-tests, ownership-registry, deployment, rollback
    """
    releases_root = Path(r"C:\sites\zavventures\releases")
    first = Release(id="20260815010101", path=releases_root / "20260815010101")
    second = Release(id="20260816010101", path=releases_root / "20260816010101")
    updated = registry.add_release("zavventures", first).add_release("zavventures", second)

    record = updated.require("zavventures")
    assert record.current_release_id == "20260816010101"
    assert len(record.releases) == 2


def test_health_can_be_recorded(registry: OwnershipRegistry) -> None:
    """
    TAGS: unit-tests, ownership-registry, health-check
    """
    updated = registry.set_health("zavventures", HealthState.HEALTHY)
    assert updated.require("zavventures").health is HealthState.HEALTHY


# --------------------------------------------------------------------------------------
# Drift
# --------------------------------------------------------------------------------------


class FakeSite:
    """
    The three site attributes drift detection reads, named exactly as `IisSite` names them.

    The field names matter more than they look. An earlier version of this fake called the pool
    `app_pool`, while the real model calls it `app_pool_name` — so these tests passed against a
    shape no parser ever produces, while every real redeploy raised AttributeError. A fake that
    does not match the model hides precisely the defect it exists to catch.

    TAGS: unit-tests, fixtures, inventory, contract
    """

    def __init__(self, name: str, app_pool_name: str, physical_path: str) -> None:
        self.name = name
        self.app_pool_name = app_pool_name
        self.physical_path = physical_path


class FakeSnapshot:
    """
    TAGS: unit-tests, fixtures, inventory
    """

    def __init__(self, sites: list[FakeSite]) -> None:
        self.sites = sites


def test_no_drift_when_the_server_matches_the_record(registry: OwnershipRegistry) -> None:
    """
    TAGS: unit-tests, drift-detection
    """
    snapshot = FakeSnapshot(
        [FakeSite("zavventures", "zavventures-pool", r"C:\sites\zavventures\current")]
    )
    assert registry.detect_drift(snapshot) == ()  # type: ignore[arg-type]


def test_a_missing_site_is_reported_as_drift(registry: OwnershipRegistry) -> None:
    """
    Somebody deleted our site. That is information, not something to recreate silently.

    TAGS: unit-tests, drift-detection, safety
    """
    findings = registry.detect_drift(FakeSnapshot([]))  # type: ignore[arg-type]
    assert len(findings) == 1
    assert findings[0].field == "existence"
    assert "zavventures" in findings[0].summary


def test_a_changed_app_pool_is_reported(registry: OwnershipRegistry) -> None:
    """
    TAGS: unit-tests, drift-detection, app-pool
    """
    snapshot = FakeSnapshot(
        [FakeSite("zavventures", "DefaultAppPool", r"C:\sites\zavventures\current")]
    )
    findings = registry.detect_drift(snapshot)  # type: ignore[arg-type]
    assert [f.field for f in findings] == ["app pool"]
    assert findings[0].observed == "DefaultAppPool"


def test_a_physical_path_moved_outside_the_root_is_reported(
    registry: OwnershipRegistry,
) -> None:
    """
    TAGS: unit-tests, drift-detection, path
    """
    snapshot = FakeSnapshot(
        [FakeSite("zavventures", "zavventures-pool", r"C:\inetpub\wwwroot")]
    )
    findings = registry.detect_drift(snapshot)  # type: ignore[arg-type]
    assert [f.field for f in findings] == ["physical path"]


def test_drift_detection_never_mutates_the_registry(registry: OwnershipRegistry) -> None:
    """
    Drift is reported, never corrected. Silently restoring would destroy whatever a human was
    doing and hide that it happened.

    TAGS: unit-tests, drift-detection, safety, immutability
    """
    before = registry_to_json(registry)
    registry.detect_drift(FakeSnapshot([]))  # type: ignore[arg-type]
    assert registry_to_json(registry) == before


# --------------------------------------------------------------------------------------
# Persistence
# --------------------------------------------------------------------------------------


def test_a_registry_round_trips_through_json(registry: OwnershipRegistry) -> None:
    """
    TAGS: unit-tests, serialization, json, ownership-registry
    """
    release = Release(id="20260815010101", path=Path(r"C:\sites\zavventures\releases\x"))
    populated = registry.add_release("zavventures", release).set_health(
        "zavventures", HealthState.HEALTHY
    )
    restored = registry_from_json(registry_to_json(populated))

    assert restored.owns_site("zavventures")
    assert restored.require("zavventures").current_release_id == "20260815010101"
    assert restored.require("zavventures").health is HealthState.HEALTHY


def test_the_stored_document_is_readable_by_a_human(registry: OwnershipRegistry) -> None:
    """
    An administrator finding this file years from now should not need tooling to read it.

    TAGS: unit-tests, serialization, json, documentation
    """
    text = registry_to_json(registry)
    assert "\n" in text
    document = json.loads(text)
    assert document["schemaVersion"]
    assert document["records"][0]["siteName"] == "zavventures"


def test_a_missing_file_is_an_empty_registry(tmp_path: Path) -> None:
    """
    A server this tool has never touched genuinely owns nothing.

    TAGS: unit-tests, ownership-registry, filesystem
    """
    loaded = load_registry(tmp_path / "absent.json", server_profile_id=SERVER)
    assert len(loaded) == 0


@pytest.mark.parametrize(
    "text", ["{ not json", "[]", '{"schemaVersion": "9.0", "records": []}', '{"records": {}}']
)
def test_an_unreadable_registry_raises_rather_than_reading_as_empty(text: str) -> None:
    """
    The most important failure mode in this module.

    "We own nothing" is the answer that permits every mutation, so it must never be produced by a
    parse failure, a wrong schema version, or a malformed document. Absent and unreadable are
    genuinely different questions.

    TAGS: unit-tests, ownership-registry, safety, serialization, false-negative
    """
    with pytest.raises(OwnershipError):
        registry_from_json(text)


def test_saving_is_atomic_and_leaves_no_temp_file(
    registry: OwnershipRegistry, tmp_path: Path
) -> None:
    """
    A half-written registry read by the next run would parse as fewer claims than exist.

    TAGS: unit-tests, ownership-registry, filesystem, atomicity
    """
    target = tmp_path / "nested" / "ownership.json"
    save_registry(registry, target)

    assert target.is_file()
    assert list(tmp_path.rglob("*.tmp")) == []
    assert load_registry(target, server_profile_id=SERVER).owns_site("zavventures")


def test_the_server_copy_wins_and_local_only_claims_are_warned_about(
    registry: OwnershipRegistry,
) -> None:
    """
    A claim only in the mirror usually means a deploy failed between the local and remote writes.

    Merging it in silently would adopt an object the server never confirmed we created.

    TAGS: unit-tests, ownership-registry, drift-detection, cache
    """
    mirror = registry.claim(
        make_record(site="half-deployed", pool="half-pool", root=r"C:\sites\half")
    )
    merged, warnings = merge_for_review(registry, mirror)

    assert not merged.owns_site("half-deployed")
    assert len(warnings) == 1
    assert "half-deployed" in warnings[0]

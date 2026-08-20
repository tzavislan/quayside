"""
Snapshot persistence, and the staleness rule that keeps a cached picture from lying.

The cache exists because collecting takes tens of seconds; it is dangerous for exactly the same
reason, since an hour-old snapshot of a server somebody else also administers looks identical to
a fresh one. These tests pin the three things that keep it honest: age is measured from when the
collector ran, a caller that demands freshness gets an error rather than an old answer, and a
refusal can never be written to disk at all.

TAGS: unit-tests, cache, inventory, snapshot, timestamp, elevation, filesystem
LINKS:
- src/quayside/core/inventory/cache.py — the module under test
- src/quayside/core/errors.py — SnapshotStaleError, the point of the exercise
- tests/fixtures/inventory/crowded_server.json — the document every entry here stores
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

import pytest

from quayside.core import errors
from quayside.core.inventory import (
    FRESH_WITHIN,
    SNAPSHOT_CACHE_VERSION,
    USABLE_WITHIN,
    Freshness,
    FreshnessPolicy,
    SnapshotCache,
    default_cache_root,
)

FIXTURE = Path("tests/fixtures/inventory/crowded_server.json")
COLLECTED_AT = datetime(2026, 8, 15, 17, 38, 40, tzinfo=timezone.utc)
PROFILE = "crowded-server"


@pytest.fixture(scope="module")
def fixture_text(repo_root: Path) -> str:
    return (repo_root / FIXTURE).read_text(encoding="utf-8")


@pytest.fixture
def document(fixture_text: str) -> dict[str, Any]:
    return json.loads(fixture_text)


class FrozenClock:
    """A clock a test moves by hand, so staleness can be exercised without waiting for it."""

    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, span: timedelta) -> None:
        self.now = self.now + span


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(COLLECTED_AT + timedelta(seconds=30))


@pytest.fixture
def cache(tmp_path: Path, clock: FrozenClock) -> SnapshotCache:
    return SnapshotCache(tmp_path / "snapshots", clock=clock)


# ---------------------------------------------------------------------------------------
# Round trip
# ---------------------------------------------------------------------------------------


def test_a_saved_snapshot_comes_back_intact(cache: SnapshotCache, document: dict[str, Any]) -> None:
    saved = cache.save(document, server_profile_id=PROFILE, transport="ssh")

    loaded = cache.load(PROFILE)

    assert loaded.snapshot.system.hostname == saved.snapshot.system.hostname
    assert len(loaded.snapshot.sites) == 9
    assert len(loaded.snapshot.port_claims) == 120
    assert loaded.snapshot.collected_at == COLLECTED_AT


def test_the_provenance_of_the_run_survives_the_round_trip(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    cache.save(document, server_profile_id=PROFILE, transport="winrm")

    loaded = cache.load(PROFILE)

    assert loaded.server_profile_id == PROFILE
    assert loaded.snapshot.collector.transport == "winrm"


def test_saving_twice_replaces_the_entry_rather_than_accumulating(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    first = cache.save(document, server_profile_id=PROFILE)
    second = cache.save(document, server_profile_id=PROFILE)

    assert first.path == second.path
    assert list(cache.root.glob("*.json")) == [second.path]


def test_nothing_is_left_behind_by_the_atomic_write(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    # A half-written entry is indistinguishable from a truncated inventory, and a truncated
    # inventory is the shape that makes every conflict check pass.
    cache.save(document, server_profile_id=PROFILE)

    assert list(cache.root.glob("*.partial")) == []


def test_a_profile_with_nothing_stored_reads_as_absent(cache: SnapshotCache) -> None:
    assert cache.find("never-collected") is None

    with pytest.raises(errors.InventoryError, match="No cached inventory"):
        cache.load("never-collected")


def test_discarding_reports_whether_there_was_anything_to_discard(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    cache.save(document, server_profile_id=PROFILE)

    assert cache.discard(PROFILE) is True
    assert cache.discard(PROFILE) is False
    assert cache.find(PROFILE) is None


# ---------------------------------------------------------------------------------------
# A refusal must never become a cache entry
# ---------------------------------------------------------------------------------------


def test_an_unelevated_capture_is_never_written(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    document["collector"]["elevated"] = False

    with pytest.raises(errors.InventoryRefusedError):
        cache.save(document, server_profile_id=PROFILE)

    assert cache.find(PROFILE) is None
    assert list(cache.root.glob("*")) == [] or not cache.root.exists()


def test_a_document_from_an_unsupported_schema_is_never_written(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    document["schemaVersion"] = "2.0"

    with pytest.raises(errors.SchemaVersionError):
        cache.save(document, server_profile_id=PROFILE)

    assert cache.find(PROFILE) is None


# ---------------------------------------------------------------------------------------
# Age, and the thresholds that give it meaning
# ---------------------------------------------------------------------------------------


def test_age_is_measured_from_the_collection_time_not_the_write_time(
    cache: SnapshotCache, document: dict[str, Any], clock: FrozenClock
) -> None:
    # The document was collected at 17:38:40 and is written to disk two hours later. It is two
    # hours old the instant it lands.
    clock.now = COLLECTED_AT + timedelta(hours=2)

    saved = cache.save(document, server_profile_id=PROFILE)

    assert saved.age == timedelta(hours=2)
    assert saved.freshness is Freshness.STALE


def test_a_snapshot_from_a_server_whose_clock_runs_fast_is_not_from_the_future(
    cache: SnapshotCache, document: dict[str, Any], clock: FrozenClock
) -> None:
    clock.now = COLLECTED_AT - timedelta(minutes=10)

    saved = cache.save(document, server_profile_id=PROFILE)

    assert saved.age == timedelta(0)
    assert saved.freshness is Freshness.FRESH


@pytest.mark.parametrize(
    ("age", "expected"),
    [
        (timedelta(seconds=0), Freshness.FRESH),
        (FRESH_WITHIN, Freshness.FRESH),
        (FRESH_WITHIN + timedelta(seconds=1), Freshness.AGING),
        (USABLE_WITHIN, Freshness.AGING),
        (USABLE_WITHIN + timedelta(seconds=1), Freshness.STALE),
    ],
)
def test_the_thresholds_are_the_policys_own_values(age: timedelta, expected: Freshness) -> None:
    assert FreshnessPolicy().classify(age) is expected


def test_only_a_stale_snapshot_is_unusable() -> None:
    assert Freshness.FRESH.is_usable is True
    assert Freshness.AGING.is_usable is True
    assert Freshness.STALE.is_usable is False


def test_a_policy_can_be_tightened_without_touching_the_store(
    tmp_path: Path, document: dict[str, Any], clock: FrozenClock
) -> None:
    strict = FreshnessPolicy(fresh_within=timedelta(seconds=5), usable_within=timedelta(seconds=10))
    cache = SnapshotCache(tmp_path, policy=strict, clock=clock)

    saved = cache.save(document, server_profile_id=PROFILE)

    assert saved.age == timedelta(seconds=30)
    assert saved.freshness is Freshness.STALE
    assert cache.policy is strict


# ---------------------------------------------------------------------------------------
# Demanding freshness
# ---------------------------------------------------------------------------------------


def test_a_caller_that_demands_freshness_is_refused_an_old_snapshot(
    cache: SnapshotCache, document: dict[str, Any], clock: FrozenClock
) -> None:
    cache.save(document, server_profile_id=PROFILE)
    clock.advance(timedelta(hours=3))

    with pytest.raises(errors.SnapshotStaleError) as caught:
        cache.load(PROFILE, max_age=USABLE_WITHIN)

    message = str(caught.value)
    assert "3 hour(s)" in message
    assert "Re-run the inventory" in message


def test_a_caller_that_demands_freshness_gets_a_young_snapshot(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    cache.save(document, server_profile_id=PROFILE)

    loaded = cache.load(PROFILE, max_age=FRESH_WITHIN)

    assert loaded.freshness is Freshness.FRESH


def test_a_caller_that_asks_for_no_particular_age_gets_whatever_is_there(
    cache: SnapshotCache, document: dict[str, Any], clock: FrozenClock
) -> None:
    cache.save(document, server_profile_id=PROFILE)
    clock.advance(timedelta(days=2))

    loaded = cache.load(PROFILE)

    assert loaded.freshness is Freshness.STALE
    assert loaded.is_usable is False
    assert "day" in loaded.summary or "minute" in loaded.summary


def test_the_stale_error_is_an_inventory_error(
    cache: SnapshotCache, document: dict[str, Any], clock: FrozenClock
) -> None:
    cache.save(document, server_profile_id=PROFILE)
    clock.advance(timedelta(hours=2))

    with pytest.raises(errors.InventoryError):
        cache.load(PROFILE, max_age=USABLE_WITHIN)


# ---------------------------------------------------------------------------------------
# Filenames, listings, and damaged entries
# ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "profile_id",
    [
        "",
        "a profile with spaces",
        "ssh://admin@10.0.0.5:2222",
        "C:\\profiles\\one.json",
        "..\\..\\",
    ],
)
def test_any_profile_id_produces_a_usable_filename(
    cache: SnapshotCache, document: dict[str, Any], profile_id: str
) -> None:
    saved = cache.save(document, server_profile_id=profile_id)

    assert saved.path.parent == cache.root
    assert saved.path.suffix == ".json"
    assert cache.find(profile_id) is not None


def test_two_profiles_that_slug_the_same_do_not_share_a_file(cache: SnapshotCache) -> None:
    # The readable half of the name collapses punctuation, so the digest is what keeps
    # "prod-web" and "prod.web" apart.
    assert cache.path_for("prod-web") != cache.path_for("prod.web")
    assert cache.path_for("prod-web") == cache.path_for("prod-web")


def test_entries_lists_every_server_newest_collection_first(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    older = json.loads(json.dumps(document))
    older["collectedAt"] = "2026-08-14T09:00:00Z"
    cache.save(older, server_profile_id="yesterday")
    cache.save(document, server_profile_id="today")

    entries = cache.entries()

    assert [entry.server_profile_id for entry in entries] == ["today", "yesterday"]


def test_an_empty_store_lists_nothing(cache: SnapshotCache) -> None:
    assert cache.entries() == ()


def test_a_damaged_entry_is_reported_when_it_is_asked_for(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    cache.save(document, server_profile_id=PROFILE)
    cache.path_for(PROFILE).write_text("{ not json", encoding="utf-8")

    with pytest.raises(errors.InventoryError, match="could not be read"):
        cache.load(PROFILE)


def test_a_damaged_entry_does_not_hide_the_healthy_ones_in_a_listing(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    cache.save(document, server_profile_id="healthy")
    cache.save(document, server_profile_id="damaged")
    cache.path_for("damaged").write_text("{ not json", encoding="utf-8")

    assert [entry.server_profile_id for entry in cache.entries()] == ["healthy"]


def test_an_entry_written_by_another_version_is_refused_by_name(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    path = cache.save(document, server_profile_id=PROFILE).path
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["cacheVersion"] = SNAPSHOT_CACHE_VERSION + 1
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(errors.InventoryError, match="cache version"):
        cache.load(PROFILE)


def test_an_entry_with_no_document_inside_it_is_refused(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    path = cache.save(document, server_profile_id=PROFILE).path
    payload = json.loads(path.read_text(encoding="utf-8"))
    del payload["document"]
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(errors.InventoryError, match="no collector document"):
        cache.load(PROFILE)


def test_a_stored_entry_is_the_collectors_own_document(
    cache: SnapshotCache, document: dict[str, Any]
) -> None:
    # Storing the document rather than a serialized object graph is what lets a parser fix reach
    # everything already on disk.
    path = cache.save(document, server_profile_id=PROFILE).path

    payload = json.loads(path.read_text(encoding="utf-8"))

    assert payload["document"] == document
    assert payload["cacheVersion"] == SNAPSHOT_CACHE_VERSION


# ---------------------------------------------------------------------------------------
# Where the store lives
# ---------------------------------------------------------------------------------------


def test_the_default_root_is_under_local_appdata(monkeypatch: pytest.MonkeyPatch) -> None:
    # LOCALAPPDATA rather than APPDATA: the roaming profile follows a domain user onto every
    # machine they sign in to, and an inventory of someone else's production server should not
    # travel that way by default.
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\Example\AppData\Local")

    root = default_cache_root()

    # Read through PureWindowsPath rather than root.parts. The Linux CI job runs the engine
    # to prove it carries no Qt, and there a PosixPath treats the backslashes in a Windows
    # LOCALAPPDATA as ordinary characters, so the whole prefix arrives as a single segment
    # and this would assert the runner's path rules rather than where the tool stores data.
    parts = PureWindowsPath(root).parts

    assert parts[-2:] == ("quayside", "snapshots")
    assert "Local" in parts


def test_the_root_is_created_on_first_write(tmp_path: Path, document: dict[str, Any]) -> None:
    root = tmp_path / "does" / "not" / "exist" / "yet"
    cache = SnapshotCache(root)

    cache.save(document, server_profile_id=PROFILE)

    assert root.is_dir()

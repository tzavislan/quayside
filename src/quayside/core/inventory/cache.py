"""
Keeps the last inventory of each server on disk, and is explicit about how old it is.

Collecting an inventory takes tens of seconds against a live server, so the GUI would be unusable
if every screen re-ran it. Caching the result is therefore not an optimisation, it is what makes
the tool navigable — and it introduces the one hazard this module exists to contain: **a stale
snapshot looks exactly like a fresh one.** A plan built against an hour-old picture of a server
somebody else also administers is a plan built against a server that may no longer be shaped that
way, and nothing in the data itself says so.

Two decisions follow. Age is measured from `collected_at`, the moment the collector ran, never
from the file's write time — a snapshot collected an hour ago and written to disk a second ago is
an hour old. And the thresholds live in a `FreshnessPolicy`, as named values a caller passes in,
rather than as numbers buried in a comparison: a caller that needs a fresh snapshot says so and
gets `SnapshotStaleError` when there is not one, instead of quietly planning against whatever was
lying around.

What is stored is the collector's own JSON document, re-parsed on load rather than a serialized
object graph. That keeps the cache honest — the cached artifact is exactly what the server said,
byte for byte — and it means a parser change is picked up by everything already on disk. It also
gives the refusal rule one more place to hold: `save` parses before it writes, so an unelevated
capture can never become a cache entry that later reads as an empty server.

TAGS: cache, inventory, snapshot, timestamp, json, filesystem, provenance, windows
LINKS:
- src/quayside/core/inventory/parser.py — parse_inventory, which every load and save goes through
- src/quayside/core/errors.py — SnapshotStaleError, raised when a caller demanded freshness
- src/quayside/core/models/inventory.py — InventorySnapshot and its collected_at
- docs/inventory-schema.md — the document shape stored inside each cache entry
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from quayside.core import errors
from quayside.core.inventory.parser import parse_inventory
from quayside.core.models import InventorySnapshot

__all__ = [
    "APP_DIRECTORY_NAME",
    "DEFAULT_FRESHNESS_POLICY",
    "FRESH_WITHIN",
    "SNAPSHOT_CACHE_VERSION",
    "SNAPSHOT_DIRECTORY_NAME",
    "USABLE_WITHIN",
    "CachedSnapshot",
    "Freshness",
    "FreshnessPolicy",
    "SnapshotCache",
    "default_cache_root",
]

APP_DIRECTORY_NAME = "quayside"
SNAPSHOT_DIRECTORY_NAME = "snapshots"

# Bumped when the envelope around the stored document changes shape. An entry written by a
# different version is refused by name rather than guessed at, for the same reason the collector's
# own schemaVersion is: a half-understood cache entry produces a snapshot that is subtly wrong.
SNAPSHOT_CACHE_VERSION = 1

# Nothing meaningful changes on a server inside five minutes unless a person is deliberately
# changing it, so a snapshot this young is treated as the current state of the machine.
FRESH_WITHIN = timedelta(minutes=5)

# Beyond an hour the picture is a historical record, not a basis for planning: on a shared host
# another administrator has had time to add a site, take one down, or move a binding.
USABLE_WITHIN = timedelta(hours=1)

_UNSAFE_FILENAME_CHARS = re.compile(r"[^a-z0-9]+")
_SLUG_MAX_CHARS = 40
_DIGEST_CHARS = 12


class Freshness(Enum):
    """
    How much trust a cached snapshot has earned, by age alone.

    AGING is the value that matters: the snapshot is old enough to show in the interface with its
    age beside it, and still young enough to plan against if the operator accepts that. Collapsing
    it into either neighbour would either nag about a two-minute-old capture or quietly plan
    against a stale one.

    TAGS: cache, inventory, timestamp, enum
    """

    FRESH = "fresh"
    AGING = "aging"
    STALE = "stale"

    @property
    def is_usable(self) -> bool:
        """
        True when a plan may be built against a snapshot of this age.

        TAGS: cache, inventory, planning
        """
        return self is not Freshness.STALE

    @property
    def label(self) -> str:
        """
        A short phrase for the interface, beside the age itself.

        TAGS: cache, presentation
        """
        return {
            Freshness.FRESH: "current",
            Freshness.AGING: "aging — check before applying",
            Freshness.STALE: "stale — re-run the inventory",
        }[self]


@dataclass(frozen=True, slots=True)
class FreshnessPolicy:
    """
    The two age thresholds, as data a caller can read, print, and override.

    They are a policy object rather than two constants inside a comparison so that the numbers can
    appear in the interface — "collected 12 minutes ago, usable for another 48" — without any
    screen re-deriving them, and so a test can shrink them instead of waiting.

    TAGS: cache, inventory, timestamp, value-object, defaults
    """

    fresh_within: timedelta = FRESH_WITHIN
    usable_within: timedelta = USABLE_WITHIN

    def classify(self, age: timedelta) -> Freshness:
        """
        Place an age on the scale.

        TAGS: cache, inventory, timestamp
        """
        if age <= self.fresh_within:
            return Freshness.FRESH
        if age <= self.usable_within:
            return Freshness.AGING
        return Freshness.STALE


DEFAULT_FRESHNESS_POLICY = FreshnessPolicy()


@dataclass(frozen=True, slots=True)
class CachedSnapshot:
    """
    One snapshot read from or written to the cache, with the clock reading it was judged against.

    `observed_at` is captured rather than read from a clock on demand so that every property here
    is stable: a value object whose `freshness` could change between two reads of the same object
    would make an interface flicker and a test flake.

    TAGS: cache, inventory, snapshot, provenance, value-object
    """

    snapshot: InventorySnapshot
    path: Path
    observed_at: datetime
    policy: FreshnessPolicy = field(default=DEFAULT_FRESHNESS_POLICY)

    @property
    def server_profile_id(self) -> str:
        """
        Which saved target this snapshot describes.

        TAGS: cache, server-profile
        """
        return self.snapshot.server_profile_id

    @property
    def age(self) -> timedelta:
        """
        How long ago the collector ran, never negative.

        A server whose clock runs ahead of this machine's would otherwise produce a snapshot from
        the future, which every threshold comparison would read as impeccably fresh.

        TAGS: cache, timestamp, defensive
        """
        elapsed = _as_utc(self.observed_at) - _as_utc(self.snapshot.collected_at)
        return max(elapsed, timedelta(0))

    @property
    def freshness(self) -> Freshness:
        """
        Where this snapshot's age falls on the policy's scale.

        TAGS: cache, inventory, timestamp
        """
        return self.policy.classify(self.age)

    @property
    def is_usable(self) -> bool:
        """
        True when a plan may be built against this snapshot without re-collecting.

        TAGS: cache, planning
        """
        return self.freshness.is_usable

    @property
    def summary(self) -> str:
        """
        One line naming the server, the age, and what that age means.

        TAGS: cache, presentation
        """
        minutes = int(self.age.total_seconds() // 60)
        host = self.snapshot.system.hostname or self.server_profile_id or "unknown server"
        return f"{host}: collected {minutes} minute(s) ago — {self.freshness.label}"


class SnapshotCache:
    """
    The on-disk store of one snapshot per server profile.

    Every entry is the collector's own JSON document inside a small envelope, written atomically
    and re-parsed on the way out. The store performs no collection of its own and knows nothing
    about transports: it is handed a document that already exists and asked to remember it.

    TAGS: cache, inventory, snapshot, filesystem, json
    LINKS:
    - src/quayside/core/inventory/parser.py — the parser every entry is written and read through
    """

    __slots__ = ("_clock", "_policy", "_root")

    def __init__(
        self,
        root: Path | None = None,
        *,
        policy: FreshnessPolicy = DEFAULT_FRESHNESS_POLICY,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._root = Path(root) if root is not None else default_cache_root()
        self._policy = policy
        self._clock = clock or _utc_now

    def __repr__(self) -> str:
        return f"SnapshotCache({self._root.as_posix()!r})"

    @property
    def root(self) -> Path:
        """
        The directory entries are written to.

        TAGS: cache, filesystem
        """
        return self._root

    @property
    def policy(self) -> FreshnessPolicy:
        """
        The age thresholds this store judges its entries against.

        TAGS: cache, timestamp
        """
        return self._policy

    def path_for(self, server_profile_id: str) -> Path:
        """
        Where the entry for one server profile lives.

        The filename carries a readable slug for whoever opens the folder, plus a digest of the
        full profile id, because two profiles can differ only in characters a filename cannot
        keep — a port, a backslash, a case difference on a case-insensitive filesystem.

        TAGS: cache, filesystem, naming
        """
        return self._root / f"{_slug(server_profile_id)}-{_digest(server_profile_id)}.json"

    def save(
        self,
        document: Mapping[str, Any],
        *,
        server_profile_id: str,
        transport: str = "",
    ) -> CachedSnapshot:
        """
        Parse a collector document, then write it as this profile's cache entry.

        Parsing first is the point of the ordering. A refusal envelope or a document from an
        unsupported schema raises here and nothing is written, so the cache cannot come to hold
        an entry that reads as a server with no sites, no bindings and no ports in use.

        The write is atomic: a temporary file in the same directory, then a replace. A half-written
        entry that was interrupted mid-flush would be indistinguishable from a truncated inventory,
        and a truncated inventory is exactly the shape that makes every conflict check pass.

        TAGS: cache, inventory, elevation, json, filesystem, safety
        """
        snapshot = parse_inventory(
            document, server_profile_id=server_profile_id, transport=transport
        )
        observed_at = self._clock()
        payload = {
            "cacheVersion": SNAPSHOT_CACHE_VERSION,
            "serverProfileId": server_profile_id,
            "transport": transport,
            "storedAt": observed_at.isoformat(),
            "collectedAt": snapshot.collected_at.isoformat(),
            "document": dict(document),
        }
        path = self.path_for(server_profile_id)
        self._root.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".partial")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temporary, path)
        return CachedSnapshot(
            snapshot=snapshot, path=path, observed_at=observed_at, policy=self._policy
        )

    def load(self, server_profile_id: str, *, max_age: timedelta | None = None) -> CachedSnapshot:
        """
        Read this profile's entry, refusing one older than the caller is willing to accept.

        `max_age` is the whole point of the method: a caller that can tolerate any age omits it,
        and a caller that is about to plan a deployment passes `policy.usable_within` and gets
        `SnapshotStaleError` rather than an old picture. `InventoryError` means there is no entry
        at all, which is a different problem with a different remedy.

        TAGS: cache, inventory, timestamp, error-handling
        """
        entry = self.find(server_profile_id)
        if entry is None:
            raise errors.InventoryError(
                f"No cached inventory for server profile {server_profile_id!r}. Run the "
                "inventory collector against that server before planning against it."
            )
        if max_age is not None and entry.age > max_age:
            raise errors.SnapshotStaleError(
                f"The cached inventory for {server_profile_id!r} was collected "
                f"{_describe(entry.age)} ago, and this operation accepts nothing older than "
                f"{_describe(max_age)}. Re-run the inventory: on a shared server the estate can "
                "have changed since, and planning against the old picture would reconcile "
                "against a machine that is no longer shaped that way."
            )
        return entry

    def find(self, server_profile_id: str) -> CachedSnapshot | None:
        """
        Read this profile's entry, or None when nothing has been stored for it.

        A file that exists but cannot be read raises: an unreadable entry is a defect worth
        seeing, and treating it as "nothing cached" would turn a corrupt file into a silent
        re-collection that never explains itself.

        TAGS: cache, inventory, json, error-handling
        """
        path = self.path_for(server_profile_id)
        if not path.is_file():
            return None
        return self._read(path)

    def entries(self) -> tuple[CachedSnapshot, ...]:
        """
        Every readable entry in the store, newest collection first.

        Unreadable files are skipped here rather than raised, because this feeds a list of known
        servers and one damaged entry must not hide the rest. Anything that opens a specific
        server goes through `load`, which does raise.

        TAGS: cache, inventory, iteration, filesystem
        """
        found: list[CachedSnapshot] = []
        if not self._root.is_dir():
            return ()
        for path in sorted(self._root.glob("*.json")):
            try:
                found.append(self._read(path))
            except (errors.QuaysideError, OSError):
                continue
        return tuple(sorted(found, key=lambda entry: entry.snapshot.collected_at, reverse=True))

    def discard(self, server_profile_id: str) -> bool:
        """
        Delete this profile's entry, reporting whether there was one.

        TAGS: cache, filesystem
        """
        path = self.path_for(server_profile_id)
        if not path.is_file():
            return False
        path.unlink()
        return True

    def _read(self, path: Path) -> CachedSnapshot:
        """
        Load one entry file back into a snapshot, refusing a shape this build does not know.

        The stored envelope is checked before the document inside it is handed to the parser, so
        a cache written by a different version of the tool is reported as such instead of failing
        somewhere inside the section parsers with a message about a missing key.

        TAGS: cache, inventory, json, version, validation
        """
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise errors.InventoryError(
                f"The cached inventory at {path} could not be read: {exc}. Delete it and re-run "
                "the inventory collector."
            ) from exc
        if not isinstance(payload, Mapping):
            raise errors.InventoryError(f"The cached inventory at {path} is not a JSON object.")
        version = payload.get("cacheVersion")
        if version != SNAPSHOT_CACHE_VERSION:
            raise errors.InventoryError(
                f"The cached inventory at {path} declares cache version {version!r}, and this "
                f"build writes version {SNAPSHOT_CACHE_VERSION}. Delete it and re-run the "
                "inventory collector."
            )
        document = payload.get("document")
        if not isinstance(document, Mapping):
            raise errors.InventoryError(
                f"The cached inventory at {path} carries no collector document."
            )
        snapshot = parse_inventory(
            document,
            server_profile_id=str(payload.get("serverProfileId", "")),
            transport=str(payload.get("transport", "")),
        )
        return CachedSnapshot(
            snapshot=snapshot, path=path, observed_at=self._clock(), policy=self._policy
        )


def default_cache_root() -> Path:
    """
    The per-user directory snapshots are cached in.

    `%LOCALAPPDATA%` rather than `%APPDATA%` on purpose: the roaming profile follows a domain user
    onto every machine they sign in to, and an inventory of somebody else's production server is
    not something to spread around a network by default. The fallback is only reached on a machine
    where the variable is unset, which on Windows means something is already wrong.

    TAGS: cache, filesystem, windows, security
    """
    base = os.environ.get("LOCALAPPDATA", "").strip()
    root = Path(base) if base else Path.home() / "AppData" / "Local"
    return root / APP_DIRECTORY_NAME / SNAPSHOT_DIRECTORY_NAME


def _utc_now() -> datetime:
    """
    The current time as an aware UTC value.

    TAGS: timestamp, timezone
    """
    return datetime.now(timezone.utc)


def _as_utc(moment: datetime) -> datetime:
    """
    Read a naive timestamp as UTC so an age subtraction can never raise.

    TAGS: timestamp, timezone, defensive
    """
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _describe(span: timedelta) -> str:
    """
    Render a duration the way the message that carries it would be read aloud.

    TAGS: timestamp, presentation, failure-messages
    """
    seconds = int(span.total_seconds())
    if seconds < 60:
        return f"{seconds} second(s)"
    if seconds < 3600:
        return f"{seconds // 60} minute(s)"
    if seconds < 86400:
        return f"{seconds // 3600} hour(s)"
    return f"{seconds // 86400} day(s)"


def _slug(server_profile_id: str) -> str:
    """
    Reduce a profile id to the readable part of a filename.

    TAGS: cache, filesystem, naming, normalization
    """
    cleaned = _UNSAFE_FILENAME_CHARS.sub("-", server_profile_id.strip().lower()).strip("-")
    return cleaned[:_SLUG_MAX_CHARS] or "profile"


def _digest(server_profile_id: str) -> str:
    """
    A short stable fingerprint of the full profile id, so two slugs cannot collide.

    TAGS: cache, hashing, naming
    """
    return hashlib.sha256(server_profile_id.encode("utf-8")).hexdigest()[:_DIGEST_CHARS]

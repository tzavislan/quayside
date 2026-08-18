"""
The document's outer shell, and the shape rules every section is read through.

Two jobs live here, and they are one job seen at two scales. The envelope keys — `schemaVersion`,
`collector`, `errors[]` — decide whether this document may be read at all. The shape helpers at
the bottom decide whether each individual value inside it may be read, and every other module in
this package reaches its section through them rather than touching raw JSON.

Both jobs implement the same rule: **missing is tolerated, malformed is not.** A section the
collector could not read is absent, its failure is recorded in `errors[]`, and the snapshot keeps
its default for that section while the recorded error travels with it — the guarded collection
contract working as designed. A section that is present but the wrong *type* means something else
entirely: the script on that server is not the one this build was written against, and guessing at
an unfamiliar shape yields a snapshot that is subtly wrong instead of obviously broken.

The refusal check is the most consequential function in the package. An unelevated collector
cannot read applicationHost.config, the HTTP.sys tables, or the machine certificate store, so its
output describes a server with no sites, no bindings and no ports in use — indistinguishable from
a genuinely empty machine, and every conflict check downstream would pass.

TAGS: inventory, parsing, json, elevation, partial-data, validation, defensive
LINKS:
- docs/inventory-schema.md — the envelope, the refusal form, and the shape guarantees
- src/quayside/core/inventory/parser.py — composes this module with the section parsers
- src/quayside/core/inventory/parsing/iis.py — a section read entirely through these helpers
- src/quayside/core/errors.py — InventoryRefusedError and SchemaVersionError are raised from here
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, NoReturn

from quayside.core import errors
from quayside.core.models import CollectorInfo, InventoryError, RunState

__all__ = [
    "FATAL_ERROR_SECTIONS",
    "SUPPORTED_SCHEMA_MAJOR",
    "SUPPORTED_SCHEMA_VERSION",
    "check_schema_version",
    "fail",
    "flag",
    "integer",
    "integers",
    "json_path",
    "mapping",
    "objects",
    "parse_collector",
    "parse_errors",
    "refuse_when_unelevated",
    "run_state",
    "strings",
    "text",
    "timestamp",
]

SUPPORTED_SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMA_MAJOR = 1

# A failure in one of these sections hides *live* port conflicts, and a hidden conflict reads as
# a pass. Everything else degrades gracefully: without urlAcls a stale reservation goes
# unreported, which is a missing warning rather than a missing block.
FATAL_ERROR_SECTIONS = frozenset(
    {
        "iis.config",
        "iis.sites",
        "ports.iisbindingports",
        "ports.httpsysurlgroups",
        "ports.tcplisteners",
    }
)

_RUN_STATES = {
    "started": RunState.STARTED,
    "running": RunState.STARTED,
    "stopped": RunState.STOPPED,
    # A paused service is not serving, but it has not released what it was configured to hold.
    # STOPPED carries exactly that meaning everywhere else in the model.
    "paused": RunState.STOPPED,
    "starting": RunState.STARTING,
    "stopping": RunState.STOPPING,
    "unknown": RunState.UNKNOWN,
}

_TRUE_TEXT = frozenset({"true", "yes", "1", "on"})
_FALSE_TEXT = frozenset({"false", "no", "0", "off", ""})


def check_schema_version(document: Mapping[str, Any]) -> None:
    """
    Accept a matching major schema version and reject anything else by name.

    A minor bump adds fields and is safe to ignore. A major bump renames or retypes them, and a
    parser that carried on would fail twenty frames deeper on a missing key, where the message
    would name a field rather than the real problem.

    TAGS: inventory, json, version, validation
    """
    declared = text(document, "schemaVersion", context="", default="")
    major, _, _ = declared.strip().partition(".")
    if not major.isdigit() or int(major) != SUPPORTED_SCHEMA_MAJOR:
        raise errors.SchemaVersionError(declared, SUPPORTED_SCHEMA_VERSION)


def refuse_when_unelevated(collector_raw: Mapping[str, Any], document: Mapping[str, Any]) -> None:
    """
    Raise `InventoryRefusedError` unless the collector held the Administrators role.

    This is the single most important line in the module. The refusal envelope carries no
    collection sections at all, so every downstream check would read "no sites, no bindings, no
    ports in use" and pass. The collector's own recorded reason is quoted into the message
    because it names what could not be read.

    TAGS: inventory, elevation, safety, validation
    """
    if flag(collector_raw, "elevated", context="collector", default=False):
        return
    recorded = "; ".join(
        text(entry, "message", context="errors", default="")
        for entry in objects(document, "errors", context="")
        if text(entry, "section", context="errors", default="").strip().lower() == "elevation"
    )
    detail = f" The collector reported: {recorded}" if recorded.strip() else ""
    raise errors.InventoryRefusedError(
        "The inventory collector ran without administrator rights and returned a refusal rather "
        "than an inventory. An unelevated run cannot read applicationHost.config, the HTTP.sys "
        "tables, or the machine certificate store, so its output would describe an empty server "
        "and every port-conflict check would pass. Re-run the collector elevated." + detail
    )


def parse_collector(
    collector_raw: Mapping[str, Any],
    document: Mapping[str, Any],
    collected_at: datetime,
    transport: str,
) -> CollectorInfo:
    """
    Build the provenance record for this run.

    `finished_at` is the document's own `collectedAt`: the collector stamps it once, at the end,
    and there is no separate start time on the wire.

    TAGS: collector, provenance, inventory
    """
    return CollectorInfo(
        script_version=text(collector_raw, "scriptVersion", context="collector"),
        schema_version=SUPPORTED_SCHEMA_MAJOR,
        finished_at=collected_at,
        ran_as=text(collector_raw, "hostName", context="collector"),
        is_elevated=flag(collector_raw, "elevated", context="collector", default=False),
        transport=transport,
    )


def parse_errors(
    document: Mapping[str, Any], collector_raw: Mapping[str, Any]
) -> tuple[InventoryError, ...]:
    """
    Carry every recorded section failure into the snapshot, and add the provenance failures.

    Note the deliberate name collision: `InventoryError` here is the *model* value object, one
    section the collector could not read, while `errors.InventoryError` is the exception raised
    when no inventory could be obtained at all. A recorded failure is data; an exception is the
    absence of data.

    Two facts about the run itself are recorded the same way rather than raised. Under PowerShell
    7 the IIS modules load through a compatibility shim and hand back deserialized objects with a
    broken `IIS:` drive, and a 32-bit process cannot see `%windir%\\System32\\inetsrv` at all
    because of WOW64 redirection. Both produce data that looks fine and is not, so they belong in
    the same channel a check reads when it has to answer "could not verify".

    TAGS: inventory, partial-data, error-handling, provenance, wow64
    """
    recorded: list[InventoryError] = []
    for entry in objects(document, "errors", context=""):
        stage = text(entry, "section", context="errors", default="unknown")
        recorded.append(
            InventoryError(
                stage=stage,
                message=text(entry, "message", context="errors"),
                fatal=stage.strip().lower() in FATAL_ERROR_SECTIONS,
            )
        )

    edition = text(collector_raw, "psEdition", context="collector", default="Desktop")
    if edition.strip().lower() != "desktop":
        recorded.append(
            InventoryError(
                stage="collector.psEdition",
                message=(
                    f"The collector ran under PowerShell edition {edition!r}, not Desktop. The "
                    "IIS modules load through a compatibility shim there and return deserialized "
                    "objects with a broken IIS: drive, so this snapshot may be quietly wrong."
                ),
                fatal=True,
            )
        )
    if not flag(collector_raw, "is64BitProcess", context="collector", default=True):
        recorded.append(
            InventoryError(
                stage="collector.is64BitProcess",
                message=(
                    "The collector ran as a 32-bit process. WOW64 redirection hides "
                    "%windir%\\System32\\inetsrv, so appcmd.exe appears not to exist and IIS can "
                    "be reported as absent on a server that is running it."
                ),
                fatal=True,
            )
        )
    return tuple(recorded)


# --------------------------------------------------------------------------------------
# Shape coercion — tolerant of absence, strict about type
# --------------------------------------------------------------------------------------


def fail(path: str, expected: str, found: object) -> NoReturn:
    """
    Raise a shape violation that names the JSON path, what was expected, and what arrived.

    TAGS: inventory, json, validation, failure-messages
    """
    raise errors.InventoryError(
        f"Inventory document is malformed at {path or 'the root'}: expected {expected}, found "
        f"{type(found).__name__}. The collector and this parser ship together, so a type "
        "mismatch means the script on that server is not the one this build was written for."
    )


def _unnest(items: list[Any]) -> list[Any]:
    """
    Undo a list that was normalised twice on the PowerShell side.

    `[a, b]` wrapped a second time becomes `[[a, b]]`, which makes every per-item property read
    back as an array. A genuine one-element list is untouched, because its element is an object
    rather than a list.

    TAGS: json, defensive, parsing
    """
    while len(items) == 1 and isinstance(items[0], list):
        items = items[0]
    return items


def mapping(container: Mapping[str, Any], key: str, *, context: str) -> dict[str, Any]:
    """
    Read a nested object, treating absent and null alike as "this section was not collected".

    TAGS: json, parsing, partial-data, defensive
    """
    value = container.get(key)
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    fail(json_path(context, key), "an object", value)


def objects(container: Mapping[str, Any], key: str, *, context: str) -> list[dict[str, Any]]:
    """
    Read a list of objects, absorbing the double-normalisation defect and nothing else.

    Absent or null yields an empty list — the guarded-failure contract. Any other type raises:
    the collector routes every list through a normaliser precisely so that zero, one and many
    elements all arrive as arrays, and a value that is not an array means that guarantee is
    broken on that server. Silently accepting one shape hides the regression on every other.

    TAGS: json, parsing, validation, defensive
    """
    value = container.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        fail(json_path(context, key), "an array", value)
    items = _unnest(value)
    parsed: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            fail(f"{json_path(context, key)}[{index}]", "an object", item)
        parsed.append(dict(item))
    return parsed


def strings(container: Mapping[str, Any], key: str, *, context: str) -> tuple[str, ...]:
    """
    Read a list of strings, holding it to the same array guarantee as a list of objects.

    TAGS: json, parsing, validation
    """
    value = container.get(key)
    if value is None:
        return ()
    if not isinstance(value, list):
        fail(json_path(context, key), "an array of strings", value)
    items = _unnest(value)
    for index, item in enumerate(items):
        if not isinstance(item, str):
            fail(f"{json_path(context, key)}[{index}]", "a string", item)
    return tuple(item for item in items if item)


def integers(container: Mapping[str, Any], key: str, *, context: str) -> tuple[int, ...]:
    """
    Read a list of whole numbers, such as the ports a process is listening on.

    TAGS: json, parsing, validation
    """
    value = container.get(key)
    if value is None:
        return ()
    if not isinstance(value, list):
        fail(json_path(context, key), "an array of numbers", value)
    items = _unnest(value)
    for index, item in enumerate(items):
        if isinstance(item, bool) or not isinstance(item, int):
            fail(f"{json_path(context, key)}[{index}]", "a whole number", item)
    return tuple(items)


def text(container: Mapping[str, Any], key: str, *, context: str, default: str = "") -> str:
    """
    Read a string field, tolerating a scalar the serializer left as a number or a boolean.

    TAGS: json, parsing, normalization
    """
    value = container.get(key)
    if value is None:
        return default
    if isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float)):
        return str(value)
    fail(json_path(context, key), "a string", value)


def integer(container: Mapping[str, Any], key: str, *, context: str, default: int = 0) -> int:
    """
    Read a whole number, accepting the digit string a text-mode collector can produce.

    A boolean is rejected rather than accepted as 0 or 1: `True` where a port belongs is a shape
    error, and Python's willingness to treat it as an integer would hide it.

    TAGS: json, parsing, validation
    """
    value = container.get(key)
    if value is None:
        return default
    if isinstance(value, bool):
        fail(json_path(context, key), "a whole number", value)
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("+-").isdigit():
        return int(value.strip())
    fail(json_path(context, key), "a whole number", value)


def flag(container: Mapping[str, Any], key: str, *, context: str, default: bool) -> bool:
    """
    Read a boolean, accepting the text spellings a serializer may emit.

    TAGS: json, parsing, validation
    """
    value = container.get(key)
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _TRUE_TEXT:
            return True
        if text in _FALSE_TEXT:
            return False
    fail(json_path(context, key), "a boolean", value)


def timestamp(value: object, *, context: str) -> datetime | None:
    """
    Parse an ISO-8601 timestamp, normalising it to UTC.

    The trailing `Z` is rewritten to `+00:00` because `datetime.fromisoformat` did not accept it
    before Python 3.11 and this project supports 3.10. A value with no offset is read as UTC,
    which is what the collector emits.

    TAGS: timestamp, datetime, timezone, parsing
    """
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        fail(context, "an ISO-8601 timestamp", value)
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = f"{text[:-1]}+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        fail(context, "an ISO-8601 timestamp", value)
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


def run_state(value: str) -> RunState:
    """
    Map a reported state onto `RunState`, defaulting to UNKNOWN rather than to stopped.

    Guessing "stopped" would make a running site look like a free port, which is the one
    direction this mapping must never fail in.

    TAGS: run-state, iis, service, normalization
    """
    return _RUN_STATES.get(value.strip().lower(), RunState.UNKNOWN)


def json_path(context: str, key: str) -> str:
    """
    Join a context and a key into the dotted path used in failure messages.

    TAGS: failure-messages, parsing
    """
    return f"{context}.{key}" if context else key

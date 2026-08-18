"""
The inventory script is authored once and shipped twice, so the two copies must match.

`scripts/inventory.ps1` is the file a developer edits and the file
`tests/meta/test_inventory_readonly.py` audits. The wheel build force-includes it at
`quayside/resources/ps/inventory.ps1` so the installed application can find it at runtime.

If a checked-in copy exists under `src/` as well and the two ever drift, the audited script and
the shipped script stop being the same thing: the read-only test would pass while a stale — or
mutating — script went out to a production server. Byte-for-byte equality is the only check
that closes that gap, line endings included.

TAGS: meta-tests, inventory, packaging, wheel, drift-detection
LINKS:
- pyproject.toml — the force-include rule that copies the script into the wheel
- scripts/inventory.ps1 — the authoring copy, and the one the read-only scan audits
- tests/meta/test_inventory_readonly.py — the audit that only protects the authoring copy
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

pytestmark = pytest.mark.meta

AUTHORED = Path("scripts") / "inventory.ps1"
PACKAGED = Path("src") / "quayside" / "resources" / "ps" / "inventory.ps1"


def _digest(path: Path) -> str:
    """
    Return the SHA-256 of a file's exact bytes.

    TAGS: hashing, drift-detection
    """
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_inventory_script_exists(repo_root: Path) -> None:
    """
    `scripts/inventory.ps1` is present, because the wheel build force-includes that exact path.

    TAGS: meta-tests, inventory, packaging
    """
    scripts = repo_root / "scripts"
    if not scripts.is_dir():
        pytest.skip("scripts/ does not exist yet")

    path = repo_root / AUTHORED
    assert path.is_file(), (
        f"{AUTHORED.as_posix()} is missing, but pyproject.toml force-includes it into the "
        "wheel at quayside/resources/ps/inventory.ps1. The build will fail without it."
    )


def test_packaged_copy_matches_the_authored_script(repo_root: Path) -> None:
    """
    Any checked-in copy under `src/quayside/resources/ps/` is byte-identical to the authored one.

    TAGS: meta-tests, inventory, packaging, drift-detection
    """
    authored = repo_root / AUTHORED
    packaged = repo_root / PACKAGED
    if not authored.is_file():
        pytest.skip(f"{AUTHORED.as_posix()} has not been written yet")
    if not packaged.is_file():
        pytest.skip(
            f"{PACKAGED.as_posix()} does not exist; the wheel build supplies it via the "
            "force-include in pyproject.toml"
        )

    authored_digest = _digest(authored)
    packaged_digest = _digest(packaged)
    assert authored_digest == packaged_digest, "\n".join(
        [
            "The two copies of inventory.ps1 have drifted apart:",
            "",
            f"  {AUTHORED.as_posix()}  sha256 {authored_digest}  "
            f"{authored.stat().st_size} bytes",
            f"  {PACKAGED.as_posix()}  sha256 {packaged_digest}  "
            f"{packaged.stat().st_size} bytes",
            "",
            "Only the authoring copy is audited by the read-only test, so a stale packaged",
            "copy would ship unchecked. Delete the copy under src/ and let the wheel build's",
            "force-include supply it, or re-copy it from scripts/ verbatim.",
        ]
    )

"""
Engine-wide helpers with no domain of their own — currently, keeping secrets out of output.

One module: `redaction`, the Python counterpart to the collector's `Protect-SensitiveText`. It
lives here rather than under `safety/` because it is not a check and produces no verdict; it is a
text transform that the log bus, the journal, and anything else that renders server output apply
on the way out.

Import from this package rather than from `redaction`, so the module can be split later without a
repository-wide edit.

TAGS: security, secrets, redaction, package, re-export
LINKS:
- src/quayside/core/util/README.md — what belongs here and what does not
- src/quayside/core/util/redaction.py — the implementation these names come from
- src/quayside/controllers/logbus.py — redacts every line before it is buffered for the log pane
- src/quayside/core/executor/journal.py — redacts every record before it is appended to disk
"""

from quayside.core.util.redaction import (
    REDACTED,
    SAFE_ENVIRONMENT_NAMES,
    SECRET_NAME_STEMS,
    LineRedactor,
    looks_like_secret_name,
    redact,
    redact_environment_entry,
    redact_lines,
    redact_structure,
)

__all__ = [
    "REDACTED",
    "SAFE_ENVIRONMENT_NAMES",
    "SECRET_NAME_STEMS",
    "LineRedactor",
    "looks_like_secret_name",
    "redact",
    "redact_environment_entry",
    "redact_lines",
    "redact_structure",
]

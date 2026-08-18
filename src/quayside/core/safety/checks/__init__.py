"""
The eighteen preflight checks, and the runner that turns them into a report.

Import from this package rather than its modules; the grouping is organisational and may change.

TAGS: safety, preflight, safety-check, package, re-export
LINKS:
- src/quayside/core/safety/checks/base.py - the contract every check implements
- src/quayside/core/safety/checks/registry.py - the ordered suite and run_preflight
- src/quayside/core/safety/checks/README.md - what each group covers and why the order matters
- docs/safety-model.md - section 3, the canonical table
"""

from __future__ import annotations

from quayside.core.safety.checks.base import (
    CheckContext,
    PreflightCheck,
    check_result,
    fail,
    passed,
    warn,
)
from quayside.core.safety.checks.registry import ALL_CHECKS, CHECK_NAMES, run_preflight

__all__ = [
    "ALL_CHECKS",
    "CHECK_NAMES",
    "CheckContext",
    "PreflightCheck",
    "check_result",
    "fail",
    "passed",
    "run_preflight",
    "warn",
]

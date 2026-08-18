"""
The refusal layer: the command lint, and in time the ownership registry and preflight checks.

Import from this package rather than its modules, so the internal split can change without
rewriting call sites.

TAGS: safety, banned-operation, veto, package, re-export
LINKS:
- src/quayside/core/safety/banned.py — the command lint exported here
- src/quayside/core/safety/ownership.py — the registry that answers the lint's ownership question
- src/quayside/core/safety/gates.py — typed confirmation for consequential-but-legitimate actions
- src/quayside/core/safety/README.md — what belongs in this package and what does not
- docs/safety-model.md — the threat model these modules implement
"""

from __future__ import annotations

from quayside.core.safety.banned import (
    RULES,
    SUPERVISED_RESTORE_TOKEN,
    BannedRule,
    OwnershipView,
    explain_rules,
    lint_command,
    lint_script,
    split_statements,
)
from quayside.core.safety.gates import (
    GATE_DEFINITIONS,
    ConfirmationLedger,
    GateConfirmation,
    GateDefinition,
    GateRequest,
    definition_for,
    normalize_confirmation,
)
from quayside.core.safety.ownership import (
    ADOPTION_CONFIRMATION,
    REGISTRY_SCHEMA_VERSION,
    SERVER_REGISTRY_PATH,
    DriftFinding,
    OwnershipRegistry,
    load_registry,
    merge_for_review,
    registry_from_json,
    registry_to_json,
    save_registry,
)

__all__ = [
    "ADOPTION_CONFIRMATION",
    "GATE_DEFINITIONS",
    "REGISTRY_SCHEMA_VERSION",
    "RULES",
    "SERVER_REGISTRY_PATH",
    "SUPERVISED_RESTORE_TOKEN",
    "BannedRule",
    "ConfirmationLedger",
    "DriftFinding",
    "GateConfirmation",
    "GateDefinition",
    "GateRequest",
    "OwnershipRegistry",
    "OwnershipView",
    "definition_for",
    "explain_rules",
    "lint_command",
    "lint_script",
    "load_registry",
    "merge_for_review",
    "normalize_confirmation",
    "registry_from_json",
    "registry_to_json",
    "save_registry",
    "split_statements",
]

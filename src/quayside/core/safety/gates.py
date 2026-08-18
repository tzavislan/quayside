"""
Gates: the consequential-but-legitimate actions that need a human to type something exact.

A banned operation is refused outright. A gate is the other case — an action that is genuinely
part of doing the job, and whose blast radius reaches past the site being deployed. Installing a
global IIS module is not wrong; it is just something the operator has to know is about to restart
every site on the machine.

Two design decisions carry the weight here.

**The confirmation is typed, not clicked.** Muscle memory carries people through checkboxes and
"yes" prompts at a rate that makes them worthless as a safety measure. Typing the object's own
name requires reading the dialog, which is the entire point of having one.

**Gates are computed by the planner and travel with the plan.** A step cannot request
confirmation at apply time. By then the operator has already approved and walked away, and a
surprise prompt mid-apply is precisely the moment when people click through to make it stop.

TAGS: safety, gate, confirmation, risk, planning, veto
LINKS:
- src/quayside/core/models/plan.py — GateId and RiskLevel, the closed sets this builds on
- src/quayside/core/errors.py — GateNotConfirmedError, raised when apply reaches an unconfirmed gate
- src/quayside/core/safety/banned.py — the harder answer: operations no confirmation can unlock
- docs/safety-model.md — section 6, the gate table and the rationale for each
- tests/unit/test_gates.py — including the near-miss cases the typed check must reject
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone

from quayside.core.errors import GateNotConfirmedError
from quayside.core.models import GateId, RiskLevel

__all__ = [
    "GATE_DEFINITIONS",
    "GateConfirmation",
    "GateDefinition",
    "GateRequest",
    "ConfirmationLedger",
    "definition_for",
    "normalize_confirmation",
]


@dataclass(frozen=True)
class GateDefinition:
    """
    The static description of one gate: what it does and how bad it is.

    Separate from `GateRequest` because this half never varies. The definition is what the docs
    and the dialog headline render; the request adds the specifics of one plan.

    TAGS: safety, gate, value-object, documentation
    """

    gate_id: GateId
    title: str
    what_changes: str
    scope: RiskLevel
    reversible: bool
    why_gated: str

    @property
    def scope_label(self) -> str:
        """
        The scope as a phrase for a dialog, not an enum name.

        TAGS: presentation, risk
        """
        return (
            "the whole server"
            if self.scope is RiskLevel.SERVER_GLOBAL
            else "only the site being deployed"
        )


GATE_DEFINITIONS: Mapping[GateId, GateDefinition] = {
    GateId.MAINTENANCE_WINDOW_MODULE_INSTALL: GateDefinition(
        gate_id=GateId.MAINTENANCE_WINDOW_MODULE_INSTALL,
        title="Install the HttpPlatformHandler IIS module",
        what_changes=(
            "Runs the HttpPlatformHandler MSI, which registers a global IIS module and restarts "
            "IIS as part of the install"
        ),
        scope=RiskLevel.SERVER_GLOBAL,
        reversible=False,
        why_gated=(
            "the restart drops in-flight connections for every site on the machine, not just "
            "this one. It is brief and it happens once, but it should happen when somebody chose "
            "the moment"
        ),
    ),
    GateId.NODE_RUNTIME_INSTALL: GateDefinition(
        gate_id=GateId.NODE_RUNTIME_INSTALL,
        title="Install a side-by-side Node.js runtime",
        what_changes=(
            "Extracts a Node runtime into a directory this tool owns and pins its absolute path "
            "in the site's web.config. No existing Node installation is modified and PATH is "
            "left alone"
        ),
        scope=RiskLevel.SITE_LOCAL,
        reversible=True,
        why_gated=(
            "it is still software being installed on somebody's server. The scope is narrow by "
            "design, and the operator should be the one who decided that is acceptable"
        ),
    ),
    GateId.SUPERVISED_CONFIG_RESTORE: GateDefinition(
        gate_id=GateId.SUPERVISED_CONFIG_RESTORE,
        title="Restore IIS configuration from a backup",
        what_changes=(
            "Rewrites server-wide IIS configuration from a captured backup, for every site on "
            "the machine"
        ),
        scope=RiskLevel.SERVER_GLOBAL,
        reversible=False,
        why_gated=(
            "it also reverts any change an administrator made after the backup was taken, "
            "including changes to sites this tool has never touched. Per-step rollback from the "
            "journal is the normal path; this is the last resort"
        ),
    ),
    GateId.ARR_PROXY_ENABLE: GateDefinition(
        gate_id=GateId.ARR_PROXY_ENABLE,
        title="Enable the server-wide ARR proxy",
        what_changes=(
            "Sets system.webServer/proxy enabled=true at server level, which activates every "
            "dormant absolute-URL rewrite rule on every site"
        ),
        scope=RiskLevel.SERVER_GLOBAL,
        reversible=True,
        why_gated=(
            "rules that have been failing harmlessly for years start proxying the moment this is "
            "flipped. The gate enumerates each rule it would wake and the site that owns it, "
            "because nobody remembers what is in a web.config they last edited in 2019"
        ),
    ),
    GateId.EXISTING_SITE_ADOPTION: GateDefinition(
        gate_id=GateId.EXISTING_SITE_ADOPTION,
        title="Adopt an existing site",
        what_changes=(
            "Records a site this tool did not create as owned, after which it may be modified "
            "and redeployed like any other managed site"
        ),
        scope=RiskLevel.SITE_LOCAL,
        reversible=True,
        why_gated=(
            "everything downstream trusts the ownership registry. This is the one place that "
            "trust is created, so it is the one place it can be created wrongly"
        ),
    ),
    GateId.SHARED_APP_POOL_CHANGE: GateDefinition(
        gate_id=GateId.SHARED_APP_POOL_CHANGE,
        title="Modify an application pool shared with other sites",
        what_changes=(
            "Changes or recycles an application pool that more than one site runs in"
        ),
        scope=RiskLevel.SERVER_GLOBAL,
        reversible=True,
        why_gated=(
            "the blast radius is every site in the pool. A recycle that looks local is an "
            "outage for whoever else is in there"
        ),
    ),
}


def definition_for(gate_id: GateId) -> GateDefinition:
    """
    The definition for one gate.

    TAGS: safety, gate, lookup
    """
    try:
        return GATE_DEFINITIONS[gate_id]
    except KeyError as error:  # pragma: no cover - GateId is a closed set
        raise KeyError(f"no definition for gate {gate_id!r}") from error


def normalize_confirmation(text: str) -> str:
    """
    Reduce typed input for comparison: trimmed, internally single-spaced, case-folded.

    Deliberately forgiving about *whitespace and case* and unforgiving about everything else.
    Someone who typed the right name with a trailing space meant it; someone who typed "yes" did
    not. Making the check hostile to trailing spaces would only train people to paste.

    TAGS: safety, gate, normalization, confirmation
    """
    return " ".join(text.split()).casefold()


@dataclass(frozen=True)
class GateRequest:
    """
    One gate as it appears in a specific plan, with the phrase this operator must type.

    `expected_phrase` is the object's own name — the site being adopted, the pool being recycled —
    rather than a generic token, so the words being typed are the words that identify the thing
    about to change.

    `details` carries the specifics that make the dialog worth reading: which rewrite rules would
    wake, which sites share the pool. A gate that says only "this is risky" teaches nothing.

    TAGS: safety, gate, confirmation, value-object
    """

    gate_id: GateId
    expected_phrase: str
    step_id: str = ""
    details: tuple[str, ...] = field(default_factory=tuple)

    @property
    def definition(self) -> GateDefinition:
        """
        TAGS: safety, gate, lookup
        """
        return definition_for(self.gate_id)

    def matches(self, typed: str) -> bool:
        """
        Whether typed input satisfies this gate.

        TAGS: safety, gate, confirmation
        """
        return normalize_confirmation(typed) == normalize_confirmation(self.expected_phrase)

    def prompt(self) -> str:
        """
        The full text shown before the input box.

        Order matters: what changes, then scope, then reversibility, then the details, and the
        instruction last. An operator who reads only the first line should still learn the thing
        most likely to surprise them.

        TAGS: safety, gate, presentation, confirmation
        """
        definition = self.definition
        lines = [
            definition.title,
            "",
            definition.what_changes + ".",
            f"Scope: {definition.scope_label}.",
            f"Reversible: {'yes' if definition.reversible else 'no'}.",
            "",
            f"Why this needs confirming: {definition.why_gated}.",
        ]
        if self.details:
            lines += ["", "Specifically:"]
            lines += [f"  - {detail}" for detail in self.details]
        lines += ["", f"To proceed, type: {self.expected_phrase}"]
        return "\n".join(lines)


@dataclass(frozen=True)
class GateConfirmation:
    """
    A gate that was satisfied, and the evidence of it.

    The typed string and the timestamp are recorded verbatim so the journal preserves who agreed
    to what after the session that agreed is gone.

    TAGS: safety, gate, confirmation, audit-trail, record
    """

    gate_id: GateId
    typed: str
    confirmed_at: datetime
    step_id: str = ""

    def to_journal(self) -> dict[str, str]:
        """
        The journal entry for this confirmation.

        TAGS: safety, gate, journal, serialization
        """
        return {
            "gateId": self.gate_id.value,
            "typed": self.typed,
            "confirmedAt": self.confirmed_at.isoformat(),
            "stepId": self.step_id,
        }


class ConfirmationLedger:
    """
    The gates confirmed for one apply, and the check the executor makes before each step.

    Holds confirmations rather than booleans so the journal can record the evidence, and so a
    confirmation cannot be fabricated by setting a flag somewhere downstream.

    TAGS: safety, gate, confirmation, audit-trail, enforcement
    """

    def __init__(self, confirmations: Iterable[GateConfirmation] = ()) -> None:
        self._confirmations: tuple[GateConfirmation, ...] = tuple(confirmations)

    @property
    def confirmations(self) -> tuple[GateConfirmation, ...]:
        """
        TAGS: safety, gate, audit-trail
        """
        return self._confirmations

    def confirmed_gates(self) -> frozenset[GateId]:
        """
        TAGS: safety, gate, lookup
        """
        return frozenset(item.gate_id for item in self._confirmations)

    def confirm(
        self, request: GateRequest, typed: str, *, at: datetime | None = None
    ) -> ConfirmationLedger:
        """
        Record a confirmation, raising `GateNotConfirmedError` when the phrase does not match.

        Returns a new ledger. The executor is handed a finished ledger before apply begins, so a
        mutable one would allow a gate to be satisfied halfway through — which is exactly the
        surprise-prompt-mid-apply this design refuses.

        TAGS: safety, gate, confirmation, immutability
        """
        if not request.matches(typed):
            raise GateNotConfirmedError(request.gate_id.value, request.step_id or "(no step)")
        confirmation = GateConfirmation(
            gate_id=request.gate_id,
            typed=typed.strip(),
            confirmed_at=at or datetime.now(timezone.utc),
            step_id=request.step_id,
        )
        return ConfirmationLedger((*self._confirmations, confirmation))

    def require(self, gate_id: GateId, step_id: str) -> None:
        """
        Raise unless `gate_id` was confirmed. Called by the executor before a gated step.

        TAGS: safety, gate, enforcement, veto
        """
        if gate_id not in self.confirmed_gates():
            raise GateNotConfirmedError(gate_id.value, step_id)

    def outstanding(self, requests: Sequence[GateRequest]) -> tuple[GateRequest, ...]:
        """
        The requests in a plan that have not been confirmed yet.

        Lets the UI show what remains before apply can start, rather than discovering it one
        step at a time during execution.

        TAGS: safety, gate, planning, reporting
        """
        confirmed = self.confirmed_gates()
        return tuple(request for request in requests if request.gate_id not in confirmed)

"""
A gate is only worth having if the confirmation cannot be satisfied by reflex.

These tests are mostly about the near misses. "yes", "y", the gate's own name instead of the
object's, an empty string — every one of them is something a person types without reading, and
every one of them must fail. The forgiving cases are tested too, because a check that rejects a
trailing space only teaches people to paste.

TAGS: unit-tests, safety, gate, confirmation, veto
LINKS:
- src/quayside/core/safety/gates.py — the module under test
- src/quayside/core/models/plan.py — GateId and RiskLevel, the closed sets it builds on
- docs/safety-model.md — section 6, the gate table these assertions encode
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from quayside.core.errors import GateNotConfirmedError
from quayside.core.models import GateId, RiskLevel
from quayside.core.safety.gates import (
    GATE_DEFINITIONS,
    ConfirmationLedger,
    GateRequest,
    definition_for,
    normalize_confirmation,
)

ADOPTION = GateRequest(
    gate_id=GateId.EXISTING_SITE_ADOPTION,
    expected_phrase="GammaWeb",
    step_id="adopt-site",
    details=("GammaWeb currently serves gamma-example.com",),
)


# --------------------------------------------------------------------------------------
# The typed check
# --------------------------------------------------------------------------------------


def test_the_exact_phrase_is_accepted() -> None:
    """
    TAGS: unit-tests, safety, gate, confirmation
    """
    assert ADOPTION.matches("GammaWeb")


@pytest.mark.parametrize(
    "typed", ["gammaweb", "GAMMAWEB", "  GammaWeb  ", "GammaWeb\n"]
)
def test_case_and_surrounding_whitespace_are_forgiven(typed: str) -> None:
    """
    Someone who typed the right name with a stray space meant it.

    Being hostile about whitespace buys no safety and trains people to copy-paste, which defeats
    the point of typing it.

    TAGS: unit-tests, safety, gate, confirmation, normalization
    """
    assert ADOPTION.matches(typed)


@pytest.mark.parametrize(
    "typed",
    [
        "",
        " ",
        "y",
        "yes",
        "YES",
        "ok",
        "confirm",
        "EXISTING_SITE_ADOPTION",
        "existing-site-adoption",
        "GammaApp",
        "GammaWeb2",
        "BetaApp",
    ],
)
def test_reflexive_and_near_miss_answers_are_rejected(typed: str) -> None:
    """
    The whole justification for a typed gate: none of these can pass.

    `EXISTING_SITE_ADOPTION` is in the list deliberately — the gate's own identifier is visible
    on screen, so it is the most tempting thing to type without engaging with what it names.

    TAGS: unit-tests, safety, gate, confirmation, veto
    """
    assert not ADOPTION.matches(typed)


def test_internal_whitespace_is_collapsed_but_not_ignored() -> None:
    """
    Two spaces between words is a typo; missing words is a different answer.

    TAGS: unit-tests, safety, gate, normalization
    """
    request = GateRequest(gate_id=GateId.SHARED_APP_POOL_CHANGE, expected_phrase="Default App Pool")
    assert request.matches("Default  App   Pool")
    assert not request.matches("DefaultAppPool")
    assert not request.matches("Default App")


def test_normalization_is_exposed_and_consistent() -> None:
    """
    TAGS: unit-tests, safety, gate, normalization
    """
    assert normalize_confirmation("  Foo   Bar \n") == normalize_confirmation("foo bar")


# --------------------------------------------------------------------------------------
# Definitions
# --------------------------------------------------------------------------------------


def test_every_gate_id_has_a_definition() -> None:
    """
    `GateId` is a closed set, and a gate with no definition would render a blank dialog.

    TAGS: unit-tests, safety, gate, documentation, contract
    """
    assert set(GATE_DEFINITIONS) == set(GateId)
    for gate_id in GateId:
        definition = definition_for(gate_id)
        assert definition.title
        assert definition.what_changes
        assert definition.why_gated


def test_server_global_gates_are_marked_as_such() -> None:
    """
    The three gates that reach past the deployed site must say so.

    Getting this wrong would render "only the site being deployed" above an action that restarts
    every site on the machine.

    TAGS: unit-tests, safety, gate, risk
    """
    server_global = {
        gate_id
        for gate_id, definition in GATE_DEFINITIONS.items()
        if definition.scope is RiskLevel.SERVER_GLOBAL
    }
    assert server_global == {
        GateId.MAINTENANCE_WINDOW_MODULE_INSTALL,
        GateId.SUPERVISED_CONFIG_RESTORE,
        GateId.ARR_PROXY_ENABLE,
        GateId.SHARED_APP_POOL_CHANGE,
    }


def test_irreversible_gates_are_marked_irreversible() -> None:
    """
    An IIS restart cannot be un-restarted, and a config restore cannot be un-restored.

    TAGS: unit-tests, safety, gate, risk, rollback
    """
    assert not definition_for(GateId.MAINTENANCE_WINDOW_MODULE_INSTALL).reversible
    assert not definition_for(GateId.SUPERVISED_CONFIG_RESTORE).reversible


def test_the_prompt_states_change_scope_and_reversibility_before_the_instruction() -> None:
    """
    An operator who reads only the first lines should still learn the surprising part.

    TAGS: unit-tests, safety, gate, presentation
    """
    prompt = ADOPTION.prompt()
    assert "Scope:" in prompt
    assert "Reversible:" in prompt
    assert prompt.index("Scope:") < prompt.index("To proceed, type:")
    assert "GammaWeb currently serves gamma-example.com" in prompt
    assert prompt.rstrip().endswith("GammaWeb")


def test_the_prompt_names_the_blast_radius_for_a_server_global_gate() -> None:
    """
    TAGS: unit-tests, safety, gate, presentation, risk
    """
    request = GateRequest(
        gate_id=GateId.MAINTENANCE_WINDOW_MODULE_INSTALL, expected_phrase="INSTALL MODULE"
    )
    prompt = request.prompt()
    assert "the whole server" in prompt
    assert "Reversible: no" in prompt


# --------------------------------------------------------------------------------------
# The ledger
# --------------------------------------------------------------------------------------


def test_confirming_records_the_typed_string_and_a_timestamp() -> None:
    """
    The journal has to preserve who agreed to what after the session is gone.

    TAGS: unit-tests, safety, gate, audit-trail, journal
    """
    at = datetime(2026, 8, 15, 17, 38, tzinfo=timezone.utc)
    ledger = ConfirmationLedger().confirm(ADOPTION, "  GammaWeb ", at=at)

    entry = ledger.confirmations[0]
    assert entry.typed == "GammaWeb"
    assert entry.confirmed_at == at
    assert entry.step_id == "adopt-site"
    assert entry.to_journal()["gateId"] == GateId.EXISTING_SITE_ADOPTION.value


def test_a_wrong_phrase_raises_rather_than_returning_false() -> None:
    """
    Confirmation is not a predicate a caller can forget to check.

    TAGS: unit-tests, safety, gate, veto, contract
    """
    with pytest.raises(GateNotConfirmedError) as caught:
        ConfirmationLedger().confirm(ADOPTION, "yes")
    assert caught.value.gate_id == GateId.EXISTING_SITE_ADOPTION.value
    assert caught.value.step_id == "adopt-site"


def test_the_ledger_is_immutable() -> None:
    """
    A mutable ledger would let a gate be satisfied halfway through an apply.

    That is the surprise-prompt-mid-apply this design exists to refuse: by then the operator has
    approved and walked away.

    TAGS: unit-tests, safety, gate, immutability
    """
    empty = ConfirmationLedger()
    filled = empty.confirm(ADOPTION, "GammaWeb")
    assert len(empty.confirmations) == 0
    assert len(filled.confirmations) == 1


def test_require_passes_for_a_confirmed_gate_and_raises_otherwise() -> None:
    """
    The check the executor makes immediately before running a gated step.

    TAGS: unit-tests, safety, gate, enforcement
    """
    ledger = ConfirmationLedger().confirm(ADOPTION, "GammaWeb")
    ledger.require(GateId.EXISTING_SITE_ADOPTION, "adopt-site")

    with pytest.raises(GateNotConfirmedError):
        ledger.require(GateId.ARR_PROXY_ENABLE, "enable-proxy")


def test_confirming_one_gate_does_not_confirm_another() -> None:
    """
    Confirmations are per gate, not a global "the operator is paying attention" flag.

    TAGS: unit-tests, safety, gate, veto
    """
    ledger = ConfirmationLedger().confirm(ADOPTION, "GammaWeb")
    assert ledger.confirmed_gates() == frozenset({GateId.EXISTING_SITE_ADOPTION})
    for other in set(GateId) - {GateId.EXISTING_SITE_ADOPTION}:
        with pytest.raises(GateNotConfirmedError):
            ledger.require(other, "some-step")


def test_outstanding_reports_what_still_needs_confirming() -> None:
    """
    The UI must be able to show everything remaining before apply starts.

    TAGS: unit-tests, safety, gate, planning, reporting
    """
    install = GateRequest(
        gate_id=GateId.MAINTENANCE_WINDOW_MODULE_INSTALL,
        expected_phrase="INSTALL MODULE",
        step_id="install-httpplatform",
    )
    requests = [ADOPTION, install]

    assert ConfirmationLedger().outstanding(requests) == (ADOPTION, install)

    partial = ConfirmationLedger().confirm(ADOPTION, "GammaWeb")
    assert partial.outstanding(requests) == (install,)

    both = partial.confirm(install, "install module")
    assert both.outstanding(requests) == ()

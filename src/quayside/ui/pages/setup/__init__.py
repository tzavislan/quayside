"""
The guided new-project walkthrough, exported so the shell can resolve one name.

`SetupPage` is what `SETUP_SPEC` and the launch screen both look for. The copy is exported beside
it because the sentences an operator reads are the reviewable part of this flow: a test asserts
against `SETUP_STEPS` rather than against a literal, so a paragraph cannot be quietly rewritten
into something that no longer says what happens on a shared server.

Import from this package rather than from its modules. The split between the script (`steps.py`)
and the machinery (`page.py`) is an arrangement of one screen, and moving a sentence across it
should not be an edit anywhere else.

TAGS: gui, pyside6, package, re-export, navigation, project, deployment
LINKS:
- src/quayside/ui/pages/setup/README.md — the flow, its eight steps, and what each one teaches
- src/quayside/ui/pages/setup/page.py — SetupPage, the stepper and the stack it walks
- src/quayside/ui/pages/setup/steps.py — every sentence the flow shows, and its refusals
- src/quayside/ui/main_window.py — SETUP_SPEC, which resolves this package by name
- src/quayside/ui/pages/welcome_page.py — SETUP_PAGE_TARGET, the launch screen's handoff
"""

from quayside.ui.pages.setup.page import SetupPage
from quayside.ui.pages.setup.steps import (
    SETUP_STEPS,
    STEP_KEYS,
    Field,
    FieldKind,
    ReviewRow,
    SetupStep,
    bindings_for,
    blocking_problem,
    first_problem,
    is_yes,
    review_rows,
    step_for,
)

__all__ = [
    "SETUP_STEPS",
    "STEP_KEYS",
    "Field",
    "FieldKind",
    "ReviewRow",
    "SetupPage",
    "SetupStep",
    "bindings_for",
    "blocking_problem",
    "first_problem",
    "is_yes",
    "review_rows",
    "step_for",
]

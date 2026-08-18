# `ui/pages/deploy/` — the deployment wizard

Five stages in one direction: **Project → Target → Preflight → Plan → Apply**. This is the screen
an operator uses to actually put a site on a server that is already hosting other people's
businesses, so it is the last thing standing between a careful engine and somebody's outage.

Like everything under `ui/`, nothing here decides whether a deployment is safe. Every judgement —
is this project deployable, does this request validate, do the checks clear, will the planner build
this, may this step run — is made in
[`deploy_controller.py`](../../../controllers/deploy_controller.py) and arrives here as an object or
a boolean.

TAGS: gui, pyside6, package-map, readme, deployment, navigation, approval, layout
LINKS:
- [wizard.py](wizard.py) — `DeployPage`, the stepper and the stage stack
- [../../../controllers/deploy_controller.py](../../../controllers/deploy_controller.py) — the controller every stage is constructed with
- [../../widgets/check_list.py](../../widgets/check_list.py) — the preflight rows and their acknowledgements
- [../../widgets/plan_view.py](../../widgets/plan_view.py) — the plan table, and how a server-global step is drawn
- [../../widgets/gate_dialog.py](../../widgets/gate_dialog.py) — the typed confirmation a gated step needs
- [../README.md](../README.md) — the page contract this wizard is registered under
- [../../../../../tests/gui/test_deploy_wizard.py](../../../../../tests/gui/test_deploy_wizard.py) — how these are tested headless

---

## What lives here

| File | Purpose |
| --- | --- |
| [`wizard.py`](wizard.py) | `DeployPage`: the stepper, the stage stack, and the Back/Next footer that guards the way forward |
| [`project_page.py`](project_page.py) | `ProjectStage`: choose the folder, read what was detected, build and package the release |
| [`target_page.py`](target_page.py) | `TargetStage`: site, pool, deploy root, host header, ports, node version — validated into a `DeploymentSpec` |
| [`preflight_page.py`](preflight_page.py) | `PreflightStage`: run the eighteen checks and read every verdict |
| [`plan_page.py`](plan_page.py) | `PlanStage`: build the plan, or render the planner's refusal, and review every step |
| [`apply_page.py`](apply_page.py) | `ApplyStage`: confirm the gates, run the plan, and offer the unwind if a step fails |

## The stage contract

A stage is a `QWidget` constructed with the `DeployController` and offering three things:

```python
class SomeStage(QWidget):
    changed = Signal()             # emit whenever can_advance() might have changed
    def can_advance(self) -> bool: ...
    def refresh(self) -> None: ...
```

There is deliberately no base class. A shared parent would have to live in `wizard.py`, which
imports every stage, and the circular import that follows costs more than three repeated lines.
`wizard.py` connects `changed`, calls `refresh()` on entry, and asks `can_advance()` before it lets
the Next button do anything.

## Why the Next button is the interesting part

```
Project ──► Target ──► Preflight ──► Plan ──► Apply
   │           │            │          │        │
 artifact    spec       no FAIL,     a plan    (last)
 exists     validates   warnings      exists
                        acknowledged
```

`DeployPage.advance()` asks the current stage and does nothing when the answer is no. There is no
parameter, no modifier key and no developer switch that changes that, and the preflight stage's
answer is `DeployController.preflight_clears` — a single boolean that is false while any check
failed. **A single FAIL stops the wizard, and adding an override is the defect, not the feature.**

Warnings are different in kind and are treated differently: each one carries its own checkbox in
[`check_list.py`](../../widgets/check_list.py), and Next stays closed until every one has been
ticked individually. One "accept all" control is a control people learn to press without reading,
which would turn the entire WARN tier into decoration.

Backwards is always allowed. Editing the target discards the composed request *and* the plan built
from it, so nothing stale survives the walk back.

## Two things this screen is shaped around

**A `PlanError` is a normal outcome.** The planner refuses rather than guessing — no
`httpPlatformHandler` module and no installer supplied, a snapshot from a different machine, a site
name that already belongs to somebody else. The plan stage renders the planner's own sentence in
place of the table, because that sentence names what has to be supplied, and two of the three are
supplied by the fields at the top of that stage.

**Server-global steps must not look like site-local ones.** Most steps can only break the site being
deployed; a few interrupt every business on the machine. `PlanView` draws those in the failure
colour, in bold, on a raised background, with the words spelled out — three cues, because any one of
them is a single accessibility setting away from invisible.

## Gates

Every gate is confirmed **before** the apply starts and never during it. By the time commands are
going out the operator may have walked away, and a dialog that appeared mid-run arrives exactly when
people click through to make it stop. `ApplyStage` lists them above the Apply button, which stays
disabled while any is outstanding; `PlanExecutor` checks them again for itself, because a question
asked in an interface is not an enforcement point.

The confirmation is typed, and the phrase is the object's own name — the server being restarted, the
pool being recycled. `GateDialog` never pre-fills the field and never shows the phrase as a
placeholder, and it calls `GateRequest.matches` rather than comparing strings itself, so the
interface cannot be more permissive than the ledger. `"yes"` does not work.

## Rollback

The executor runs with `rollback_on_failure=False`. A failure on a shared server is a moment
somebody may want to look at the box before anything else moves, so the unwind waits behind a
button, and what it reversed is then shown step by step — "it rolled back" and "four steps were
reversed and one could not be" are different facts, and only one of them means the operator is
finished.

## Testing a stage

Marked `@pytest.mark.gui` and run offscreen against the simulated estate. Assert on state and
signals — a label's text, a button's enabled state, a controller's outcome — never on focus or
window activation, which behave differently with no window manager.

Inject the controller. `DeployPage(app_controller, deploy_controller)` is how a test points the
journal at a temporary directory rather than at the developer's own `%LOCALAPPDATA%`.

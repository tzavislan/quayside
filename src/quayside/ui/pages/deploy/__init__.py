"""
The deploy wizard and its five stages, exported so the shell can resolve one name.

`DeployPage` is what `PAGE_SPECS` looks for; the stage widgets are exported beside it because a
test drives them directly, and because a later screen — a redeploy of an existing site, say — will
reuse the target and plan stages rather than growing a second copy of them.

Import from this package rather than from its modules: the split into one file per stage is an
arrangement of one screen, and moving something between them should not be an edit anywhere else.

TAGS: gui, pyside6, package, re-export, navigation, deployment
LINKS:
- src/quayside/ui/pages/deploy/README.md — the stage contract and how the five fit together
- src/quayside/ui/pages/deploy/wizard.py — DeployPage, the shell the stages live in
- src/quayside/ui/pages/__init__.py — re-exports DeployPage under the name PAGE_SPECS resolves
- src/quayside/controllers/deploy_controller.py — the controller every stage is constructed with
"""

from quayside.ui.pages.deploy.apply_page import ApplyStage
from quayside.ui.pages.deploy.plan_page import PlanStage
from quayside.ui.pages.deploy.preflight_page import PreflightStage
from quayside.ui.pages.deploy.project_page import ProjectStage
from quayside.ui.pages.deploy.target_page import TargetStage
from quayside.ui.pages.deploy.wizard import STAGE_TITLES, DeployPage

__all__ = [
    "STAGE_TITLES",
    "ApplyStage",
    "DeployPage",
    "PlanStage",
    "PreflightStage",
    "ProjectStage",
    "TargetStage",
]

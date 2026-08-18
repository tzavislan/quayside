"""
The deploy wizard: five stages in one direction, and a Next button that is the whole point.

Project, Target, Preflight, Plan, Apply. The order is not a convenience — it is the plan/apply
separation made visible. Nothing is asked of the server until the target is described, no plan is
built until the checks have run against a snapshot somebody took, and no command is dispatched
until a plan has been read and its gates typed out in full.

**The Next button is the enforcement surface.** Each stage answers `can_advance()` for itself and
the shell asks it; there is no path through this widget that skips a stage, and there is no control
that overrides an answer. On the preflight stage that answer is `DeployController.preflight_clears`,
which is false while any check failed — so "a single FAIL stops the deployment" is one boolean in
one place rather than a rule everybody has to remember.

Backwards is always allowed. An operator who has read the plan and wants to change a port should be
able to walk back and do it, and the stages behind them are still true of what was asked for.
Changing the target discards the request and, with it, the plan built from it, so nothing stale
survives the walk back.

TAGS: gui, pyside6, navigation, layout, deployment, approval, veto, ux
LINKS:
- src/quayside/controllers/deploy_controller.py — the controller every stage is constructed with
- src/quayside/ui/pages/deploy/README.md — the stage contract this shell relies on
- src/quayside/ui/pages/deploy/preflight_page.py — the stage whose answer is the safety property
- src/quayside/ui/main_window.py — PAGE_SPECS, which resolves DeployPage by name
- src/quayside/ui/theme.py — the palette the stepper is drawn from
"""

from __future__ import annotations

from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.controllers.deploy_controller import STAGE_KEYS, DeployController
from quayside.ui.pages.deploy.apply_page import ApplyStage
from quayside.ui.pages.deploy.plan_page import PlanStage
from quayside.ui.pages.deploy.preflight_page import PreflightStage
from quayside.ui.pages.deploy.project_page import ProjectStage
from quayside.ui.pages.deploy.target_page import TargetStage
from quayside.ui.theme import DARK, ui_font

__all__ = ["STAGE_TITLES", "DeployPage"]

# The label on each step of the stepper. Presentation, so it lives here rather than beside the
# controller's `STAGE_KEYS`, which is the ordering the whole wizard is built from.
STAGE_TITLES: dict[str, str] = {
    "project": "1. Project",
    "target": "2. Target",
    "preflight": "3. Preflight",
    "plan": "4. Plan",
    "apply": "5. Apply",
}

_STAGE_CLASSES = {
    "project": ProjectStage,
    "target": TargetStage,
    "preflight": PreflightStage,
    "plan": PlanStage,
    "apply": ApplyStage,
}

# What Next says on each stage. The last one has nowhere to go, so it says so rather than being
# unlabelled, and the wizard disables it.
_NEXT_TEXT: dict[str, str] = {
    "project": "Next: target",
    "target": "Next: preflight",
    "preflight": "Next: plan",
    "plan": "Next: apply",
    "apply": "Deployment complete",
}


class DeployPage(QWidget):
    """
    The five-stage deployment wizard: a stepper, a stage, and a footer that guards the way forward.

    Constructed with the session's `AppController`, per the page contract. A `DeployController` is
    built for it unless one is supplied, which is how a test drives the wizard against a temporary
    journal root instead of the operator's own.

    TAGS: gui, pyside6, navigation, deployment, layout
    LINKS:
    - src/quayside/ui/main_window.py — registers this as the deploy stage of the shell
    """

    def __init__(
        self,
        controller: AppController,
        deploy: DeployController | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("deployPage")
        self._app = controller
        self._deploy = deploy if deploy is not None else DeployController(controller, parent=self)

        self._steps: dict[str, QLabel] = {}
        self._stages: dict[str, QWidget] = {}
        self._stack = QStackedWidget()
        self._back = QPushButton("Back")
        self._next = QPushButton()
        self._hint = QLabel()

        self._build_layout()
        self._connect_signals()
        self.select_stage(STAGE_KEYS[0])

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        The stepper across the top, the current stage in the middle, the footer at the bottom.

        TAGS: gui, layout, navigation
        """
        stepper = QFrame()
        stepper.setObjectName("deployStepper")
        stepper_layout = QHBoxLayout(stepper)
        stepper_layout.setContentsMargins(0, 0, 0, 0)
        stepper_layout.setSpacing(18)
        for key in STAGE_KEYS:
            label = QLabel(STAGE_TITLES[key])
            label.setObjectName(f"step_{key}")
            label.setFont(ui_font(10))
            self._steps[key] = label
            stepper_layout.addWidget(label)
        stepper_layout.addStretch(1)

        self._stack.setObjectName("deployStack")
        for key in STAGE_KEYS:
            stage = _STAGE_CLASSES[key](self._deploy)
            self._stages[key] = stage
            self._stack.addWidget(stage)

        self._back.setObjectName("deployBackButton")
        self._next.setObjectName("deployNextButton")
        self._next.setProperty("primary", "true")
        self._hint.setObjectName("deployHint")
        self._hint.setWordWrap(True)
        self._hint.setProperty("muted", "true")

        footer = QHBoxLayout()
        footer.setSpacing(8)
        footer.addWidget(self._back)
        footer.addWidget(self._hint, 1)
        footer.addWidget(self._next)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(14)
        layout.addWidget(stepper)
        layout.addWidget(self._stack, 1)
        layout.addLayout(footer)

    def _connect_signals(self) -> None:
        """
        Wire the footer buttons and every stage's `changed` signal into one redraw.

        TAGS: gui, navigation, controllers
        """
        self._back.clicked.connect(self.retreat)
        self._next.clicked.connect(self.advance)
        for stage in self._stages.values():
            stage.changed.connect(self._sync)
        self._deploy.busy_changed.connect(lambda _busy: self._sync())

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def deploy(self) -> DeployController:
        """
        The controller every stage on this page goes through.

        TAGS: gui, controllers
        """
        return self._deploy

    @property
    def stack(self) -> QStackedWidget:
        """
        The stage stack.

        TAGS: gui, navigation
        """
        return self._stack

    @property
    def stage_keys(self) -> tuple[str, ...]:
        """
        Every stage key, in the order the wizard walks them.

        TAGS: gui, navigation, ordering
        """
        return STAGE_KEYS

    @property
    def current_stage_key(self) -> str:
        """
        The key of the stage currently on screen.

        TAGS: gui, navigation
        """
        index = self._stack.currentIndex()
        return STAGE_KEYS[index] if 0 <= index < len(STAGE_KEYS) else ""

    @property
    def back_button(self) -> QPushButton:
        """
        The button that returns to the previous stage.

        TAGS: gui, pyside6, navigation
        """
        return self._back

    @property
    def next_button(self) -> QPushButton:
        """
        The button that advances, and refuses to while the current stage says it may not.

        TAGS: gui, pyside6, navigation, approval, veto
        """
        return self._next

    @property
    def hint(self) -> str:
        """
        The sentence between the two footer buttons, which says why Next is closed.

        TAGS: gui, navigation, ux, presentation
        """
        return self._hint.text()

    def stage(self, key: str) -> QWidget | None:
        """
        One stage widget by key, or None when the key is not one of the five.

        TAGS: gui, navigation, lookup
        """
        return self._stages.get(key)

    def select_stage(self, key: str) -> bool:
        """
        Show one stage by key, reporting whether the key was one this wizard knows.

        Backwards and forwards alike. This is navigation, not approval: `advance` is what asks the
        current stage whether the deployment may proceed, and it is the only path the Next button
        takes.

        TAGS: gui, navigation
        """
        if key not in self._stages:
            return False
        self._stack.setCurrentIndex(STAGE_KEYS.index(key))
        current = self._stages[key]
        current.refresh()
        self._sync()
        return True

    def advance(self) -> bool:
        """
        Move to the next stage, if the current one says the deployment may proceed.

        Returns False when it may not. The refusal is the current stage's answer, unmodified — a
        wizard that could advance past a stage that said no would make every `can_advance` in this
        package decorative.

        TAGS: gui, navigation, approval, veto, safety
        """
        key = self.current_stage_key
        stage = self._stages.get(key)
        if stage is None or not stage.can_advance():
            self._sync()
            return False
        index = STAGE_KEYS.index(key)
        if index + 1 >= len(STAGE_KEYS):
            return False
        return self.select_stage(STAGE_KEYS[index + 1])

    def retreat(self) -> bool:
        """
        Move back one stage, reporting whether there was one to move back to.

        TAGS: gui, navigation
        """
        index = STAGE_KEYS.index(self.current_stage_key) if self.current_stage_key else 0
        if index <= 0:
            return False
        return self.select_stage(STAGE_KEYS[index - 1])

    # ----------------------------------------------------------------------------------
    # Redrawing
    # ----------------------------------------------------------------------------------

    def _sync(self) -> None:
        """
        Redraw the stepper and the footer from whatever the current stage now says.

        TAGS: gui, navigation, presentation, ux
        """
        key = self.current_stage_key
        if not key:
            return
        index = STAGE_KEYS.index(key)
        stage = self._stages[key]
        allowed = stage.can_advance()

        for position, other in enumerate(STAGE_KEYS):
            self._steps[other].setStyleSheet(self._step_style(position, index))

        self._back.setEnabled(index > 0)
        self._next.setText(_NEXT_TEXT[key])
        self._next.setEnabled(allowed and index + 1 < len(STAGE_KEYS))
        self._hint.setText("" if allowed else self._blocked_hint(key))

    @staticmethod
    def _step_style(position: int, current: int) -> str:
        """
        How one stepper entry is drawn: done, current, or not reached yet.

        TAGS: gui, navigation, presentation, contrast
        """
        if position == current:
            return f"color: {DARK.accent}; font-weight: 700;"
        if position < current:
            return f"color: {DARK.text};"
        return f"color: {DARK.text_muted};"

    @staticmethod
    def _blocked_hint(key: str) -> str:
        """
        Why the way forward is closed, in the words of the stage that closed it.

        TAGS: gui, navigation, ux, presentation
        """
        return {
            "project": "Inspect a project and build it: a release has to exist before it can go "
                       "anywhere.",
            "target": "Press 'Use these settings' to validate this request.",
            "preflight": "Run the checks. Every failure has to be cleared on the server, and "
                         "every warning has to be acknowledged.",
            "plan": "Build a plan. The planner refuses rather than guessing, and says what it "
                    "needs.",
            "apply": "This is the last stage.",
        }.get(key, "")

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt's own spelling
        """
        Redraw on every show, so a stage reflects work done while another was on screen.

        TAGS: gui, pyside6, navigation, presentation
        """
        super().showEvent(event)
        self.select_stage(self.current_stage_key or STAGE_KEYS[0])

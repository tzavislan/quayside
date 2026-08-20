"""
The guided walkthrough: eight steps that teach a concept before asking the question it belongs to.

The deploy wizard next door assumes you already know what a host header is. This flow assumes you
do not, and its shape follows from that. Each step is one `ExplainerPanel` — a heading, a short
paragraph, a consequence, then the input — and the whole of that copy lives in `steps.py`, so this
module knows how to *run* the flow and nothing about what it says. Somebody who finishes here
should understand how IIS hosting actually works, because the gate confirmations later in the
pipeline are only meaningful to an operator who knows what they are confirming.

Four decisions are load-bearing.

**Back always works, and preserves everything.** All eight step widgets are built once and kept in
a stack, so walking back is a change of index and nothing else; the answers are also mirrored into
one string map, which is what the review step and the profile are built from. A flow that lost an
answer on the way back would teach an operator to hurry, which is the opposite of the point.

**A refusal is a sentence, and it is never silent.** `steps.blocking_problem` supplies the words,
they appear beside a Next button that will not move, and every one of them names what to do rather
than which rule failed. Only four steps can refuse at all.

**A step never sends the operator somewhere else.** Step two needs a saved server profile, and on
a first run there are none, so it offers to create one in a dialog over the flow rather than
naming the screen where profiles live. The password still goes to Windows Credential Manager,
which was always the real constraint; which screen the operator is standing on never was.

**The inline checks are offers, not gates.** Testing the connection, inspecting the project,
looking for the names on the server and resolving the host name are all read-only, all optional,
and all reported in place. A name already taken, a project without standalone output and a missing
DNS record are warnings: each is fixed somewhere this screen cannot reach, and a flow that refuses
to finish until a stranger's server changes is a flow nobody completes.

**Nothing here decides anything.** Detection, resolution, the probe and the collector are
controller calls submitted through `AppController`; the profile is validated by its own model on
construction and written by `ProjectController`. What this file owns is which words are on screen
and whether the Next button moves.

TAGS: gui, pyside6, navigation, layout, project, deployment, ux, workflow
LINKS:
- src/quayside/ui/pages/setup/steps.py — every sentence this flow shows, and its refusals
- src/quayside/ui/widgets/explainer.py — the teach-then-ask panel each step is drawn in
- src/quayside/ui/widgets/server_form.py — ServerFormDialog, the target editor step two opens
- src/quayside/controllers/project_controller.py — saves the profile and opens it
- src/quayside/controllers/connection_controller.py — the saved servers and the connection test
- src/quayside/controllers/inventory_controller.py — the read-only look at the server's names
- src/quayside/controllers/dns_controller.py — the host-name lookup step seven offers
- src/quayside/ui/main_window.py — SETUP_SPEC, which resolves this page by name
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.controllers.connection_controller import ConnectionController
from quayside.controllers.deploy_controller import detect
from quayside.controllers.dns_controller import DnsController
from quayside.controllers.inventory_controller import InventoryController
from quayside.controllers.project_controller import ProjectController
from quayside.controllers.workers import describe_failure
from quayside.core.config.deployments import unique_project_id
from quayside.core.errors import QuaysideError
from quayside.core.models import (
    DeploymentProfile,
    InventorySnapshot,
    NextProject,
    ServerProfile,
    is_path_within,
)
from quayside.ui.pages.setup.servers import ServerStep
from quayside.ui.pages.setup.steps import (
    SETUP_STEPS,
    STEP_KEYS,
    Field,
    FieldKind,
    SetupStep,
    bindings_for,
    blocking_problem,
    first_problem,
    is_yes,
    review_rows,
    step_for,
)
from quayside.ui.theme import DARK, severity_color, ui_font
from quayside.ui.widgets.explainer import (
    EXPLANATION_WIDTH_PX,
    ExplainerPanel,
    fit_wrapped,
)
from quayside.ui.widgets.server_form import ServerFormDialog

__all__ = ["SetupPage"]

# The application stylesheet paints every QWidget with the window background and exempts only
# QLabel, so a checkbox laid into a panel draws its own darker rectangle across the field column.
# The same rule the connections page carries, for the same reason and until it reaches theme.py.
_CHECKBOX_QSS = f"""
QCheckBox {{ background: transparent; spacing: 8px; }}
QCheckBox::indicator {{
    width: 13px;
    height: 13px;
    border: 1px solid {DARK.border_strong};
    border-radius: 3px;
    background: {DARK.surface};
}}
QCheckBox::indicator:hover {{ border-color: {DARK.accent}; }}
QCheckBox::indicator:checked {{ background: {DARK.accent}; border-color: {DARK.accent}; }}
"""


class SetupPage(QWidget):
    """
    Eight explainer panels in a stack, a stepper above them, and a footer that guards the way on.

    Constructed with the session's `AppController`, per the page contract. Every stage controller
    is injectable, which is how a widget test drives the flow against a temporary project
    directory and a temporary profile file instead of the operator's own saved work.

    TAGS: gui, pyside6, navigation, layout, project, deployment
    LINKS:
    - src/quayside/ui/main_window.py — shows this flow in place of a stage, outside the nav
    """

    # A completed inline check, carrying the key of the step that ran it. Emitted on the failure
    # path too: a test waiting for "the lookup finished" must not hang because it did not succeed.
    checked = Signal(str)
    # The saved DeploymentProfile. The shell learns about it through `AppController.project_opened`
    # rather than this, which is emitted for anything watching the flow itself.
    finished = Signal(object)

    def __init__(
        self,
        controller: AppController,
        projects: ProjectController | None = None,
        connections: ConnectionController | None = None,
        inventory: InventoryController | None = None,
        dns: DnsController | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("setupPage")
        self._app = controller
        self._projects = projects or ProjectController(controller, parent=self)
        self._connections = connections or ConnectionController(controller, parent=self)
        self._inventory = inventory or InventoryController(controller, parent=self)
        self._dns = dns or DnsController(controller, parent=self)

        self._values: dict[str, str] = {}
        self._inputs: dict[str, QWidget] = {}
        self._panels: dict[str, ExplainerPanel] = {}
        self._results: dict[str, QLabel] = {}
        self._actions: dict[str, QPushButton] = {}
        self._steps: dict[str, QLabel] = {}
        self._servers = ServerStep(
            controller,
            self._connections,
            self,
            lambda message, severity: self._report("server", message, severity),
            lambda message: self._note("server", message),
            lambda profile_id: self.set_value("server_profile_id", profile_id),
        )
        self._project: NextProject | None = None
        self._snapshot: InventorySnapshot | None = None
        self._saved: DeploymentProfile | None = None

        self._stack = QStackedWidget()
        self._back = QPushButton("Back")
        self._next = QPushButton()
        self._hint = QLabel()
        self._review = QLabel()

        self._build_layout()
        self._connect_signals()
        self.load_servers()
        self.select_step(STEP_KEYS[0])

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        The stepper across the top, one explainer per step in the stack, the footer beneath.

        TAGS: gui, layout, navigation
        """
        stepper = QFrame()
        stepper.setObjectName("setupStepper")
        stepper_layout = QHBoxLayout(stepper)
        stepper_layout.setContentsMargins(0, 0, 0, 0)
        stepper_layout.setSpacing(14)
        for step in SETUP_STEPS:
            label = QLabel(f"{step.number}. {step.title}")
            label.setObjectName(f"setupStep_{step.key}")
            label.setFont(ui_font(10))
            self._steps[step.key] = label
            stepper_layout.addWidget(label)
        stepper_layout.addStretch(1)

        self._stack.setObjectName("setupStack")
        for step in SETUP_STEPS:
            self._stack.addWidget(self._build_step(step))

        self._back.setObjectName("setupBackButton")
        self._next.setObjectName("setupNextButton")
        self._next.setProperty("primary", "true")
        self._hint.setObjectName("setupHint")
        self._hint.setWordWrap(True)
        self._hint.setMaximumWidth(EXPLANATION_WIDTH_PX)

        footer = QHBoxLayout()
        footer.setSpacing(8)
        footer.addWidget(self._back)
        footer.addWidget(self._hint, 1)
        footer.addWidget(self._next)

        # The stack scrolls. A step's panel is as tall as the concept it teaches, and the review
        # grows with the answers - so on a 1366x768 laptop the last rows would otherwise be drawn
        # under the footer, which is the one place an operator has to be able to read.
        scroller = QScrollArea()
        scroller.setObjectName("setupScroll")
        scroller.setWidgetResizable(True)
        scroller.setFrameShape(QScrollArea.Shape.NoFrame)
        scroller.setWidget(self._stack)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 18, 24, 18)
        layout.setSpacing(14)
        layout.addWidget(stepper)
        layout.addWidget(scroller, 1)
        layout.addLayout(footer)

    def _build_step(self, step: SetupStep) -> QWidget:
        """
        One step: its explainer panel, the fields it asks for, and the check it offers.

        The panel is wrapped rather than added to the stack directly, so the top of every step
        lines up whatever it holds. A short step that stretched its paragraph down the page would
        make the flow feel like eight unrelated screens instead of one walk.

        TAGS: gui, layout, ux
        """
        panel = ExplainerPanel(step.heading, step.explanation, step.consequence, step.severity)
        panel.setObjectName(f"setupPanel_{step.key}")
        panel.set_body(self._build_body(step))
        self._panels[step.key] = panel

        page = QWidget()
        page.setObjectName(f"setupStepPage_{step.key}")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(panel)
        layout.addStretch(1)
        return page

    def _build_body(self, step: SetupStep) -> QWidget | None:
        """
        The input area: a form of this step's fields, then its inline check and that check's answer.

        Returns None for a step that asks nothing and offers nothing, so the opening panel costs no
        empty row and needs no special case in the explainer.

        TAGS: gui, layout, ux
        """
        if not step.fields and not step.action:
            return None

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(10)

        if step.fields:
            form = QFormLayout()
            form.setContentsMargins(0, 0, 0, 0)
            form.setHorizontalSpacing(14)
            form.setVerticalSpacing(10)
            for entry in step.fields:
                form.addRow(entry.label, self._build_field(entry))
            layout.addLayout(form)

        if step.key == "review":
            layout.addWidget(self._build_review())

        result = QLabel()
        result.setObjectName(f"setupResult_{step.key}")
        result.setWordWrap(True)
        result.setMaximumWidth(EXPLANATION_WIDTH_PX)
        result.setProperty("muted", "true")
        result.setVisible(False)
        self._results[step.key] = result

        if step.action:
            row = QHBoxLayout()
            row.setSpacing(8)
            row.addWidget(self._build_action(step.action, step.action_label))
            if step.extra_action:
                row.addWidget(self._build_action(step.extra_action, step.extra_action_label))
            row.addStretch(1)
            layout.addLayout(row)

        layout.addWidget(result)
        return body

    def _build_action(self, action: str, label: str) -> QPushButton:
        """
        One offer on a step, registered by action name and wired to the dispatcher.

        Registration by action rather than by step key is what lets a step carry two of them
        without `run_action` learning where either one was drawn.

        TAGS: gui, layout, factory, navigation
        """
        button = QPushButton(label)
        button.setObjectName(f"setupAction_{action}")
        button.clicked.connect(lambda _checked=False, key=action: self.run_action(key))
        self._actions[action] = button
        return button

    def _build_field(self, entry: Field) -> QWidget:
        """
        One field: the control it is answered with, and the single-line hint beneath it.

        The hint is part of the row rather than a tooltip. A tooltip on a field an operator has not
        yet clicked into is a hint nobody reads, and these say the thing that stops a wrong answer.

        TAGS: gui, layout, ux
        """
        control = self._build_control(entry)
        self._inputs[entry.key] = control
        self._values[entry.key] = entry.default

        holder = QWidget()
        layout = QVBoxLayout(holder)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)

        if entry.kind is FieldKind.FOLDER:
            browse = QPushButton("Browse...")
            browse.setObjectName(f"setupBrowse_{entry.key}")
            browse.clicked.connect(lambda _checked=False, key=entry.key: self.browse_for(key))
            row = QHBoxLayout()
            row.setSpacing(8)
            row.addWidget(control, 1)
            row.addWidget(browse)
            layout.addLayout(row)
        else:
            layout.addWidget(control)

        # A toggle already carries its hint as the checkbox's own label - see `_build_control`,
        # where a tick with nothing beside it is unreadable. Repeating it here printed the same
        # sentence twice, one line under the other.
        if entry.hint and entry.kind is not FieldKind.TOGGLE:
            hint = QLabel(entry.hint)
            hint.setObjectName(f"setupFieldHint_{entry.key}")
            hint.setWordWrap(True)
            hint.setMaximumWidth(EXPLANATION_WIDTH_PX)
            hint.setProperty("muted", "true")
            layout.addWidget(hint)
        return holder

    def _build_control(self, entry: Field) -> QWidget:
        """
        The widget one field kind is answered with, already wired to the answer map.

        TAGS: gui, layout, factory
        """
        key = entry.key
        if entry.kind is FieldKind.TOGGLE:
            box = QCheckBox(entry.hint or entry.label)
            box.setObjectName(f"setupField_{key}")
            box.setStyleSheet(_CHECKBOX_QSS)
            box.toggled.connect(lambda on, name=key: self._record(name, "yes" if on else ""))
            return box
        if entry.kind is FieldKind.CHOICE:
            combo = QComboBox()
            combo.setObjectName(f"setupField_{key}")
            combo.currentIndexChanged.connect(
                lambda _index, name=key: self._record(name, str(self._choice_value(name)))
            )
            return combo
        line = QLineEdit(entry.default)
        line.setObjectName(f"setupField_{key}")
        line.setPlaceholderText(entry.placeholder)
        line.textChanged.connect(lambda text, name=key: self._record(name, text))
        return line

    def _build_review(self) -> QWidget:
        """
        The final summary: every answer, and one line on what that answer will cause.

        A review that merely echoes the form is skimmed. This one is rebuilt on entry to the step,
        because an operator arriving here for the second time has just changed something.

        TAGS: gui, layout, presentation, summary
        """
        self._review.setObjectName("setupReview")
        self._review.setWordWrap(True)
        self._review.setMaximumWidth(EXPLANATION_WIDTH_PX)
        self._review.setTextFormat(Qt.TextFormat.RichText)
        return self._review

    def _connect_signals(self) -> None:
        """
        Wire the footer and every controller result this flow renders.

        TAGS: gui, controllers, navigation
        """
        self._back.clicked.connect(self.retreat)
        self._next.clicked.connect(self.advance)
        self._inventory.loaded.connect(self._on_inventory_loaded)
        self._inventory.failed.connect(lambda message, _exc: self._report("names", message))
        self._dns.checked.connect(self._on_dns_checked)
        self._dns.failed.connect(lambda message, _exc: self._report("dns", message))
        self._projects.failed.connect(lambda message, _exc: self._report("review", message))

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def step_keys(self) -> tuple[str, ...]:
        """
        Every step key, in the order the flow walks them.

        TAGS: gui, navigation, ordering
        """
        return STEP_KEYS

    @property
    def current_step_key(self) -> str:
        """
        The key of the step on screen.

        TAGS: gui, navigation
        """
        index = self._stack.currentIndex()
        return STEP_KEYS[index] if 0 <= index < len(STEP_KEYS) else ""

    @property
    def values(self) -> dict[str, str]:
        """
        Every answer collected so far, as a copy — the flow's own map is not writable from outside.

        TAGS: gui, project, summary
        """
        return dict(self._values)

    @property
    def hint(self) -> str:
        """
        The sentence between the footer buttons, which says why Next will not move.

        TAGS: gui, navigation, ux, presentation
        """
        return self._hint.text()

    @property
    def back_button(self) -> QPushButton:
        """
        The button that returns to the previous step.

        TAGS: gui, pyside6, navigation
        """
        return self._back

    @property
    def next_button(self) -> QPushButton:
        """
        The button that advances, and refuses to while the current step says it may not.

        TAGS: gui, pyside6, navigation, approval
        """
        return self._next

    @property
    def saved_project(self) -> DeploymentProfile | None:
        """
        The profile this flow wrote, or None before it has finished.

        TAGS: gui, project, deployment
        """
        return self._saved

    @property
    def detected_project(self) -> NextProject | None:
        """
        What the project inspection found, or None before one has run.

        TAGS: gui, project, nextjs, detection
        """
        return self._project

    def panel(self, key: str) -> ExplainerPanel | None:
        """
        The explainer panel for one step, or None when the key is not one of the eight.

        TAGS: gui, lookup, presentation
        """
        return self._panels.get(key)

    def result(self, key: str) -> str:
        """
        What the inline check on one step last reported, or an empty string.

        TAGS: gui, lookup, presentation
        """
        label = self._results.get(key)
        return label.text() if label is not None else ""

    def action_button(self, key: str) -> QPushButton | None:
        """
        The inline check button by action name: connection, project, names, dns, save.

        TAGS: gui, lookup
        """
        return self._actions.get(key)

    def field(self, key: str) -> QWidget | None:
        """
        The control one answer is typed into, or None when this flow has no such field.

        TAGS: gui, lookup
        """
        return self._inputs.get(key)

    def value(self, key: str) -> str:
        """
        One answer by field key.

        TAGS: gui, lookup
        """
        return self._values.get(key, "")

    def set_value(self, key: str, value: str) -> None:
        """
        Answer a field, moving the control on screen with it.

        Writing through the widget rather than only into the map is what keeps the two in step: a
        test that set an answer directly and then walked back would otherwise see the widget's old
        text overwrite what it had just set.

        TAGS: gui, project, ux
        """
        control = self._inputs.get(key)
        if isinstance(control, QLineEdit):
            control.setText(value)
        elif isinstance(control, QCheckBox):
            control.setChecked(is_yes(value))
        elif isinstance(control, QComboBox):
            index = control.findData(value)
            if index >= 0:
                control.setCurrentIndex(index)
        self._record(key, value)

    def _record(self, key: str, value: str) -> None:
        """
        Store an answer and redraw whatever depended on it.

        TAGS: gui, ux, navigation
        """
        self._values[key] = value
        self._sync()

    def _choice_value(self, key: str) -> str:
        """
        The data behind a combo box's current row, as a string.

        TAGS: gui, lookup
        """
        control = self._inputs.get(key)
        if not isinstance(control, QComboBox):
            return ""
        data = control.currentData()
        return str(data) if data is not None else ""

    # ----------------------------------------------------------------------------------
    # Navigation
    # ----------------------------------------------------------------------------------

    def select_step(self, key: str) -> bool:
        """
        Show one step, reporting whether the key was one this flow knows.

        Navigation only. `advance` is what asks whether the current step may be left, and it is the
        one path the Next button takes — so moving the stack here can never skip a refusal.

        TAGS: gui, navigation
        """
        if key not in STEP_KEYS:
            return False
        self._stack.setCurrentIndex(STEP_KEYS.index(key))
        if key == "review":
            self._refresh_review()
        if key == "dns":
            self._prepare_dns()
        self._sync()
        return True

    def advance(self) -> bool:
        """
        Move to the next step, if the current one has an answer it can use.

        Returns False when it does not, and the reason is already on screen. The last step does not
        advance at all: it finishes, and finishing is the save button rather than Next, because
        "Next" on a step that writes a file and opens a project understates what it does.

        TAGS: gui, navigation, validation, approval
        """
        key = self.current_step_key
        if blocking_problem(key, self._values):
            self._sync()
            return False
        index = STEP_KEYS.index(key)
        if index + 1 >= len(STEP_KEYS):
            return False
        return self.select_step(STEP_KEYS[index + 1])

    def retreat(self) -> bool:
        """
        Move back one step, reporting whether there was one to move back to.

        Never validated. An operator who has read step six and wants to change the site name must
        be able to go and change it, and every answer behind them is still true of what they asked.

        TAGS: gui, navigation, ux
        """
        key = self.current_step_key
        index = STEP_KEYS.index(key) if key in STEP_KEYS else 0
        if index <= 0:
            return False
        return self.select_step(STEP_KEYS[index - 1])

    def _sync(self) -> None:
        """
        Redraw the stepper, the footer and any consequence that depends on an answer.

        TAGS: gui, navigation, presentation, ux
        """
        key = self.current_step_key
        if not key:
            return
        index = STEP_KEYS.index(key)
        step = SETUP_STEPS[index]
        problem = blocking_problem(key, self._values)

        for position, other in enumerate(STEP_KEYS):
            self._steps[other].setStyleSheet(self._step_style(position, index))

        self._back.setEnabled(index > 0)
        self._next.setText(step.next_label)
        self._next.setEnabled(not problem and index + 1 < len(STEP_KEYS))
        self._hint.setText(problem)
        self._hint.setVisible(bool(problem))
        self._hint.setStyleSheet(f"color: {severity_color('warn')};" if problem else "")

        save = self._actions.get("save")
        if save is not None:
            save.setEnabled(self._can_save())

    def _can_save(self) -> bool:
        """
        Whether every step that can refuse is answered, which is what the save button waits for.

        Checked over all of them rather than over the current one: the save button lives on the
        last step, and an operator can reach it having emptied a field on the way past.

        TAGS: gui, validation, project, approval
        """
        return not any(blocking_problem(key, self._values) for key in STEP_KEYS)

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

    def _show(self, key: str, message: str, severity: str) -> None:
        """
        Put a line under the step that asked for it, coloured from the theme's severity scale.

        TAGS: gui, presentation, severity
        """
        label = self._results.get(key)
        if label is None:
            return
        label.setText(message)
        label.setVisible(bool(message))
        label.setStyleSheet(f"color: {severity_color(severity)};" if message else "")

    def _note(self, key: str, message: str) -> None:
        """
        Say that an inline check has started, without claiming that one has finished.

        Deliberately silent on `checked`. That signal means "this check produced an answer", and
        anything waiting on it - the shell, a test - would otherwise be woken by the sentence
        saying the work has only just begun, and read the previous answer as the new one.

        TAGS: gui, presentation, ux, reporting
        """
        self._show(key, message, "info")

    def _report(self, key: str, message: str, severity: str = "info") -> None:
        """
        Put the answer to an inline check on screen, and announce that there is one.

        Emitted on the failure path too: something waiting for "the lookup finished" must not hang
        because the lookup did not succeed.

        TAGS: gui, presentation, ux, reporting
        """
        self._show(key, message, severity)
        self.checked.emit(key)

    # ----------------------------------------------------------------------------------
    # The inline checks
    # ----------------------------------------------------------------------------------

    def run_action(self, action: str) -> bool:
        """
        Run one offer by name, reporting whether it was started.

        TAGS: gui, controllers, execution
        """
        runner = {
            "add_server": self.add_server,
            "connection": self.test_connection,
            "project": self.inspect_project,
            "names": self.check_names,
            "dns": self.check_dns,
            "save": self.save_project,
        }.get(action)
        return bool(runner()) if runner is not None else False

    def load_servers(self) -> tuple[ServerProfile, ...]:
        """
        Fill the server list from the saved targets, prepending the modelled estate in a demo.

        TAGS: gui, server-profile, scenario, controllers
        """
        self._servers.bind(self._combo_for("server_profile_id"))
        return self._servers.load()

    def add_server(self) -> bool:
        """
        Open the profile editor over step two, without leaving the step.

        TAGS: gui, server-profile, credentials, navigation, ux
        """
        return self._servers.add()

    @property
    def server_dialog(self) -> ServerFormDialog | None:
        """
        The profile editor while it is open, or None.

        TAGS: gui, server-profile, lookup
        """
        return self._servers.dialog

    def selected_server(self) -> ServerProfile | None:
        """
        The server profile chosen on step two, or None when none is chosen.

        TAGS: gui, server-profile, lookup
        """
        return self._servers.find(self.value("server_profile_id"))

    def test_connection(self) -> bool:
        """
        Open a channel to the chosen server and report the five verdicts it produced.

        TAGS: gui, transport, connectivity, controllers
        """
        return self._servers.test(self.selected_server())

    def _combo_for(self, key: str) -> QComboBox | None:
        """
        One field's control when it is a combo box, and None when it is anything else.

        TAGS: gui, lookup
        """
        control = self._inputs.get(key)
        return control if isinstance(control, QComboBox) else None

    def inspect_project(self) -> bool:
        """
        Read the project folder and say what is in it, including whether it can be deployed at all.

        Submitted through the session rather than called here: reading a package manifest is quick,
        but `detect` walks a directory the operator chose and this is still the GUI thread.

        TAGS: gui, project, nextjs, standalone, controllers, execution
        """
        text = self.value("project_root").strip()
        if not Path(text).is_dir():
            self._report("project", "Point at a folder that exists on this machine first.", "warn")
            return False
        self._note("project", f"Inspecting {text} ...")
        signals = self._app.submit(detect, Path(text))
        signals.finished.connect(self._on_project_detected)
        signals.failed.connect(lambda message, _exc: self._report("project", message, "fail"))
        return True

    def _on_project_detected(self, result: object) -> None:
        """
        Report what the inspection found, and warn — never refuse — about missing standalone output.

        TAGS: gui, project, nextjs, standalone, presentation
        """
        if not isinstance(result, NextProject):
            return
        self._project = result
        head = (
            f"{result.display_name}: Next {result.next_version or 'version not declared'}, "
            f"built with {result.package_manager.value}."
        )
        if result.has_standalone_output:
            self._report(
                "project", f"{head} Standalone output is declared - this can be deployed.", "pass"
            )
            return
        self._report(
            "project",
            f"{head} It does not declare output: 'standalone', so the build will produce a site "
            "that cannot start on the server. Add that line to next.config in your own "
            "repository; you can finish this flow first.",
            "warn",
        )

    def check_names(self) -> bool:
        """
        Read the server, read-only, and say whether these names are already in use over there.

        TAGS: gui, inventory, site, app-pool, ownership-registry, controllers
        """
        self._note("names", "Reading the server's sites and pools (read-only) ...")
        if self._inventory.refresh() is None:
            self._report(
                "names",
                "No connection is open, so the names could not be checked. Test the connection on "
                "step 2 first. An unchecked name is not a blocker - a collision would be found by "
                "preflight instead of here.",
                "warn",
            )
            return False
        return True

    def _on_inventory_loaded(self, snapshot: object) -> None:
        """
        Compare the typed names against what the server already has, and warn on a match.

        A match is reported, never refused. Adopting an object that exists is a real workflow — it
        needs a typed confirmation and it is journaled — and this screen cannot tell a stranger's
        site from a redeployment of one this tool created last month.

        TAGS: gui, inventory, site, app-pool, ownership-registry, presentation
        """
        if not isinstance(snapshot, InventorySnapshot):
            return
        self._snapshot = snapshot
        site = self.value("site_name").strip().casefold()
        pool = self.value("app_pool_name").strip().casefold()
        taken = [s.name for s in snapshot.sites if s.name.casefold() == site]
        taken += [p.name for p in snapshot.app_pools if p.name.casefold() == pool]
        if taken:
            self._report(
                "names",
                f"Already on this server: {', '.join(sorted(set(taken)))}. quayside did not create "
                "these, so it will refuse to touch them until you adopt them by typed "
                "confirmation. Picking different names is usually the shorter road.",
                "warn",
            )
            return
        self._report(
            "names",
            f"Neither name is in use. The server has {len(snapshot.sites)} site(s) and "
            f"{len(snapshot.app_pools)} application pool(s), and none of them is yours yet.",
            "pass",
        )

    def overlapping_paths(self) -> tuple[str, ...]:
        """
        Sites whose content folder overlaps the deploy root, from the snapshot already collected.

        Empty when no inventory has been read — an unanswered question, which is why the caller
        says so rather than reporting an all-clear it has no evidence for.

        TAGS: gui, path-overlap, site, safety, lookup
        """
        root = self.value("deploy_root").strip()
        if self._snapshot is None or not root:
            return ()
        return tuple(
            site.name
            for site in self._snapshot.sites
            if site.physical_path
            and (
                is_path_within(root, site.physical_path) or is_path_within(site.physical_path, root)
            )
        )

    def _prepare_dns(self) -> None:
        """
        Point the DNS controller at this deployment's host name and the server it should reach.

        TAGS: gui, dns, host-header, controllers
        """
        host = self.value("host_header").strip()
        profile = self.selected_server()
        self._dns.set_hosts((host,) if host else (), profile.host if profile is not None else "")

    def check_dns(self) -> bool:
        """
        Resolve the host header and say where it currently points.

        TAGS: gui, dns, resolution, controllers
        """
        self._prepare_dns()
        if not self.value("host_header").strip():
            self._report("dns", "Give this site a host header on step 6 first.", "warn")
            return False
        self._note("dns", "Looking the name up ...")
        return self._dns.refresh() is not None

    def _on_dns_checked(self, outcome: object) -> None:
        """
        Report the lookup, with the record to create underneath it.

        TAGS: gui, dns, a-record, presentation
        """
        del outcome
        verdict = self._dns.verdict
        if verdict is None:
            return
        records = self._dns.records_table()
        message = verdict.message + (f"\n\n{records}" if records else "")
        self._report("dns", message, verdict.severity.name.lower())

    # ----------------------------------------------------------------------------------
    # Finishing
    # ----------------------------------------------------------------------------------

    def _refresh_review(self) -> None:
        """
        Rebuild the summary, and add what the collected inventory says about the deploy root.

        TAGS: gui, presentation, summary, path-overlap
        """
        rows = "".join(
            f"<p style='margin:0 0 8px 0'><b>{row.label}:</b> {row.value}<br>"
            f"<span style='color:{DARK.text_muted}'>{row.note}</span></p>"
            for row in review_rows(self._values)
        )
        fit_wrapped(self._review, rows)

        overlaps = self.overlapping_paths()
        panel = self._panels["review"]
        if overlaps:
            panel.set_consequence(
                f"The deploy root overlaps the content folder of {', '.join(overlaps)} on this "
                "server. Pruning old releases here would delete files belonging to a site "
                "quayside never deployed. Go back to step 5 and give this one a folder of its own.",
                "fail",
            )
            return
        step = step_for("review")
        if step is not None:
            panel.set_consequence(step.consequence, step.severity)

    def build_profile(self) -> DeploymentProfile:
        """
        The `DeploymentProfile` these answers describe, with an id no saved project already uses.

        Validation is the model's: an empty name, a path that is not a path, an HTTPS binding that
        is not scoped to a host all raise out of `DeploymentProfile` and `BindingRequest` rather
        than being checked a second time here, where the two could disagree.

        TAGS: gui, project, deployment, factory, validation
        """
        values = self._values
        display = values.get("display_name", "").strip()
        return DeploymentProfile(
            id=unique_project_id(display, (p.id for p in self._projects.projects)),
            display_name=display,
            server_profile_id=values.get("server_profile_id", "").strip(),
            project_root=Path(values.get("project_root", "").strip()),
            site_name=values.get("site_name", "").strip(),
            app_pool_name=values.get("app_pool_name", "").strip(),
            deploy_root=Path(values.get("deploy_root", "").strip()),
            host_header=values.get("host_header", "").strip(),
            bindings=bindings_for(values),
        )

    def save_project(self) -> DeploymentProfile | None:
        """
        Write the project and open it, which is what unlocks the rest of the application.

        Returns None and says why when it did not happen. Both refusals are reported in place
        rather than raised: an unanswered step is an ordinary state for a button to be pressed in,
        and a store that would not write names the file to go and look at.

        TAGS: gui, project, deployment, controllers, error-handling
        """
        if not self._can_save():
            self._report("review", first_problem(self._values), "warn")
            return None
        try:
            profile = self.build_profile()
        except (QuaysideError, ValueError) as exc:
            self._report("review", describe_failure(exc), "fail")
            return None

        saved = self._projects.save_project(profile)
        if saved is None:
            return None
        opened = self._projects.open_project(saved.id) or saved
        self._saved = opened
        self._report(
            "review", f"Saved '{opened.display_name}'. The Deploy stage is now open.", "pass"
        )
        self.finished.emit(opened)
        return opened

    def browse_for(self, key: str) -> str:
        """
        Ask for a folder on this machine and put it in a field, returning what was chosen.

        TAGS: gui, project, filesystem, ux
        """
        chosen = QFileDialog.getExistingDirectory(
            self, "Choose the project folder", self.value(key)
        )
        if chosen:
            self.set_value(key, str(Path(chosen)))
        return chosen

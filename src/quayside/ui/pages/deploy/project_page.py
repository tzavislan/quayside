"""
Stage one: choose the project, look at what it says about itself, and build it.

Two facts decide everything downstream, and both are shown before the build button is reachable.
The package manager, because running `npm run build` in a pnpm workspace resolves dependencies
through a `node_modules` tree pnpm did not create — the build either fails or, worse, succeeds
against the wrong versions. And `output: "standalone"`, because without it Next produces no
self-contained server and there is simply nothing to deploy.

**The stage will not advance until a build has produced a packaged release.** Not "until a build
succeeded": a Next build whose config lost `output: "standalone"` exits zero and leaves nothing
shippable behind, which is why `build_standalone` insists on a `server.js` and the wizard asks for
the artifact rather than the exit code.

The build's output is not shown on this page. It goes to the log pane at the bottom of the window,
where the operator is already watching everything else the tool does, and where it stays legible
after this stage is left behind.

TAGS: gui, pyside6, build, nextjs, standalone, project, package-manager, layout, ux
LINKS:
- src/quayside/controllers/deploy_controller.py — detect and build_release, and the busy state
- src/quayside/core/models/project.py — NextProject and BuildResult, the shapes rendered here
- src/quayside/core/localbuild/nextjs.py — why the package manager is not interchangeable
- src/quayside/ui/pages/deploy/wizard.py — the shell that reads can_advance
- src/quayside/ui/theme.py — severity_color, so no verdict is given a colour here
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.deploy_controller import DeployController
from quayside.ui.theme import severity_color

__all__ = ["ProjectStage"]

_STANDALONE_MISSING = (
    "This project does not declare output: 'standalone'. Add it to next.config and build again — "
    "without it there is no self-contained server to deploy."
)


class ProjectStage(QWidget):
    """
    The project folder, what was detected in it, and the build that packages it.

    `changed` is emitted whenever the wizard's Next button might need to change state, which is on
    every controller result and on every edit to the folder field.

    TAGS: gui, pyside6, build, project, standalone, layout
    LINKS:
    - src/quayside/ui/pages/deploy/wizard.py — connects `changed` and calls `refresh`
    """

    changed = Signal()

    def __init__(self, deploy: DeployController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("deployProjectStage")
        self._deploy = deploy

        self._folder = QLineEdit()
        self._folder.setObjectName("projectFolderField")
        self._folder.setPlaceholderText(r"C:\src\my-next-site")
        self._browse = QPushButton("Browse...")
        self._browse.setObjectName("projectBrowseButton")
        self._detect = QPushButton("Inspect project")
        self._detect.setObjectName("projectDetectButton")
        self._build = QPushButton("Build and package")
        self._build.setObjectName("projectBuildButton")
        self._build.setProperty("primary", "true")

        self._name = QLabel()
        self._version = QLabel()
        self._manager = QLabel()
        self._standalone = QLabel()
        self._artifact = QLabel()
        self._notice = QLabel()

        self._build_layout()
        self._connect_signals()
        self.refresh()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        The folder row, the detected facts, the build action, and a notice line beneath them.

        TAGS: gui, layout
        """
        for label in (self._name, self._version, self._manager, self._standalone, self._artifact):
            label.setWordWrap(True)
        self._name.setObjectName("projectNameLabel")
        self._version.setObjectName("projectVersionLabel")
        self._manager.setObjectName("projectManagerLabel")
        self._standalone.setObjectName("projectStandaloneLabel")
        self._artifact.setObjectName("projectArtifactLabel")
        self._notice.setObjectName("projectNotice")
        self._notice.setWordWrap(True)
        self._notice.setProperty("muted", "true")

        folder_row = QHBoxLayout()
        folder_row.setSpacing(8)
        folder_row.addWidget(self._folder, 1)
        folder_row.addWidget(self._browse)
        folder_row.addWidget(self._detect)

        form = QFormLayout()
        form.setContentsMargins(18, 16, 18, 16)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(9)
        form.addRow("Project folder", folder_row)
        form.addRow("Name", self._name)
        form.addRow("Next.js", self._version)
        form.addRow("Package manager", self._manager)
        form.addRow("Standalone output", self._standalone)
        form.addRow("Release", self._artifact)

        panel = QFrame()
        panel.setObjectName("projectPanel")
        panel.setProperty("panel", "true")
        panel.setLayout(form)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addWidget(self._build)
        actions.addStretch(1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        layout.addWidget(panel)
        layout.addLayout(actions)
        layout.addWidget(self._notice)
        layout.addStretch(1)

    def _connect_signals(self) -> None:
        """
        Wire the three buttons and the controller results this stage draws from.

        TAGS: gui, controllers
        """
        self._browse.clicked.connect(self._on_browse)
        self._detect.clicked.connect(self._on_detect)
        self._build.clicked.connect(self._on_build)
        self._folder.textChanged.connect(lambda _text: self.refresh())
        self._deploy.project_detected.connect(self._on_detected)
        self._deploy.build_finished.connect(self._on_built)
        self._deploy.busy_changed.connect(lambda _busy: self.refresh())
        self._deploy.failed.connect(self._on_failed)

    # ----------------------------------------------------------------------------------
    # The wizard's contract
    # ----------------------------------------------------------------------------------

    def can_advance(self) -> bool:
        """
        Whether this stage has produced a release the rest of the wizard can deploy.

        A detected project is not enough and a green build is not enough. The artifact is the thing
        every later stage assumes exists, so the artifact is what is asked for.

        TAGS: gui, build, standalone, approval
        """
        return self._deploy.build is not None

    def refresh(self) -> None:
        """
        Redraw every field from the controller, and re-enable what is currently allowed.

        TAGS: gui, presentation, ux
        """
        project = self._deploy.project
        busy = self._deploy.is_busy
        if project is None:
            self._name.setText("-")
            self._version.setText("-")
            self._manager.setText("-")
            self._set_standalone(None)
        else:
            self._name.setText(project.display_name)
            self._version.setText(project.next_version or "not declared in package.json")
            self._manager.setText(
                f"{project.package_manager.value} "
                f"({project.package_manager.lockfile_name or 'no lockfile found'})"
            )
            self._set_standalone(project.has_standalone_output)

        outcome = self._deploy.build
        self._artifact.setText(outcome.summary if outcome is not None else "not built yet")

        self._browse.setEnabled(not busy)
        self._detect.setEnabled(not busy and bool(self._folder.text().strip()))
        self._build.setEnabled(
            not busy and project is not None and project.has_standalone_output
        )
        self.changed.emit()

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def folder_field(self) -> QLineEdit:
        """
        The project folder field.

        TAGS: gui, pyside6
        """
        return self._folder

    @property
    def detect_button(self) -> QPushButton:
        """
        The button that inspects the chosen folder.

        TAGS: gui, pyside6
        """
        return self._detect

    @property
    def build_button(self) -> QPushButton:
        """
        The button that builds and packages the project.

        TAGS: gui, pyside6, build
        """
        return self._build

    @property
    def standalone_text(self) -> str:
        """
        What the standalone-output row currently says.

        TAGS: gui, standalone, presentation
        """
        return self._standalone.text()

    @property
    def artifact_text(self) -> str:
        """
        The release line: the archive, its size and its digest once one has been packed.

        TAGS: gui, artifact, presentation
        """
        return self._artifact.text()

    @property
    def notice(self) -> str:
        """
        The message currently shown beneath the actions.

        TAGS: gui, presentation
        """
        return self._notice.text()

    def set_folder(self, directory: Path | str) -> None:
        """
        Put a folder in the field without opening the platform picker.

        TAGS: gui, filesystem
        """
        self._folder.setText(str(directory))

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _set_standalone(self, declared: bool | None) -> None:
        """
        Say whether the project targets standalone output, in the colour that says how bad it is.

        TAGS: gui, standalone, severity, presentation
        """
        if declared is None:
            self._standalone.setText("-")
            self._standalone.setStyleSheet("")
            return
        self._standalone.setText(
            "declared" if declared else "not declared — nothing to deploy"
        )
        self._standalone.setStyleSheet(
            f"color: {severity_color('pass' if declared else 'fail')};"
        )

    def _on_browse(self) -> None:
        """
        Choose the project folder with the platform picker.

        TAGS: gui, filesystem, ux
        """
        start = self._folder.text().strip() or str(Path.home())
        chosen = QFileDialog.getExistingDirectory(self, "Select the Next.js project", start)
        if chosen:
            self._folder.setText(str(Path(chosen)))

    def _on_detect(self) -> None:
        """
        Inspect the folder in the field.

        TAGS: gui, project, detection, execution
        """
        directory = self._folder.text().strip()
        if not directory:
            self._show_notice("Choose the folder holding the Next.js project.", "warn")
            return
        self._show_notice(f"Inspecting {directory} ...")
        self._deploy.detect_project(Path(directory))

    def _on_build(self) -> None:
        """
        Build and package the detected project, streaming its output to the log.

        TAGS: gui, build, standalone, execution
        """
        project = self._deploy.project
        if project is None:
            self._show_notice("Inspect a project folder first.", "warn")
            return
        if not project.has_standalone_output:
            self._show_notice(_STANDALONE_MISSING, "fail")
            return
        self._show_notice("Building. Output is in the log below.")
        self._deploy.start_build()

    def _on_detected(self, project: object) -> None:
        """
        Draw a freshly detected project, and say plainly when it cannot be deployed.

        TAGS: gui, project, standalone, presentation
        """
        del project
        detected = self._deploy.project
        if detected is not None and not detected.has_standalone_output:
            self._show_notice(_STANDALONE_MISSING, "fail")
        else:
            self._show_notice("Project inspected. Build it to produce a release.")
        self.refresh()

    def _on_built(self, outcome: object) -> None:
        """
        Draw a finished build.

        TAGS: gui, build, artifact, presentation
        """
        del outcome
        self._show_notice("Release packaged. Continue to the target.", "pass")
        self.refresh()

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Show a stage failure in the notice line; the traceback is already in the log.

        TAGS: gui, error-handling, presentation
        """
        del exc
        self._show_notice(message, "fail")

    def _show_notice(self, text: str, severity: str = "") -> None:
        """
        Put one line beneath the actions, in the colour that carries its urgency.

        TAGS: gui, presentation, severity
        """
        self._notice.setText(text)
        self._notice.setStyleSheet(f"color: {severity_color(severity)};" if severity else "")

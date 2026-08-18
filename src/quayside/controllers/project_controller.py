"""
The saved-project list, the one that is open, and the sentences the launch screen shows about them.

Everything the launch screen knows how to decide is decided here. The page below this controller
draws a list and three buttons; this module reads the project directory, resolves each project's
server to a name a human recognises, stamps a profile as opened, hands it to the session, and
turns every failure into a sentence rather than a traceback.

**Reading is deliberately synchronous.** These are a handful of small JSON files in the user's own
profile directory — no network, no server, no seconds-long collector — so a worker thread would
buy nothing and cost the launch screen a frame where it has projects it cannot yet show. Everything
that touches a *server* still goes through `AppController.submit`.

**A project that will not load is named, not skipped.** `DeploymentProfileStore.load` raises on the
first document it cannot understand, and that refusal is republished here verbatim, because it
carries the path. The alternative — dropping the entry — is indistinguishable to the operator from
never having saved it, and they would go and configure the whole site a second time.

**Deleting a project changes nothing on any server.** It discards this machine's memory of how to
redeploy a site. The site, its pool and its releases stay exactly where they are, and the sentence
this controller supplies for the confirmation says so, because "delete" beside a production site
name reads as something much worse than what it does.

TAGS: controllers, gui, project, deployment, configuration, presentation
LINKS:
- src/quayside/controllers/app_controller.py — holds the open project and the log this writes to
- src/quayside/core/config/deployments.py — DeploymentProfileStore, the project directory
- src/quayside/core/config/profiles.py — ProfileStore, consulted for the server's display name
- src/quayside/core/models/project_profile.py — DeploymentProfile, the shape moved around here
- src/quayside/ui/pages/welcome_page.py — the only view bound to these signals
"""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal

from quayside.controllers.app_controller import SIMULATED_PROJECT_ID, AppController
from quayside.core.config import ProfileStore
from quayside.core.config.deployments import DeploymentProfileStore
from quayside.core.errors import ConfigurationError, QuaysideError
from quayside.core.models import DeploymentProfile

__all__ = [
    "EMPTY_INVITATION",
    "MISSING_SOURCE_NOTE",
    "NOTHING_TO_CONTINUE",
    "UNREADABLE_TO_CONTINUE",
    "ProjectController",
    "deletion_warning",
]

# Shown on the launch screen in place of the list when nothing has ever been saved. Phrased as an
# invitation because that is what a first run is: there is no fault to report, and an empty panel
# styled like a failure teaches a new operator that the tool is already broken.
EMPTY_INVITATION = (
    "Nothing here yet, which on a first run is exactly right.\n\n"
    "Start with New project. It asks which server to deploy to, which Next.js project on this "
    "machine to build, and what to create over there - the site name, the application pool, the "
    "deploy root and the bindings - then saves the answers so the next deployment asks none of "
    "it again."
)

# The short line beside a disabled "Continue". Deliberately distinct from the invitation above:
# the two appear on screen at the same time, and repeating one sentence in two places reads as a
# layout mistake rather than as an explanation.
NOTHING_TO_CONTINUE = "Nothing to continue to yet - no project has been saved on this machine."
UNREADABLE_TO_CONTINUE = "Nothing to continue to: the saved projects could not be read."

MISSING_SOURCE_NOTE = "source folder missing"


def deletion_warning(profile: DeploymentProfile) -> str:
    """
    The sentence a delete confirmation must show, naming what is and is not removed.

    Composed here rather than in the dialog so the wording is testable without a display, and so
    it cannot drift into something reassuring on one screen and alarming on another.

    TAGS: project, deployment, safety, failure-messages, presentation
    """
    return (
        f"Remove the saved project '{profile.display_name}'?\n\n"
        f"This deletes only this machine's record of how to redeploy it. The site "
        f"'{profile.site_name}' on {profile.server_profile_id}, its application pool and every "
        "release it has deployed are left exactly as they are."
    )


class ProjectController(QObject):
    """
    Owns the project directory, resolves server names for it, and opens one project per session.

    Construct it with the session's `AppController`. Both stores are injectable so a widget test
    drives a temporary directory rather than the developer's own saved projects.

    TAGS: controllers, gui, project, deployment, configuration
    LINKS:
    - src/quayside/ui/pages/welcome_page.py — the launch screen bound to these signals
    """

    projects_changed = Signal(object)
    failed = Signal(str, object)

    def __init__(
        self,
        app: AppController,
        store: DeploymentProfileStore | None = None,
        servers: ProfileStore | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._app = app
        self._store = store if store is not None else DeploymentProfileStore()
        self._servers = servers if servers is not None else ProfileStore()
        self._projects: tuple[DeploymentProfile, ...] = ()
        self._load_error = ""

    # ----------------------------------------------------------------------------------
    # Services and state
    # ----------------------------------------------------------------------------------

    @property
    def app(self) -> AppController:
        """
        The session services this controller works through.

        TAGS: controllers
        """
        return self._app

    @property
    def store(self) -> DeploymentProfileStore:
        """
        The project directory backing the saved-project list.

        TAGS: controllers, project, configuration
        """
        return self._store

    @property
    def servers(self) -> ProfileStore:
        """
        The server profile list, consulted only to put a friendly name beside a project.

        TAGS: controllers, server-profile, lookup
        """
        return self._servers

    @property
    def projects(self) -> tuple[DeploymentProfile, ...]:
        """
        The saved projects as last loaded, most recently opened first.

        TAGS: controllers, project, summary
        """
        return self._projects

    @property
    def load_error(self) -> str:
        """
        Why the last load failed, or an empty string when it did not.

        TAGS: controllers, project, error-handling, presentation
        """
        return self._load_error

    # ----------------------------------------------------------------------------------
    # The list
    # ----------------------------------------------------------------------------------

    def load_projects(self) -> tuple[DeploymentProfile, ...]:
        """
        Read the project directory and publish what is in it.

        In simulated mode the modelled project is prepended, exactly as the connections page
        prepends the modelled estate: a demo session must have something to open with no server,
        no credentials and no files of the operator's own.

        A refusal from the store is republished through `failed` and leaves the list holding only
        whatever the session already had, rather than propagating. The launch screen still has to
        open, and the message names the file to go and look at.

        TAGS: controllers, project, configuration, error-handling, scenario
        """
        self._load_error = ""
        try:
            saved = self._store.load()
        except QuaysideError as exc:
            self._load_error = str(exc)
            self._projects = self._simulated_only()
            self.projects_changed.emit(self._projects)
            self.failed.emit(str(exc), exc)
            return self._projects

        self._projects = self._simulated_only() + saved
        self.projects_changed.emit(self._projects)
        return self._projects

    def _simulated_only(self) -> tuple[DeploymentProfile, ...]:
        """
        The modelled project as a one-item tuple in simulated mode, and nothing otherwise.

        TAGS: controllers, project, scenario
        """
        return (self._app.simulated_project(),) if self._app.options.simulated else ()

    def project(self, project_id: str) -> DeploymentProfile | None:
        """
        The loaded project with this id, or None when the list holds no such project.

        Answered from the list already loaded rather than by re-reading the directory, so a page
        that has just displayed a row can act on exactly the row it displayed.

        TAGS: controllers, project, lookup
        """
        return next((project for project in self._projects if project.id == project_id), None)

    def is_saved(self, profile: DeploymentProfile) -> bool:
        """
        True when this project has a file behind it, as opposed to being the modelled one.

        The distinction matters at exactly one point — deletion — where there is nothing to remove
        and saying so is better than reporting a failure.

        TAGS: controllers, project, scenario, filesystem
        """
        return profile.id != SIMULATED_PROJECT_ID

    # ----------------------------------------------------------------------------------
    # Continuing, opening, closing
    # ----------------------------------------------------------------------------------

    @property
    def continue_target(self) -> DeploymentProfile | None:
        """
        The project "continue" would reopen: the most recently opened one, or None.

        TAGS: controllers, project, timestamp, lookup
        """
        return self._projects[0] if self._projects else None

    @property
    def continue_reason(self) -> str:
        """
        Why "continue" is unavailable, or an empty string when it is available.

        A disabled control with no explanation is the failure this property exists to prevent.
        The operator is entitled to know whether there is nothing saved, or whether something is
        saved and could not be read — those call for opposite next actions.

        TAGS: controllers, project, presentation, ux, failure-messages
        """
        if self.continue_target is not None:
            return ""
        return UNREADABLE_TO_CONTINUE if self._load_error else NOTHING_TO_CONTINUE

    def open_project(self, project_id: str) -> DeploymentProfile | None:
        """
        Open a project by id: stamp it as opened, persist the stamp, and hand it to the session.

        The stamp is what makes "continue" mean anything, so it is written before the session is
        told. A failure to persist it is reported and the project is opened anyway: being unable
        to record that somebody opened a project is not a reason to stop them working on it.

        TAGS: controllers, project, deployment, timestamp, error-handling
        """
        profile = self.project(project_id)
        if profile is None:
            message = f"There is no saved project with the id {project_id!r}."
            self._load_error = message
            self.failed.emit(message, ConfigurationError(message))
            return None

        if self.is_saved(profile):
            try:
                profile = self._store.mark_opened(profile)
            except QuaysideError as exc:
                self.failed.emit(str(exc), exc)

        self._app.open_project(profile)
        self.load_projects()
        return profile

    def continue_project(self) -> DeploymentProfile | None:
        """
        Reopen the most recently opened project, or report why there is not one.

        TAGS: controllers, project, deployment, ux
        """
        target = self.continue_target
        if target is None:
            reason = self._load_error or self.continue_reason
            self.failed.emit(reason, ConfigurationError(reason))
            return None
        return self.open_project(target.id)

    def close_project(self) -> None:
        """
        Put the session back to having no project open.

        TAGS: controllers, project, deployment
        """
        self._app.close_project()

    # ----------------------------------------------------------------------------------
    # Writing
    # ----------------------------------------------------------------------------------

    def save_project(self, profile: DeploymentProfile) -> DeploymentProfile | None:
        """
        Write a project to the directory and refresh the list, returning what was saved.

        Returns None and reports through `failed` when the write did not happen, so a caller
        cannot mistake an unwritten profile for a saved one.

        TAGS: controllers, project, configuration, error-handling
        """
        try:
            saved = self._store.save(profile)
        except QuaysideError as exc:
            self.failed.emit(str(exc), exc)
            return None
        self.load_projects()
        return saved

    def delete_project(self, project_id: str) -> bool:
        """
        Remove a saved project from this machine, reporting whether a file was removed.

        Nothing on any server is touched — see `deletion_warning`, which is the text the
        confirmation must show. The modelled project has no file, and saying so is more use than
        reporting a failure for something the operator can see in the list.

        TAGS: controllers, project, filesystem, safety
        """
        profile = self.project(project_id)
        if profile is not None and not self.is_saved(profile):
            message = (
                "The simulated project is modelled rather than saved, so there is nothing "
                "to remove."
            )
            self.failed.emit(message, ConfigurationError(message))
            return False

        try:
            removed = self._store.delete(project_id)
        except QuaysideError as exc:
            self.failed.emit(str(exc), exc)
            return False

        open_project = self._app.project
        if removed and open_project is not None and open_project.id == project_id:
            # The session must not go on offering to deploy a project whose record was just
            # discarded; the launch screen is where the operator has to choose again.
            self._app.close_project()
        self.load_projects()
        return removed

    def record_deployment(self, project_id: str) -> DeploymentProfile | None:
        """
        Stamp a project as deployed, after an apply has actually succeeded.

        Called by the deploy stage rather than by the launch screen. Stamping on the attempt
        would make the saved-project list claim a deployment that failed halfway and was unwound.

        TAGS: controllers, project, deployment, timestamp, record
        """
        profile = self.project(project_id)
        if profile is None or not self.is_saved(profile):
            return None
        try:
            stamped = self._store.mark_deployed(profile)
        except QuaysideError as exc:
            self.failed.emit(str(exc), exc)
            return None
        if self._app.project is not None and self._app.project.id == project_id:
            self._app.open_project(stamped)
        self.load_projects()
        return stamped

    # ----------------------------------------------------------------------------------
    # Describing a project
    # ----------------------------------------------------------------------------------

    def server_name_for(self, profile: DeploymentProfile) -> str:
        """
        The friendly name of the server a project deploys to, or a phrase saying it is gone.

        A project outliving the server profile it names is ordinary — targets get renamed and
        removed — and the list has to say so rather than showing a bare id that looks like a
        working target.

        TAGS: controllers, project, server-profile, lookup, presentation
        """
        if profile.server_profile_id == self._app.simulated_profile().id:
            return self._app.simulated_profile().display_name
        try:
            server = self._servers.get(profile.server_profile_id)
        except QuaysideError:
            server = None
        if server is None:
            return f"{profile.server_profile_id} (no saved server)"
        return server.display_name or server.host

    def describe(self, profile: DeploymentProfile) -> str:
        """
        The row text for the saved-project list: site, server, and when it last deployed.

        The three facts are the ones that tell two saved projects apart when their display names
        do not — the same site name staged to two servers is the case this list exists to make
        unambiguous.

        TAGS: controllers, project, presentation, summary
        """
        parts = [
            profile.site_name,
            self.server_name_for(profile),
            profile.describe_last_deployed(),
        ]
        if not profile.project_root_exists:
            parts.append(MISSING_SOURCE_NOTE)
        return "  -  ".join(parts)

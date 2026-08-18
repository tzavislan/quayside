"""
The service container the whole interface is built around, and the seam that makes it demoable.

One `AppController` owns the three things every page needs and none of them should create for
itself: the transport currently open, the thread pool work runs on, and the log bus output flows
through. A page asks the controller for those; it never opens a channel or starts a thread.

The seam that matters most is `simulated`. With it set, `open_transport` builds a
`SimulatedTransport` over a named scenario instead of reaching for a real server, and the entire
interface — inventory tables, port conflicts, preflight verdicts — runs against a modelled
nine-site estate with no host, no credentials, and no risk to anybody's production box. Every
screenshot and every widget test takes that path.

The fourth thing a session owns is the **open project**. Which site the operator is working on is
not a fact any one page may keep for itself: the launch screen chooses it, the deploy stage builds
its request from it, and the shell decides which nav entries are reachable by whether there is one
at all. Held in three places it would eventually be three different answers. A simulated session
opens the modelled project during construction, for the same reason `build_shell` opens the
transport there — the whole point of that mode is an interface already looking at something.

Errors are translated here and nowhere else. Core raises its own exception family and the
simulator raises its own; a widget should only ever have to handle `QuaysideError` and a string
it can display.

TAGS: controllers, gui, transport, scenario, configuration, project
LINKS:
- src/quayside/controllers/workers.py — the pool and the worker signals this hands out
- src/quayside/controllers/logbus.py — the batched log this wires every worker into
- src/quayside/controllers/project_controller.py — loads and stamps the profiles opened here
- src/quayside/core/models/project_profile.py — DeploymentProfile, the open-project state
- src/quayside/core/simulator/__init__.py — SimulatedTransport and the named estates
- src/quayside/core/transport/detect.py — how a real channel is chosen and opened
- src/quayside/core/errors.py — the exception family every failure is translated into
- src/quayside/app.py — builds one of these and hands it to the window
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QObject, Signal

from quayside.controllers.logbus import DEFAULT_INTERVAL_MS, LogBus
from quayside.controllers.workers import WorkerPool, WorkerSignals, format_traceback
from quayside.core.errors import ConfigurationError
from quayside.core.models import (
    BindingRequest,
    DeploymentProfile,
    ServerProfile,
    TransportKind,
)
from quayside.core.simulator import (
    ScenarioNotFoundError,
    SimulatedTransport,
    available_scenarios,
    load_scenario,
)
from quayside.core.transport import Transport

if TYPE_CHECKING:
    # Only for the annotation. Importing this module at runtime pulls in paramiko and pypsrp,
    # which a simulated session — every test and every screenshot — has no use for.
    from quayside.core.transport.detect import TransportCredentials

__all__ = [
    "DEFAULT_SCENARIO",
    "SIMULATED_PROFILE_ID",
    "SIMULATED_PROJECT_ID",
    "AppController",
    "AppOptions",
]

# The crowded estate: nine live sites, an ARR proxy pair, a stopped site still holding its port,
# and a stale URL ACL. It is the scenario worth demonstrating because it is the one that makes
# the safety model visible.
DEFAULT_SCENARIO = "crowded"

SIMULATED_PROFILE_ID = "simulated"

# The modelled project a simulated session opens. It is a *tenth* site, not one of the nine the
# estate already hosts: the demo is meant to show quayside arriving on a busy server, and adopting
# an existing site is a gated action rather than the default story.
SIMULATED_PROJECT_ID = "simulated-project"


@dataclass(frozen=True)
class AppOptions:
    """
    How this run of the application was asked to behave, settled before any widget exists.

    Frozen because the answer must not change halfway through a session: a controller that could
    be flipped from simulated to live while a plan was on screen would be showing a plan built
    against one server and about to apply it to another.

    TAGS: configuration, controllers, scenario, value-object
    """

    simulated: bool = False
    scenario: str = DEFAULT_SCENARIO
    log_interval_ms: int = DEFAULT_INTERVAL_MS

    def __post_init__(self) -> None:
        if self.simulated and not self.scenario.strip():
            raise ValueError("a simulated run needs a scenario name")
        if self.log_interval_ms < 1:
            raise ValueError("log_interval_ms must be at least 1 millisecond")

    @property
    def mode_label(self) -> str:
        """
        A short phrase naming the mode, for a window title or a status bar.

        TAGS: configuration, presentation
        """
        return f"simulated: {self.scenario}" if self.simulated else "live"


class AppController(QObject):
    """
    Owns the transport, the worker pool and the log bus for one run of the application.

    Construct it once in `app.py`, hand it to the window, and let every page reach the engine
    through `submit`. Because it is a `QObject` with no widget of its own, it is equally usable
    from a test that never builds a window.

    TAGS: controllers, gui, transport, scenario
    LINKS:
    - src/quayside/ui/main_window.py — the window that connects to these signals
    """

    # The freshly opened Transport. Typed `object` because Qt signal signatures are matched by
    # name and a core type in the signature would be one more reason for the UI layer to import
    # the engine directly.
    transport_opened = Signal(object)
    transport_closed = Signal()
    status_changed = Signal(str)
    failed = Signal(str, object)
    # The DeploymentProfile now open, and the fact that there is none. Typed `object` for the same
    # reason the transport signal is: a core type in a signal signature would be one more reason
    # for a widget to import the engine directly.
    project_opened = Signal(object)
    project_closed = Signal()

    def __init__(self, options: AppOptions | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._options = options if options is not None else AppOptions()
        self._log = LogBus(interval_ms=self._options.log_interval_ms, parent=self)
        self._pool = WorkerPool(parent=self)
        self._transport: Transport | None = None
        self._status = ""
        self._project: DeploymentProfile | None = None
        if self._options.simulated:
            # Opened during construction rather than left to a click, so a demo session comes up
            # with every stage reachable. Assigned directly because no signal can have been
            # connected yet and the store must not be written to for a project that is not saved.
            self._project = self.simulated_project()

    # ----------------------------------------------------------------------------------
    # The services a page needs
    # ----------------------------------------------------------------------------------

    @property
    def options(self) -> AppOptions:
        """
        How this run was configured.

        TAGS: controllers, configuration
        """
        return self._options

    @property
    def log(self) -> LogBus:
        """
        The batched log every worker's progress is routed into.

        TAGS: controllers, aggregation
        """
        return self._log

    @property
    def pool(self) -> WorkerPool:
        """
        The thread pool; use `submit` in preference to reaching for it directly.

        TAGS: controllers, execution
        """
        return self._pool

    @property
    def transport(self) -> Transport | None:
        """
        The open channel to the target server, or None when nothing is connected.

        TAGS: controllers, transport
        """
        return self._transport

    @property
    def is_connected(self) -> bool:
        """
        True when a transport is open and still alive.

        TAGS: controllers, transport, connectivity
        """
        return self._transport is not None and self._transport.is_alive()

    @property
    def status(self) -> str:
        """
        The most recent one-line status, which the window mirrors into its status bar.

        TAGS: controllers, presentation
        """
        return self._status

    def set_status(self, text: str) -> None:
        """
        Publish a one-line status for the window to display.

        Emitted even when the text is unchanged, so a repeated step still reads as activity
        rather than as a frozen interface.

        TAGS: controllers, presentation, gui
        """
        self._status = text
        self.status_changed.emit(text)

    # ----------------------------------------------------------------------------------
    # Work
    # ----------------------------------------------------------------------------------

    def submit(
        self,
        fn: Callable[..., Any],
        *args: Any,
        log_progress: bool = True,
        **kwargs: Any,
    ) -> WorkerSignals:
        """
        Run a core call on a pool thread with its progress already wired into the log.

        The returned signals object is what the caller connects `finished` to. Failures are
        reported twice on purpose: through the returned `failed` signal for the page that asked,
        and through this controller's own `failed` signal for anything watching the session as a
        whole, with the traceback sent to the log where it can be read rather than guessed at.

        TAGS: controllers, execution, error-handling, gui
        """
        signals = self._pool.submit(fn, *args, **kwargs)
        if log_progress:
            signals.progress.connect(self._log.append)
        signals.failed.connect(self._on_worker_failed)
        return signals

    def _on_worker_failed(self, message: str, exc: object) -> None:
        """
        Republish a worker failure as a session-level event and record its traceback.

        TAGS: controllers, error-handling, reporting
        """
        self._log.append(message)
        if isinstance(exc, BaseException):
            self._log.append(format_traceback(exc))
        self.set_status(message)
        self.failed.emit(message, exc)

    # ----------------------------------------------------------------------------------
    # The transport
    # ----------------------------------------------------------------------------------

    def open_transport(
        self,
        profile: ServerProfile | None = None,
        credentials: TransportCredentials | None = None,
    ) -> Transport:
        """
        Open a channel to the target and return it, closing whatever was open before.

        In simulated mode the profile and credentials are ignored entirely — there is nothing to
        authenticate against — which is what lets the connect page drive the same code path in a
        demo as it does against a real server.

        Raises `ConfigurationError` when a live run has no profile to connect with, and lets the
        transport family propagate otherwise: `AuthenticationError` and
        `TransportUnavailableError` say different things and a caller deserves to tell them apart.

        TAGS: controllers, transport, connectivity, scenario
        """
        self.close_transport()
        if self._options.simulated:
            transport = self._open_simulated()
        else:
            transport = self._open_live(profile, credentials)
        self._transport = transport
        self.transport_opened.emit(transport)
        return transport

    def _open_simulated(self) -> Transport:
        """
        Build a transport over the configured scenario, already connected.

        A missing scenario is translated into `ConfigurationError` because it is a mistake in how
        the application was launched, not a failure of the deployment engine, and the UI should
        only ever have to handle one exception family.

        TAGS: controllers, transport, scenario, test-infrastructure
        """
        try:
            scenario = load_scenario(self._options.scenario)
        except ScenarioNotFoundError as exc:
            raise ConfigurationError(str(exc)) from exc

        transport = SimulatedTransport(scenario.build())
        transport.connect()
        self._log.append(f"Simulated estate '{scenario.name}': {scenario.summary}")
        self.set_status(f"Connected to the simulated estate '{scenario.name}'")
        return transport

    def _open_live(
        self, profile: ServerProfile | None, credentials: TransportCredentials | None
    ) -> Transport:
        """
        Probe and open a real channel for a saved profile.

        `detect_transport` is imported here rather than at module scope because importing it
        pulls in paramiko and pypsrp, and a simulated run — which is every test and every
        screenshot — has no use for either.

        Credentials of the wrong type are refused rather than ignored. Silently dropping them
        would mean authenticating as somebody other than the identity the operator chose, against
        a server this tool is a guest on.

        TAGS: controllers, transport, connectivity, credentials
        """
        if profile is None:
            raise ConfigurationError(
                "No server profile was supplied. Choose a saved target on the Connections page, "
                "or start the application with --simulated to work against a modelled estate."
            )

        from quayside.core.transport.detect import TransportCredentials, detect_transport

        if credentials is not None and not isinstance(credentials, TransportCredentials):
            raise ConfigurationError(
                "credentials must be a TransportCredentials, not "
                f"{type(credentials).__name__}."
            )

        self.set_status(f"Connecting to {profile.display_name or profile.host}...")
        transport = detect_transport(profile, credentials)
        self._log.append(f"Connected to {profile.host} over {transport.name}.")
        self.set_status(f"Connected to {profile.display_name or profile.host}")
        return transport

    def close_transport(self) -> None:
        """
        Close the open channel, if any. Safe to call when nothing is connected.

        A transport that refuses to close is logged and discarded rather than raised: the channel
        is being abandoned either way, and a failure to hang up must not stop an operator from
        connecting somewhere else. The catch is broad on purpose — a dead socket surfaces as an
        `OSError` from paramiko, not as anything in the engine's own exception family.

        TAGS: controllers, transport, error-handling
        """
        transport, self._transport = self._transport, None
        if transport is None:
            return
        try:
            transport.close()
        except Exception as exc:
            self._log.append(f"Ignoring an error while closing the connection: {exc}")
        self.transport_closed.emit()

    # ----------------------------------------------------------------------------------
    # The open project
    # ----------------------------------------------------------------------------------

    @property
    def project(self) -> DeploymentProfile | None:
        """
        The deployment profile this session is working on, or None before one is opened.

        Pages read this rather than keeping a copy. A page holding its own reference would go on
        showing the previous site after the operator returned to the launch screen and opened a
        different one — with a deploy button still wired to it.

        TAGS: controllers, project, deployment, source-of-truth
        """
        return self._project

    @property
    def has_project(self) -> bool:
        """
        True when a project is open, which is what makes the pipeline stages reachable.

        TAGS: controllers, project, navigation
        """
        return self._project is not None

    def open_project(self, profile: DeploymentProfile) -> DeploymentProfile:
        """
        Make this project the one the session is working on and announce it.

        Opening a second project closes the first: there is one deploy stage, one plan and one
        journal in flight, and two open projects would mean an apply whose target depended on
        which page the operator happened to be looking at.

        TAGS: controllers, project, deployment
        """
        if not isinstance(profile, DeploymentProfile):
            raise ConfigurationError(
                f"open_project expects a DeploymentProfile, not {type(profile).__name__}."
            )
        if self._project is not None and self._project.id != profile.id:
            self.close_project()
        self._project = profile
        self._log.append(
            f"Project '{profile.display_name}': site {profile.site_name} on "
            f"{profile.server_profile_id}."
        )
        self.set_status(f"Working on {profile.display_name}")
        self.project_opened.emit(profile)
        return profile

    def close_project(self) -> None:
        """
        Put the session back to having no project. Safe to call when there is none.

        The transport is deliberately left alone. A channel is to a *machine*, and an operator
        who closes one site to open another on the same server should not have to authenticate
        again to do it.

        TAGS: controllers, project, deployment
        """
        if self._project is None:
            return
        self._project = None
        self.project_closed.emit()

    def simulated_project(self) -> DeploymentProfile:
        """
        The modelled project a simulated session works on, so the demo has a site to deploy.

        A real `DeploymentProfile` rather than a placeholder, for the same reason
        `simulated_profile` returns a real `ServerProfile`: every page that displays a project is
        written against that type, and a second shape for the demo would mean a branch in each.

        `project_root` is the working directory the application was launched from. It is the one
        path on this object that describes the operator's own machine rather than the modelled
        server, and pointing it at a directory that genuinely exists keeps the demo from opening
        on a warning about a missing source folder.

        TAGS: controllers, scenario, project, deployment, presentation
        """
        return DeploymentProfile(
            id=SIMULATED_PROJECT_ID,
            display_name=f"Simulated project ({self._options.scenario})",
            server_profile_id=SIMULATED_PROFILE_ID,
            project_root=Path.cwd(),
            site_name="quayside-demo",
            app_pool_name="quayside-demo",
            deploy_root=Path(r"C:\sites\quayside-demo"),
            host_header="demo.example.com",
            bindings=(BindingRequest(port=80, host_header="demo.example.com"),),
            node_version="20.11.1",
        )

    # ----------------------------------------------------------------------------------
    # Describing the target
    # ----------------------------------------------------------------------------------

    def simulated_profile(self) -> ServerProfile:
        """
        A profile describing the simulated estate, so the connect page has something to show.

        It is a real `ServerProfile` and not a placeholder string because every page that
        displays a target is written against that type, and a second shape for the demo case
        would mean a branch in each of them.

        TAGS: controllers, scenario, server-profile, presentation
        """
        return ServerProfile(
            id=SIMULATED_PROFILE_ID,
            display_name=f"Simulated estate ({self._options.scenario})",
            host=SIMULATED_PROFILE_ID,
            username="quayside",
            transport=TransportKind.AUTO,
            use_stored_credential=False,
        )

    def scenario_summary(self) -> str:
        """
        The one-sentence description of the configured scenario, or an empty string in live mode.

        TAGS: controllers, scenario, summary
        """
        if not self._options.simulated:
            return ""
        try:
            return load_scenario(self._options.scenario).summary
        except ScenarioNotFoundError:
            return f"Unknown scenario '{self._options.scenario}'."

    def describe_target(self) -> str:
        """
        One line naming what this session is pointed at, for the window header.

        TAGS: controllers, presentation, summary
        """
        if self._options.simulated:
            return f"Simulated estate - {self._options.scenario}"
        if self._transport is not None:
            return f"Connected over {self._transport.name}"
        return "No server connected"

    @staticmethod
    def known_scenarios() -> tuple[str, ...]:
        """
        Every scenario name that can be simulated right now.

        TAGS: controllers, scenario, discovery
        """
        return available_scenarios()

    # ----------------------------------------------------------------------------------
    # Shutdown
    # ----------------------------------------------------------------------------------

    def shutdown(self) -> None:
        """
        Close the channel, wait for work in flight, and flush the last of the log.

        Idempotent, because it is connected to `QApplication.aboutToQuit` and may also be called
        explicitly by a test that wants a clean teardown.

        TAGS: controllers, execution, transport
        """
        self.close_transport()
        self._pool.wait()
        self._log.stop()

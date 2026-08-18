"""
The controller layer: core's callbacks in, Qt signals out, and the threads in between.

This is the only layer that knows about both sides. Core is written against plain callables and
has never heard of Qt; widgets are written against signals and have never heard of a transport.
Everything that translates between the two lives here, which is what keeps the deployment engine
testable with no display and the widgets free of deployment logic.

Import from this package rather than from its modules. Nothing here imports `quayside.ui` — the
arrow points one way, and `tests/meta/test_layering.py` fails the build if it ever points back.

TAGS: controllers, gui, pyside6, package, re-export
LINKS:
- src/quayside/controllers/README.md — what each module here is for and how they relate
- src/quayside/controllers/app_controller.py — the service container the interface is built on
- src/quayside/controllers/workers.py — the only place in the codebase that starts a thread
- src/quayside/controllers/logbus.py — the batching that keeps a chatty deploy from freezing the UI
- CODING_RULES.md — rule 4, the dependency direction this package sits in the middle of
"""

from quayside.controllers.app_controller import (
    DEFAULT_SCENARIO,
    SIMULATED_PROFILE_ID,
    AppController,
    AppOptions,
)
from quayside.controllers.logbus import (
    DEFAULT_CAPACITY,
    DEFAULT_INTERVAL_MS,
    DROPPED_NOTICE,
    LogBus,
)
from quayside.controllers.workers import (
    DEFAULT_WAIT_TIMEOUT_MS,
    PROGRESS_KEYWORDS,
    FnWorker,
    WorkerPool,
    WorkerSignals,
    describe_failure,
    format_traceback,
    progress_keyword_for,
)

__all__ = [
    # the service container
    "DEFAULT_SCENARIO",
    "SIMULATED_PROFILE_ID",
    "AppController",
    "AppOptions",
    # threads
    "DEFAULT_WAIT_TIMEOUT_MS",
    "PROGRESS_KEYWORDS",
    "FnWorker",
    "WorkerPool",
    "WorkerSignals",
    "describe_failure",
    "format_traceback",
    "progress_keyword_for",
    # batched output
    "DEFAULT_CAPACITY",
    "DEFAULT_INTERVAL_MS",
    "DROPPED_NOTICE",
    "LogBus",
]

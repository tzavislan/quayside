"""
Running one core call on a pool thread and republishing its callbacks as Qt signals.

`QRunnable` is not a `QObject` and cannot carry signals of its own, so every worker owns a small
`WorkerSignals` companion. Forgetting that companion is the classic mistake here: the runnable
looks correct, connects to nothing, and the interface never hears that the work finished.

Two lifetime rules keep this safe on a slow machine rather than only on a fast one.

`FnWorker` turns auto-deletion off. A `QRunnable` left on the default deletes itself in C++ the
moment `run()` returns while Python may still hold the wrapper, and every later attribute access
on that wrapper is then a use-after-free that surfaces as an unexplained crash minutes later.
Python owns the lifetime instead, and `WorkerPool` keeps a strong reference to each worker until
it reports completion.

Nothing here touches a widget. The callback handed to core is `signals.progress.emit` and nothing
else; Qt delivers it to slots on the GUI thread through a queued connection. A worker body that
reaches for a view is a crash waiting for a busy deploy.

TAGS: controllers, gui, pyside6, execution, error-handling
LINKS:
- src/quayside/controllers/logbus.py — where the progress signal is usually pointed
- src/quayside/controllers/app_controller.py — owns the pool these workers run on
- src/quayside/core/transport/base.py — LineCallback, the callback shape core is written against
- src/quayside/core/errors.py — the exception family describe_failure phrases for an operator
- docs/architecture.md — section 6, the threading model this implements
- CODING_RULES.md — rule 4, why core hands out callbacks instead of signals
"""

from __future__ import annotations

import inspect
import traceback
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

from quayside.core.errors import QuaysideError

__all__ = [
    "DEFAULT_WAIT_TIMEOUT_MS",
    "PROGRESS_KEYWORDS",
    "FnWorker",
    "WorkerPool",
    "WorkerSignals",
    "describe_failure",
    "format_traceback",
    "progress_keyword_for",
]

# The keyword names core uses for its `Callable[[str], None]` progress hook. `on_line` is the
# transport's name for it and `on_progress` the engine's; a worker injects whichever one the
# callable it was handed actually declares, so a controller never has to remember which is which.
PROGRESS_KEYWORDS: tuple[str, ...] = ("on_progress", "on_line")

# Ten seconds is the shutdown budget, not a general-purpose timeout. It is long enough for an
# inventory run to notice it has been asked to stop and short enough that quitting the
# application never looks like a hang.
DEFAULT_WAIT_TIMEOUT_MS = 10_000


class WorkerSignals(QObject):
    """
    The signals one `FnWorker` emits, held in a companion object because a QRunnable cannot.

    `finished` carries the call's return value and fires only on success; `failed` carries an
    operator-ready message and the exception itself, and fires only on failure. `completed` fires
    either way and is what cleanup connects to, so releasing a resource never has to be written
    twice or forgotten on one of the two paths.

    TAGS: controllers, gui, pyside6, execution, result
    """

    started = Signal()
    progress = Signal(str)
    finished = Signal(object)
    failed = Signal(str, object)
    completed = Signal()


def progress_keyword_for(fn: Callable[..., Any]) -> str | None:
    """
    Work out which progress keyword a callable accepts, or None when it accepts neither.

    Only named parameters count. A callable that merely declares `**kwargs` is left alone,
    because injecting an argument it never asked for turns a helpful default into a
    `TypeError` raised on a pool thread where nobody is looking.

    TAGS: controllers, execution, detection, defensive
    """
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        # Builtins and some C extensions have no introspectable signature. Injecting nothing is
        # the safe answer; the call still runs, it simply reports no progress.
        return None

    named = {
        name
        for name, parameter in signature.parameters.items()
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }
    for keyword in PROGRESS_KEYWORDS:
        if keyword in named:
            return keyword
    return None


def describe_failure(exc: BaseException) -> str:
    """
    Phrase an exception as the one line an operator should read.

    Engine errors are already written for a human — `RemoteExecutionError` explains itself and
    names its exit code — so their text is used verbatim. Anything else is prefixed with its type,
    because a bare `'NoneType' object is not subscriptable` in a status bar tells nobody anything.

    TAGS: controllers, error-handling, failure-messages, presentation
    """
    text = str(exc).strip()
    if isinstance(exc, QuaysideError) and text:
        return text
    if text:
        return f"{type(exc).__name__}: {text}"
    return type(exc).__name__


def format_traceback(exc: BaseException) -> str:
    """
    Render an exception's full traceback for the log pane.

    The short message goes to the status bar and this goes to the log, so a failure is both
    glanceable and diagnosable without the operator having to reproduce it under a debugger.

    TAGS: controllers, error-handling, reporting
    """
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)).rstrip()


class FnWorker(QRunnable):
    """
    One core call, executed on a pool thread, reported entirely through `signals`.

    Construct it with the callable and its arguments. If the callable declares a progress
    keyword (see `PROGRESS_KEYWORDS`), `signals.progress.emit` is passed as that argument, which
    is the whole of the adaptation between a core `Callable[[str], None]` and a Qt signal.

    Every exception is caught and reported through `signals.failed`. An exception that escapes
    `run()` on a pool thread does not reach the GUI: Qt prints it and the interface waits forever
    for a result that will never arrive.

    TAGS: controllers, gui, pyside6, execution, error-handling
    LINKS:
    - src/quayside/controllers/workers.py — WorkerPool, which owns this object's lifetime
    """

    def __init__(
        self,
        fn: Callable[..., Any],
        *args: Any,
        progress_keyword: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__()
        self.signals = WorkerSignals()
        self._fn = fn
        self._args = args
        self._kwargs = dict(kwargs)
        self._progress_keyword = (
            progress_keyword if progress_keyword is not None else progress_keyword_for(fn)
        )
        # Python owns this object, not C++. See the module docstring: the default would have Qt
        # delete the runnable the moment run() returns, while WorkerPool still holds the wrapper.
        self.setAutoDelete(False)

    @property
    def progress_keyword(self) -> str | None:
        """
        The keyword the progress callback is injected under, or None when nothing is injected.

        TAGS: controllers, execution
        """
        return self._progress_keyword

    def run(self) -> None:
        """
        Execute the call on a pool thread and report the outcome through the signals.

        TAGS: controllers, execution, error-handling
        """
        self.signals.started.emit()
        kwargs = dict(self._kwargs)
        if self._progress_keyword is not None:
            kwargs[self._progress_keyword] = self.signals.progress.emit
        try:
            result = self._fn(*self._args, **kwargs)
        except Exception as exc:
            self.signals.failed.emit(describe_failure(exc), exc)
        else:
            self.signals.finished.emit(result)
        finally:
            self.signals.completed.emit()


class WorkerPool(QObject):
    """
    The one place in the application that starts a thread, and the owner of everything in flight.

    Wraps a `QThreadPool` — the global instance unless another is supplied — and holds a strong
    reference to each worker until it signals completion, which is what keeps a runnable alive
    for exactly as long as it runs and no longer.

    TAGS: controllers, gui, pyside6, execution
    LINKS:
    - src/quayside/controllers/app_controller.py — constructs the pool the application uses
    """

    def __init__(self, pool: QThreadPool | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._pool = pool if pool is not None else QThreadPool.globalInstance()
        self._live: set[FnWorker] = set()

    @property
    def thread_pool(self) -> QThreadPool:
        """
        The underlying Qt pool, for callers that need to inspect or cap it.

        TAGS: controllers, execution
        """
        return self._pool

    @property
    def active_count(self) -> int:
        """
        How many workers have been started and have not yet reported completion.

        TAGS: controllers, execution, summary
        """
        return len(self._live)

    def submit(
        self,
        fn: Callable[..., Any],
        *args: Any,
        progress_keyword: str | None = None,
        **kwargs: Any,
    ) -> WorkerSignals:
        """
        Run `fn(*args, **kwargs)` on a pool thread and return the signals it will report through.

        The caller connects to the returned object before the work can matter: connections made
        after the fact still work, because a queued signal is delivered on the GUI thread's next
        turn through the event loop rather than at the instant it is emitted.

        TAGS: controllers, execution, gui
        """
        return self.start(FnWorker(fn, *args, progress_keyword=progress_keyword, **kwargs))

    def start(self, worker: FnWorker) -> WorkerSignals:
        """
        Take ownership of an already-built worker and hand it to the thread pool.

        Registration happens before the pool is told to run it. On a machine with a free thread
        the worker can start — and finish — inside `QThreadPool.start`, and a worker retired
        before it was ever registered would leave a stale entry behind forever.

        TAGS: controllers, execution, gui
        """
        self._live.add(worker)
        worker.signals.completed.connect(lambda: self._retire(worker))
        self._pool.start(worker)
        return worker.signals

    def _retire(self, worker: FnWorker) -> None:
        """
        Drop the reference that kept a finished worker alive.

        TAGS: controllers, execution
        """
        self._live.discard(worker)

    def wait(self, timeout_ms: int = DEFAULT_WAIT_TIMEOUT_MS) -> bool:
        """
        Block until every queued worker has finished, or until the timeout expires.

        This blocks the calling thread, so it belongs at shutdown and in tests and nowhere else.
        Calling it from a slot during normal operation freezes the interface for exactly as long
        as the work takes, which is the problem the pool exists to solve.

        TAGS: controllers, execution, timing
        """
        return self._pool.waitForDone(timeout_ms)

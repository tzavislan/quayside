"""
The batching buffer between a chatty deployment and a text widget that cannot keep up.

An apply against a crowded server emits thousands of lines, and every one of them arrives on a
worker thread. Calling `QPlainTextEdit.appendPlainText` once per line means a document relayout,
a repaint and a scrollbar recalculation per line: the interface stops answering the mouse, and
the operator watching a production deployment cannot tell a busy tool from a hung one.

So lines are buffered here and flushed on a coarse timer — roughly ten times a second, which is
faster than a reader notices and hundreds of times cheaper than the naive path. One flush is one
`appendPlainText` call carrying however many lines arrived in that window.

`append` is the only method a worker thread may call, and it takes a lock and touches no Qt
object. Everything else runs on the GUI thread that owns the timer.

The buffer is bounded. A runaway command that emits faster than the interface can render must not
grow a list until the process dies, so the oldest pending lines are discarded and the count of
what was lost is emitted with the next batch — losing output silently would be worse than losing
it loudly.

Every line is redacted on the way in, at `extend`, which is the one door into the buffer. The
lines carried here are raw stdout from a server that belongs to somebody else's business, and a
service wrapper's environment is where production credentials live; the pane renders them, and a
screenshot of the pane cannot be scrubbed afterwards. Redacting at ingest rather than at render
means the secret is never in the buffer to begin with, so nothing downstream — a second view, a
copy to the clipboard, a future export — can reintroduce the leak by forgetting.

TAGS: controllers, gui, pyside6, aggregation, timing, redaction, secrets
LINKS:
- src/quayside/ui/widgets/log_pane.py — the widget on the other end of the batch signal
- src/quayside/controllers/workers.py — WorkerSignals.progress, the usual source of these lines
- src/quayside/controllers/app_controller.py — owns the bus and wires workers into it
- src/quayside/core/util/redaction.py — LineRedactor, which every buffered line passes through
- tests/meta/test_no_secrets_in_output.py — fails the build if that routing is ever removed
- docs/architecture.md — section 6, the threading model this belongs to
"""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Callable, Iterable

from PySide6.QtCore import QObject, Qt, QTimer, Signal

from quayside.core.util import LineRedactor

__all__ = [
    "DEFAULT_CAPACITY",
    "DEFAULT_INTERVAL_MS",
    "DROPPED_NOTICE",
    "LogBus",
]

# 100 ms. Below roughly 50 ms the batching stops paying for itself on a chatty stream; above
# roughly 200 ms the log visibly lags the progress bar beside it.
DEFAULT_INTERVAL_MS = 100

# Matches LogPane's maximum block count. Buffering more lines than the widget can display
# guarantees the extra ones are appended and immediately discarded by Qt.
DEFAULT_CAPACITY = 5000

DROPPED_NOTICE = "... {count} earlier line(s) dropped: output arrived faster than it could render"


class LogBus(QObject):
    """
    A thread-safe line buffer that emits whole batches on a timer.

    Point `WorkerSignals.progress` at `append` — or hand `sink` to core as its
    `Callable[[str], None]` — and connect `batch` to a log widget. Nothing between the two ever
    touches a widget from a worker thread.

    The counters are deliberately public through properties: a test proving that five hundred
    lines produced one widget update needs to assert on `flush_count`, and asserting on repaint
    behaviour directly is not something a headless run can do.

    TAGS: controllers, gui, pyside6, aggregation, timing
    LINKS:
    - src/quayside/core/transport/base.py — LineCallback, the shape `sink` satisfies
    """

    # One flush, already joined with newlines, so the receiving widget makes exactly one call.
    batch = Signal(str)

    def __init__(
        self,
        *,
        interval_ms: int = DEFAULT_INTERVAL_MS,
        capacity: int = DEFAULT_CAPACITY,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._pending: deque[str] = deque(maxlen=max(1, int(capacity)))
        self._lock = threading.Lock()
        # Carries the one piece of cross-line state redaction needs — whether the lines arriving
        # now are the body of a private key block, whose begin marker may have come in an earlier
        # batch. Held under the same lock as the buffer, since producers are worker threads.
        self._redactor = LineRedactor()
        self._dropped_pending = 0
        self._dropped_total = 0
        self._flush_count = 0
        self._line_count = 0

        self._timer = QTimer(self)
        self._timer.setInterval(max(1, int(interval_ms)))
        # A coarse timer lets Qt align this wake-up with others it already has scheduled. The
        # deadline is a rendering courtesy, not a measurement, so drift of a few milliseconds
        # buys real power and costs nothing.
        self._timer.setTimerType(Qt.TimerType.CoarseTimer)
        self._timer.timeout.connect(self.flush)
        self._timer.start()

    # ----------------------------------------------------------------------------------
    # Producing — safe from any thread
    # ----------------------------------------------------------------------------------

    def append(self, line: str) -> None:
        """
        Buffer one line of output. Safe to call from a worker thread.

        Embedded newlines are split, so a callback that hands over a paragraph produces the same
        number of blocks in the widget as one that hands over its lines singly. An empty string
        is preserved as a blank line rather than dropped: a blank line in a log is a separator
        somebody put there on purpose.

        TAGS: controllers, aggregation, gui
        """
        self.extend(line.splitlines() or [""])

    def extend(self, lines: Iterable[str]) -> None:
        """
        Buffer several lines at once, redacted. Safe to call from a worker thread.

        The only door into the buffer — `append` delegates here — and therefore the place
        redaction belongs. A credential-shaped fragment is replaced before the line is stored, so
        it is never present to be rendered, screenshotted or copied out. Redaction happens inside
        the lock because `LineRedactor` carries state across lines and several worker threads may
        be reporting at once.

        TAGS: controllers, aggregation, gui, redaction, secrets
        """
        with self._lock:
            capacity = self._pending.maxlen
            for line in lines:
                if capacity is not None and len(self._pending) == capacity:
                    self._dropped_pending += 1
                    self._dropped_total += 1
                self._pending.append(self._redactor.feed(line))
                self._line_count += 1

    @property
    def sink(self) -> Callable[[str], None]:
        """
        The `Callable[[str], None]` core is written against, ready to be injected.

        TAGS: controllers, gui
        """
        return self.append

    # ----------------------------------------------------------------------------------
    # Draining — GUI thread
    # ----------------------------------------------------------------------------------

    def flush(self) -> bool:
        """
        Emit everything buffered as one batch, and report whether there was anything to emit.

        The buffer is drained under the lock and the signal is emitted outside it. Slots run
        arbitrary code — a widget update, another controller — and holding a lock across that
        invites a deadlock the first time one of them logs something itself.

        TAGS: controllers, aggregation, gui
        """
        with self._lock:
            if not self._pending:
                return False
            lines = list(self._pending)
            dropped = self._dropped_pending
            self._pending.clear()
            self._dropped_pending = 0
            self._flush_count += 1

        if dropped:
            lines.insert(0, DROPPED_NOTICE.format(count=dropped))
        self.batch.emit("\n".join(lines))
        return True

    def clear(self) -> None:
        """
        Discard whatever is buffered without emitting it, and reset the counters.

        Used when a new run starts and the previous run's tail would only confuse the reader.

        The redactor is reset with the counters: a run cut off inside a private key block would
        otherwise leave the flag set, and the first lines of the next run would be blanked for a
        block that ended with the previous one.

        TAGS: controllers, aggregation, redaction
        """
        with self._lock:
            self._redactor.reset()
            self._pending.clear()
            self._dropped_pending = 0
            self._dropped_total = 0
            self._flush_count = 0
            self._line_count = 0

    def stop(self) -> None:
        """
        Stop the timer after one final flush, so shutdown loses no output.

        Call it from the GUI thread; a QTimer may only be stopped by the thread that owns it.

        TAGS: controllers, gui, timing
        """
        self._timer.stop()
        self.flush()

    def start(self) -> None:
        """
        Restart the flush timer after `stop`.

        TAGS: controllers, gui, timing
        """
        self._timer.start()

    # ----------------------------------------------------------------------------------
    # Observation
    # ----------------------------------------------------------------------------------

    @property
    def is_running(self) -> bool:
        """
        True while the flush timer is active.

        TAGS: controllers, timing
        """
        return self._timer.isActive()

    @property
    def interval_ms(self) -> int:
        """
        How long lines may wait before they are flushed.

        TAGS: controllers, timing
        """
        return self._timer.interval()

    @property
    def capacity(self) -> int:
        """
        How many lines may be pending before the oldest are dropped.

        TAGS: controllers, aggregation
        """
        maxlen = self._pending.maxlen
        return DEFAULT_CAPACITY if maxlen is None else maxlen

    @property
    def pending_count(self) -> int:
        """
        How many lines are buffered right now.

        TAGS: controllers, aggregation, summary
        """
        with self._lock:
            return len(self._pending)

    @property
    def flush_count(self) -> int:
        """
        How many batches have been emitted — one per widget update.

        TAGS: controllers, aggregation, summary
        """
        return self._flush_count

    @property
    def line_count(self) -> int:
        """
        How many lines have been accepted, whether or not they survived to a flush.

        TAGS: controllers, aggregation, summary
        """
        return self._line_count

    @property
    def dropped_count(self) -> int:
        """
        How many lines have been discarded because the buffer was full.

        TAGS: controllers, aggregation, summary
        """
        return self._dropped_total

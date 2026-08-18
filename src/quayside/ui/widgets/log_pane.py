"""
The scrolling output view: read-only, bounded, monospaced, and updated once per batch.

Three properties matter more than they look, and each one is a decision rather than a default.

**Bounded.** `maximumBlockCount` caps the document at 5000 lines. Without it a long apply grows
the document until scrolling stalls, and the memory cost of output nobody will scroll back to is
paid for the rest of the session. Qt discards the oldest blocks itself, in C++, with no work here.

**Batched.** The only way to add text is `append_batch`, which makes exactly one
`appendPlainText` call however many lines it carries. There is deliberately no `append_line`:
offering one would invite the per-line loop that `LogBus` exists to prevent, and the freeze it
causes only shows up under a chatty deploy on a slow machine — that is, in front of the operator
and never in a test.

**Tail-following.** The view scrolls to the end only when it was already at the end. An operator
who has scrolled back to read the command that failed keeps their place while output continues to
arrive behind them.

TAGS: gui, pyside6, presentation, aggregation, layout
LINKS:
- src/quayside/controllers/logbus.py — produces the batches this consumes
- src/quayside/ui/theme.py — supplies the monospace font
- src/quayside/ui/main_window.py — places this pane beneath the page stack
"""

from __future__ import annotations

from PySide6.QtWidgets import QPlainTextEdit, QWidget

from quayside.ui.theme import monospace_font

__all__ = ["FOLLOW_TOLERANCE_PX", "MAX_BLOCKS", "LogPane"]

# Matches LogBus's buffer capacity. Buffering more lines than the widget can hold would mean
# appending text Qt discards in the same call.
MAX_BLOCKS = 5000

# A scrollbar within this many pixels of the bottom counts as "at the bottom". Exact equality
# fails on the last partial line, which leaves the bar one or two pixels short and stops the view
# following for no reason the operator can see.
FOLLOW_TOLERANCE_PX = 4


class LogPane(QPlainTextEdit):
    """
    A read-only log view fed one batch at a time.

    Connect `LogBus.batch` to `append_batch` and nothing else touches this widget. The counters
    are public because a test proving that five hundred lines produced one widget update has to
    assert on something, and a headless run cannot observe a repaint.

    TAGS: gui, pyside6, presentation, aggregation
    LINKS:
    - src/quayside/controllers/logbus.py — the batching this widget depends on
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("logPane")
        self.setReadOnly(True)
        self.setMaximumBlockCount(MAX_BLOCKS)
        # No wrapping: a wrapped command line is unreadable, and horizontal scrolling is the
        # lesser evil for text an operator may have to compare character by character.
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        # Undo history on a read-only view is a copy of the whole log for no benefit.
        self.setUndoRedoEnabled(False)
        self.setCenterOnScroll(False)
        self.setFont(monospace_font())
        self.setPlaceholderText("Output from the current operation appears here.")
        self._batch_count = 0
        self._line_count = 0

    @property
    def batch_count(self) -> int:
        """
        How many batches have been appended — one per widget update.

        TAGS: gui, aggregation, summary
        """
        return self._batch_count

    @property
    def line_count(self) -> int:
        """
        How many lines have been appended in total, including any Qt has since discarded.

        Distinct from `blockCount()`, which is capped at `MAX_BLOCKS` and reports what is still
        in the document rather than what was written to it.

        TAGS: gui, aggregation, summary
        """
        return self._line_count

    def append_batch(self, text: str) -> None:
        """
        Append one batch of newline-separated lines in a single widget update.

        TAGS: gui, presentation, aggregation
        """
        following = self.is_at_end()
        self.appendPlainText(text)
        self._batch_count += 1
        self._line_count += text.count("\n") + 1
        if following:
            self.scroll_to_end()

    def is_at_end(self) -> bool:
        """
        Whether the view is scrolled to the bottom, and should therefore keep following output.

        TAGS: gui, layout, presentation
        """
        bar = self.verticalScrollBar()
        return bar.value() >= bar.maximum() - FOLLOW_TOLERANCE_PX

    def scroll_to_end(self) -> None:
        """
        Scroll to the newest line.

        TAGS: gui, layout
        """
        bar = self.verticalScrollBar()
        bar.setValue(bar.maximum())

    def clear_log(self) -> None:
        """
        Empty the view and reset the counters.

        Named apart from `QPlainTextEdit.clear` so that resetting the counters cannot be skipped
        by calling the inherited method out of habit.

        TAGS: gui, presentation
        """
        self.clear()
        self._batch_count = 0
        self._line_count = 0

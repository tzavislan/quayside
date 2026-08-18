# `ui/widgets/` — reusable views

Widgets that belong to no single page. A widget earns a place here when a second page would
otherwise copy it; anything that exists for one page belongs beside that page, where its
assumptions stay visible.

Like everything under `ui/`, these hold no business logic. They render what they are given.

TAGS: gui, pyside6, package-map, readme, presentation
LINKS:
- [../README.md](../README.md) — the layer these belong to and the page contract
- [log_pane.py](log_pane.py) — the batched, bounded output view
- [../../controllers/logbus.py](../../controllers/logbus.py) — produces the batches `LogPane` consumes
- [../theme.py](../theme.py) — the palette and the monospace font these draw from

---

## What lives here

| File | Purpose |
| --- | --- |
| [`log_pane.py`](log_pane.py) | `LogPane`: a read-only `QPlainTextEdit` capped at 5000 blocks, updated once per batch, that follows the tail only when it is already at the tail |

## Why `LogPane` has no `append_line`

`QPlainTextEdit.appendPlainText` once per line means one document relayout, one repaint and one
scrollbar recalculation per line. An apply against a crowded server emits thousands of lines, and
the interface stops answering the mouse at exactly the moment an operator most wants to know
whether the tool is still alive.

The only way in is `append_batch`, which makes one `appendPlainText` call however many lines it
carries. `LogBus` on the controller side does the buffering and flushes on a ~100 ms timer.
Offering a per-line method would invite the loop the batching exists to prevent — and the freeze
it causes shows up in front of the operator, never in a test.

`batch_count` and `line_count` are public for that reason: a headless test cannot observe a
repaint, so it asserts that five hundred lines produced one update.

## Adding a widget

Give it an `objectName` so [`theme.py`](../theme.py) can style it without an inline stylesheet,
take a `parent` argument last, and keep every decision in the controller. If the widget needs to
know something the engine computed, it should be told through a signal rather than reaching for
the engine itself.

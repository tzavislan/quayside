# `controllers/` — the boundary between the engine and the interface

Core is written against plain callables and knows nothing about Qt. Widgets are written against
signals and know nothing about transports. Everything that translates between the two lives here,
and nowhere else.

TAGS: controllers, gui, pyside6, package-map, readme, layering
LINKS:
- [../core/README.md](../core/README.md) — the engine this layer drives, which never imports Qt
- [../ui/README.md](../ui/README.md) — the widgets that connect to the signals defined here
- [../../../CODING_RULES.md](../../../CODING_RULES.md) — rule 4, the dependency direction
- [../../../docs/architecture.md](../../../docs/architecture.md) — sections 5 and 6, callbacks and threading

---

## What lives here

| File | Purpose |
| --- | --- |
| [`app_controller.py`](app_controller.py) | The service container: the open transport, the worker pool, the log bus, and the `--simulated` seam |
| [`workers.py`](workers.py) | `WorkerSignals`, `FnWorker`, `WorkerPool` — the only place in the codebase that starts a thread |
| [`logbus.py`](logbus.py) | `LogBus`: a thread-safe line buffer that flushes whole batches on a timer |

## The rule this layer exists to keep

```
ui/  ──►  controllers/  ──►  core/
```

`tests/meta/test_layering.py` fails the build if anything under `controllers/` imports
`quayside.ui`. A controller exposes a signal and the window connects to it; a controller that
reaches for a widget has inverted the arrow.

Importing PySide6 here is not merely allowed, it is the point — this is the layer where Qt starts.

## Threading, and the three ways to get it wrong

`QRunnable` is not a `QObject` and cannot carry signals. Each worker therefore owns a
`WorkerSignals` companion, and forgetting it is the classic failure: the work runs, nothing is
ever reported, and the interface waits forever.

`FnWorker` sets `setAutoDelete(False)`. A runnable left on the default is deleted in C++ the
moment `run()` returns, while Python may still hold the wrapper — the next attribute access is a
use-after-free that surfaces as a crash somewhere else entirely. `WorkerPool` holds a strong
reference to each worker until it signals `completed`, so lifetime is Python's alone.

**No code on a worker thread touches a widget.** The callback handed to core is
`signals.progress.emit`; Qt delivers it to the GUI thread through a queued connection. A worker
body that references a view is a crash waiting for a slow machine.

## Why the log is batched

`QPlainTextEdit.appendPlainText` once per line means one document relayout, one repaint and one
scrollbar recalculation per line. An apply against a crowded server emits thousands, and the
interface stops answering the mouse at exactly the moment an operator most wants to know whether
it is still alive.

`LogBus` buffers lines under a lock — `append` is safe from any thread and touches no Qt object —
and flushes on a ~100 ms coarse timer. One flush is one widget update carrying however many lines
arrived in that window. The buffer is bounded at 5000 lines, matching the pane's block count;
overflow discards the oldest and reports how many were lost, because losing output silently is
worse than losing it loudly.

## The `--simulated` seam

`AppController.open_transport()` returns a `SimulatedTransport` over a named scenario when
`AppOptions.simulated` is set, and probes for a real channel otherwise. Both are the same
`Transport` contract, so no page contains a branch for the demo case.

That path is not a convenience. It is how the interface is developed, screenshotted, and tested:
the crowded scenario models a nine-site estate with an ARR proxy pair, a stopped site still
holding its port, and a stale URL ACL — the conditions the safety model exists for, none of which
can be conjured on demand from a real server.

## Adding a controller

One controller per pipeline stage: connection, inventory, preflight, plan, apply. Each takes the
`AppController` for its services, exposes signals for what the page needs to know, and calls
`AppController.submit()` rather than touching `QThreadPool` itself. Translate core exceptions into
a message and a `QuaysideError` before they reach a widget — a page should never have to know what
a `SchemaVersionError` is.

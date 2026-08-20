# `ui/widgets/` — reusable views

Widgets that belong to no single page. A widget earns a place here when a second page would
otherwise copy it; anything that exists for one page belongs beside that page, where its
assumptions stay visible.

Like everything under `ui/`, these hold no business logic. They render what they are given.

TAGS: gui, pyside6, package-map, readme, presentation
LINKS:
- [../README.md](../README.md) — the layer these belong to and the page contract
- [log_pane.py](log_pane.py) — the batched, bounded output view
- [server_form.py](server_form.py) — the one definition of a server profile's fields
- [../../controllers/logbus.py](../../controllers/logbus.py) — produces the batches `LogPane` consumes
- [../theme.py](../theme.py) — the palette and the monospace font these draw from

---

## What lives here

| File | Purpose |
| --- | --- |
| [`log_pane.py`](log_pane.py) | `LogPane`: a read-only `QPlainTextEdit` capped at 5000 blocks, updated once per batch, that follows the tail only when it is already at the tail |
| [`server_form.py`](server_form.py) | `ServerForm`: the fields of one server profile, and `ServerFormDialog`: those fields with Save and Cancel, for a flow that must create a target in place |

This table is not yet complete — several widgets beside these two live here and are not listed.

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

## Why `ServerForm` has two modes and not two copies

A server profile is collected in two places: the Connections page, which edits targets that
already exist, and the dialog step two of the guided setup opens when the operator has none. Those
are the same six fields, and describing them twice is the arrangement where one copy grows a field
and the other silently does not.

`inline_secret` is the whole of the difference. An existing target has a credential row that
reports what is on file and collects a change through a transient modal, because nothing should
retain a secret it does not need. A target being created has no credential to report and an
operator with the password in hand, so it takes one inline and stores it the instant the profile
becomes real. Everything above that row is identical by construction.

The secret never reaches a file in either mode. It goes to
[`ConnectionController.store_password`](../../controllers/connection_controller.py), which writes
Windows Credential Manager; the profile file keeps a lookup key and a project file keeps a server
id. `ServerFormDialog.save` validates the secret *before* it writes the profile, so a refused
password cannot leave behind a target the operator never agreed to create.

## Adding a widget

Give it an `objectName` so [`theme.py`](../theme.py) can style it without an inline stylesheet,
take a `parent` argument last, and keep every decision in the controller. If the widget needs to
know something the engine computed, it should be told through a signal rather than reaching for
the engine itself.

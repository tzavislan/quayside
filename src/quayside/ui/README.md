# `ui/` — the presentation layer

Widgets render state and collect intent. That is the whole job. A widget that decides whether a
deployment is safe is a bug: the decision then cannot be tested without a display, and cannot be
reused by anything that is not this window.

TAGS: gui, pyside6, package-map, readme, layout, layering
LINKS:
- [../controllers/README.md](../controllers/README.md) — the layer below, which owns every thread and signal
- [main_window.py](main_window.py) — the shell that resolves and hosts the pages
- [theme.py](theme.py) — the palette and stylesheet every widget inherits
- [../../../CODING_RULES.md](../../../CODING_RULES.md) — rule 4, the dependency direction
- [../../../tests/gui/README.md](../../../tests/gui/README.md) — how these widgets are tested headless

---

## What lives here

| Path | Purpose |
| --- | --- |
| [`main_window.py`](main_window.py) | The shell: left nav, page stack, log pane, status bar, and the page resolver |
| [`theme.py`](theme.py) | Fusion style, dark palette, stylesheet, severity colours, monospace font |
| [`widgets/`](widgets/) | Reusable views that belong to no single page |
| `pages/` | One page per pipeline stage. Registered in `PAGE_SPECS`; absent stages show a placeholder |

## The shell

```
┌────────────┬──────────────────────────────────────────────┐
│ Connections│  Page title                        target    │  <- headerBar
│ Inventory  ├──────────────────────────────────────────────┤
│ Deploy     │                                              │
│ Deployments│  QStackedWidget — the selected page          │
│ Settings   │                                              │
│            ├──────────────────────────────────────────────┤
│  navList   │  LogPane — batched output, 5000 blocks       │
├────────────┴──────────────────────────────────────────────┤
│ status bar                                                │
└───────────────────────────────────────────────────────────┘
```

Nav row *n* and stack index *n* are the same number, because the two are appended in lockstep.
There is no lookup table between them and nothing to keep in sync.

The log pane is in a splitter, not a dock. A dock can be closed, and an operator who closed the
log during a deployment they were watching would have hidden the only running account of what the
tool is doing. The splitter refuses to collapse it for the same reason.

## The page contract

A page is a `QWidget` constructed with the `AppController`:

```python
class InventoryPage(QWidget):
    def __init__(self, controller: AppController, parent: QWidget | None = None) -> None:
        ...
```

Register it by adding a `PageSpec` to `PAGE_SPECS` in `main_window.py` with a `target` of
`"quayside.ui.pages:YourPage"` — a `module:attribute` string, resolved at construction time.
Nothing here imports a page at module scope, which is what lets a stage that has no page yet cost
a placeholder instead of an `ImportError` at startup.

`load_page` distinguishes three outcomes and shows each of them:

| Outcome | What the operator sees |
| --- | --- |
| No `target` | The placeholder, describing what the stage will contain |
| Module not found | The placeholder, naming the module that is expected |
| Import or construction raised | The placeholder, carrying the error text |

A broken page never stops the window from opening, and never hides why it is broken.

`construct_page` passes the controller by keyword to a constructor with a `controller` parameter,
positionally to one that takes a positional argument, and calls a no-argument constructor with
nothing. The inspection exists for the page that genuinely needs no services, not as an
invitation to vary the contract.

## Theming

Everything is themed through [`theme.py`](theme.py). No widget hardcodes a colour, so a contrast
complaint is fixed in one place instead of found by grep.

`apply_theme(app)` sets the Fusion style, the palette, and the stylesheet, in that order — Qt
re-resolves the stylesheet when the style changes, so setting the sheet first silently discards
it. Fusion rather than the native Windows style because the native style ignores most of a
stylesheet and renders differently between Windows 10 and 11, while Fusion renders identically
everywhere including the offscreen platform the tests use. That is what makes a screenshot in
`tests/_artifacts/` worth reviewing.

Selectors key off object names — `navList`, `pageTitle`, `pageSummary`, `logPane`, `headerBar`,
`targetLabel` — and off two dynamic properties: `primary="true"` on a call-to-action button and
`muted="true"` on secondary text. Setting a property after a widget is shown requires an explicit
`style().polish(widget)`; setting it before, as the shell does, does not.

Preflight verdicts use `severity_color("pass" | "warn" | "fail")`. A page must never pick its own
red: `WARN` and `FAIL` mean specific things in this tool — a stale URL ACL is a WARN and a live
port conflict is a FAIL — and two shades of the same red would erase the distinction the safety
model depends on.

## Testing

Every test here is marked `@pytest.mark.gui` and runs offscreen; `tests/conftest.py` pins
`QT_QPA_PLATFORM` at import time. Assert on state and signals — a widget's text, a stack index, a
counter — never on focus or window activation, which behave differently with no window manager.

`tests/gui/test_shell.py` covers this module: the window constructs, the nav drives the stack, the
placeholders explain themselves, and the log pane makes one update per batch rather than one per
line.

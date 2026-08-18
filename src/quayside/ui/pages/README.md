# `ui/pages/` — one page per pipeline stage

The five stages an operator walks: connect, inventory, deploy, deployments, settings. Each is a
`QWidget` that renders what a controller gives it and collects what the operator types. A page
that decides whether a deployment is safe is a bug — the decision would then be untestable without
a display, and unusable by anything that is not this window.

TAGS: gui, pyside6, package-map, readme, navigation, layering
LINKS:
- [connections_page.py](connections_page.py) — the connect stage
- [inventory_page.py](inventory_page.py) — the inventory stage
- [../README.md](../README.md) — the shell, the page contract, and the theme
- [../main_window.py](../main_window.py) — `PAGE_SPECS`, which resolves the classes exported here
- [../../controllers/README.md](../../controllers/README.md) — the layer every page reaches the engine through
- [../../../../tests/gui/README.md](../../../../tests/gui/README.md) — how these are tested headless

---

## What lives here

| File | Purpose |
| --- | --- |
| [`connections_page.py`](connections_page.py) | `ConnectionsPage`: saved targets, the connection form, and the five verdicts an attempt produced |
| [`inventory_page.py`](inventory_page.py) | `InventoryPage`: the read-only picture of the server — sites, pools, bindings, and the port registry |

## Registering a page

Two steps, and the shell tells you when you have done only one:

1. Export the class from [`__init__.py`](__init__.py).
2. Give its `PageSpec` in [`../main_window.py`](../main_window.py) a `target` of
   `"quayside.ui.pages:YourPage"`.

Nothing in the shell imports a page at module scope. `load_page` resolves the string at
construction time and falls back to a placeholder that names what it looked for, so a half-written
page costs one stage rather than the whole window.

The constructor contract is `Page(controller: AppController)`. `construct_page` passes the
controller by keyword when the parameter is named `controller`, which leaves any further
parameters free to be optional — which is how a test injects a stage controller built against a
temporary file instead of the developer's own configuration.

## The connections page

```
┌───────────────┬──────────────────────────────────────────────────┐
│ Saved targets │  notice line                                     │
│               ├──────────────────────────────────────────────────┤
│  web-01       │  Display name / Host / Username / Transport      │
│  web-02       │  SSH port / WinRM port / SSH key file            │
│  staging      │  Credential   [Store password...] [Forget]       │
│               │  [ ] Trust an unknown host key for this attempt  │
│               ├──────────────────────────────────────────────────┤
│               │  [Test connection] [Save] [Disconnect] [Console] │
│               ├──────────────────────────────────────────────────┤
│ [New][Remove] │  Connection test — five verdicts                 │
└───────────────┴──────────────────────────────────────────────────┘
```

**"Test connection" is how the session connects.** There is no separate Connect button, and the
absence is deliberate: a probe that opened its own channel would either authenticate a second time
as possibly a different identity, or duplicate the seam in `AppController.open_transport` that
chooses between a real channel and the modelled estate. One action, one channel, and a report
describing the channel the session is now holding.

**The five verdicts are the point of the page.** On a server hosting nine other businesses, "it
connected" is not the question:

| Verdict | Why it is on the list |
| --- | --- |
| Reachable | Distinguishes a network problem from a credential one; carries every channel that was tried |
| Authenticated | A rejected key names the `administrators_authorized_keys` ACL, because sshd ignoring that file is byte-for-byte a wrong-key rejection from the client side |
| Administrator rights | Without elevation the collector reports a server with no sites and no ports in use, and every conflict check passes |
| Windows PowerShell 5.1 | Under PowerShell 7 the IIS modules return deserialized objects with a broken `IIS:` drive — no error, just quietly wrong site data |
| tar.exe present | Releases are extracted with `tar.exe`; without it a deploy fails at the last step |

A capability question the far end could not answer becomes a **warning carrying the reason**, not
an exception. The connection has already been established by then, and discarding that finding
because a follow-up went unanswered would tell the operator less than they already knew. Against
the modelled estate that is what the last three rows show: the simulator models IIS, HTTP.sys and
the filesystem, not the interpreter, and it says so rather than inventing an answer.

## Secrets, on this page

- A password or key passphrase is collected in a masked field and handed straight to
  `ConnectionController.store_password`, which writes it to Windows Credential Manager. It is
  never put in a widget's text, a log line, or the profile file.
- An SSH key is chosen **by path**. The file is not read here. It cannot go into the credential
  store — the blob cap is near 1280 characters — and reading one into the interface would be the
  first step towards putting it somewhere it must not be.
- One secret per profile. A profile that names a key file gets its stored secret as the key
  passphrase, and one that does not gets it as the password. Two entries per server invites the
  one that is filled in but unused.
- "Trust an unknown host key" is per attempt and is never written to the profile. Persisted, it
  would silently apply to the connection where the host key changed because something else
  answered on that address.

## Testing a page

Marked `@pytest.mark.gui`, run offscreen. Assert on state and signals — a widget's text, a list's
rows, a controller's counter — never on focus or window activation, which behave differently with
no window manager.

Inject the stage controller. A page that builds its own would read the developer's real
`profiles.json` and their real Credential Manager, and a test that writes to either is a test that
changes the machine it runs on.

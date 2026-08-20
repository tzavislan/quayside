# `ui/pages/setup/` — the guided new-project walkthrough

Eight steps that **teach a concept, then ask the question that concept was needed for**.

The [deploy wizard](../deploy/README.md) next door assumes you already know what a host header is,
what an application pool does, and why a deploy root matters. This flow assumes you do not. It is
the screen a first-time operator meets, and somebody who finishes it should understand how IIS
hosting actually works — because the gate confirmations later in the pipeline are only meaningful
to an operator who knows what they are confirming. An operator who typed a site name without
knowing what an application pool is reads a gate as an obstacle, and learns to click through it.

TAGS: gui, pyside6, package-map, readme, project, deployment, navigation, ux, workflow
LINKS:
- [page.py](page.py) — `SetupPage`, the stepper, the stack, and the footer that guards the way on
- [steps.py](steps.py) — every sentence this flow shows, and the four steps that can refuse
- [servers.py](servers.py) — step two's targets, the editor that adds one, and the connection test
- [../../widgets/explainer.py](../../widgets/explainer.py) — the teach-then-ask panel each step is drawn in
- [../welcome_page.py](../welcome_page.py) — the launch screen this flow is entered from
- [../../main_window.py](../../main_window.py) — `SETUP_SPEC`, which resolves this package by name
- [../../../controllers/project_controller.py](../../../controllers/project_controller.py) — saves the profile and opens it
- [../../../core/models/project_profile.py](../../../core/models/project_profile.py) — `DeploymentProfile`, what step eight writes
- [../README.md](../README.md) — the page contract this flow is registered under
- [../../../../../tests/gui/test_setup_page.py](../../../../../tests/gui/test_setup_page.py) — how these are tested headless

---

## What lives here

| File | Purpose |
| --- | --- |
| [`page.py`](page.py) | `SetupPage`: the stepper, the eight-panel stack, the inline checks, and the save |
| [`steps.py`](steps.py) | The script — every heading, explanation, consequence, field and refusal |
| [`servers.py`](servers.py) | `ServerStep`: the saved targets behind step two, the editor that creates one in place, and the connection probe |

The split is the point. `page.py` knows how to *run* the flow and nothing about what it says;
`steps.py` is the copy, in reading order, next to the field each sentence exists to explain. That
is what makes the words reviewable by somebody who is not reading Qt.

Everything derived from the collected answers lives on the `steps.py` side of that line too —
`blocking_problem` and `first_problem` (the refusals), `review_rows` (the summary), and
`bindings_for` (the bindings the answers describe). They are pure functions over a `str -> str`
map, so all of them are testable without constructing a widget, and the review cannot describe
a binding other than the one that will be created.

## The eight steps

| # | Key | Teaches | Asks for | Can refuse |
| --- | --- | --- | --- | --- |
| 1 | `premise` | We are a guest on somebody's running business; inventory → preflight → plan → approve → apply → journal | nothing | no |
| 2 | `server` | SSH vs WinRM, and that the account's rights decide what the inventory can even see | a server profile, chosen or created here | yes |
| 3 | `project` | `output: "standalone"`, and that a default build exits zero and ships nothing usable | the local project folder | yes |
| 4 | `names` | The ownership registry: these names are how the tool recognises its own work | site name, application pool | yes |
| 5 | `root` | Releases, the `current` junction, and that rollback is a repoint rather than a restore | the deploy root on the server | yes |
| 6 | `bindings` | Host headers on a shared port, and the non-SNI 443 binding that seizes TLS for the box | host header, ports, HTTPS, certificate | yes |
| 7 | `dns` | The A record, which is the one fact that is not on the server | nothing | no |
| 8 | `review` | What is written down, and that the environment and the password deliberately are not | a project name | yes |

## The three rules the flow is built on

**Back always works, and preserves everything.** All eight panels are built once into a
`QStackedWidget`, so retreating is a change of index; the answers are mirrored into one string map
that the review table and the profile are both built from. `retreat()` is never validated — an
operator who has read step six and wants to change the site name must be able to go and change it.
A flow that lost an answer on the way back would teach people to hurry, which is the opposite of
the point.

**A refusal is a sentence, and it names what to do.** `steps.blocking_problem(key, values)` returns
the words shown beside a Next button that will not move, and every one of them describes the
mistake rather than the rule: *"the deploy root is a path on the server, not on this machine"*, not
*"deploy_root must be absolute"*. Only four steps can refuse, and they refuse on inputs that cannot
mean anything — an empty site name, a folder that is not there, a port that is not a number.

**A warning is not a refusal.** A project missing standalone output, a site name already taken on
the far side, a host name with no A record: all warnings. Every one of them is fixed somewhere this
screen cannot reach — in the operator's own repository, on a stranger's server, in somebody's DNS
zone — and a flow that refuses to finish until one of those changes is a flow nobody completes.

```
        blocking_problem() == ""            blocking_problem() != ""
Next    ────────────────────────►  moves    ──────────────────────►  stays put,
                                                                     hint says why
```

## Why step two has a module of its own

It is the only one of the eight that **writes anything before the flow finishes**. It saves a
server profile, and it puts a password into Windows Credential Manager, and it owns the lifetime of
a dialog. None of that is navigation, copy or a form, which is all the rest of `page.py` is.

The step used to require a profile that already existed and, when none did, name the Connections
page as the place to make one. On a genuine first run that list is empty by definition, so the
second screen of the primary entry path was a dead end for every new operator. It now offers
`Add server...`, which opens the same [`ServerForm`](../../widgets/server_form.py) the Connections
page lays out — one definition of a server profile, in one place.

The constraint that justified the detour survives it intact. The password goes through
`ConnectionController.store_password` into Credential Manager; the profile file keeps a lookup key
and the project file keeps a server id. Neither ever holds the secret. `ServerFormDialog.save`
validates the secret *before* it writes the profile, so a refused password leaves no half-made
target behind.

`ServerStep` holds no widgets beyond that dialog. It is handed the step's combo box and three
callbacks — `report`, `note` and `select` — because a helper that reached back into `SetupPage`
for them would be a circular dependency wearing a different name.

## The inline checks are offers

Four steps carry a button that reads something and reports in place: the connection test, the
project inspection, the read-only look at the server's existing site and pool names, and the DNS
lookup. **All four are optional and none of them gates the flow.** Skipping every one of them still
produces a valid project; the collision the name check would have found is found again by preflight,
which is the layer whose job that is.

Each check is submitted through `AppController.submit` or its stage controller. No page here opens a
transport, touches `QThreadPool`, or decides what a result means — that judgement is
`ConnectionController`, `InventoryController`, `DnsController` and `deploy_controller.detect`, and it
arrives here as an object to render.

## What step eight writes

`build_profile()` composes a [`DeploymentProfile`](../../../core/models/project_profile.py) and
`ProjectController.save_project` writes it under `%LOCALAPPDATA%\quayside\projects\`. Validation is
the model's — an empty name, a path that is not one, an HTTPS binding not scoped to a host all raise
out of `DeploymentProfile` and `BindingRequest` rather than being checked a second time here, where
the two copies could disagree.

Two things are deliberately **not** written. The connection secret stays in Windows Credential
Manager, referenced through `server_profile_id`. Environment variables are not part of a profile at
all: they are the other place a secret reliably turns up — a database URL, a signing key — and this
file is cleartext in the operator's own profile directory. They are collected per deployment run
instead.

## Adding or changing a step

1. Add a `SetupStep` to `SETUP_STEPS` in [`steps.py`](steps.py), in the position it is walked.
2. If it can refuse, add a checker to `_CHECKERS` keyed by the step's `key`.
3. If it offers an inline check, give it an `action` name and add that name to the map in
   `SetupPage.run_action`. A step that needs a second offer beside that one sets `extra_action` and
   `extra_action_label`; step two uses it for `Add server...`.

Nothing in `page.py` is keyed to a step count, so a ninth step needs no change to the stepper, the
stack, or the footer. The one place order matters is `STEP_KEYS`, which is derived from
`SETUP_STEPS`, so the two cannot fall out of step.

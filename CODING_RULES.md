# Coding Rules

These rules are **enforced by tests**, not by review. `tests/meta/` fails the build when a
rule is broken, so a violation is a red CI run rather than a comment on a pull request.

TAGS: conventions, documentation, enforcement, project-standards
LINKS:
- [tests/meta/](tests/meta/) — the tests that enforce every rule on this page
- [docs/tags.md](docs/tags.md) — the controlled tag vocabulary used in rule 2
- [docs/codemap.md](docs/codemap.md) — the module index these conventions keep navigable
- [docs/architecture.md](docs/architecture.md) — the layering rule in rule 4

---

## 1. No code file over 600 lines

Comments, docstrings, and blank lines do not count. Only executable source lines count.

When a module approaches the limit, split it by responsibility into a package directory —
never by arbitrary line count. `core/planner/steps/` and `core/safety/checks/` are
directories for exactly this reason.

**Generated files are exempt**, because nobody reads or edits them. The exemption is narrow and
checkable rather than a blanket opt-out:

- The file must carry the token `GENERATED FILE` near the top and name the tool under `tools/`
  that produces it, or `test_generated_files_declare_a_generator` fails.
- The generator's *sources* are held to the budget individually. That is the entire
  justification — if the parts could grow without limit, splitting would have bought nothing.
- A test must regenerate the artifact and fail when the committed copy drifts, so the file under
  review is always the file that runs.

`scripts/inventory.ps1` is the only current instance: it is assembled from `scripts/collect/*.ps1`
by `tools/bundle_inventory.py`, because an operator has to copy one file onto a server while no
hand-maintained file may exceed the budget.

Enforced by `tests/meta/test_file_length.py` and `tests/meta/test_inventory_bundle.py`.

## 2. Every file opens with a header block

Every `.py`, `.ps1`, and `.ts`/`.tsx` file begins with a description, tags, and links to
related files. The three parts are mandatory; `LINKS` may be an empty list only for files
with genuinely no relatives (rare — say so explicitly with `LINKS: none`).

```python
"""
One-line summary of what this module is for, in plain language.

Optional second paragraph for context a reader needs but cannot infer from the code —
constraints, protocol requirements, or why an obvious simpler approach does not work.

TAGS: transport, remoting, powershell, abstract-base-class
LINKS:
- src/quayside/core/transport/encoded.py — builds the -EncodedCommand payload
- src/quayside/core/transport/ssh_paramiko.py — the primary implementation
- docs/server-prep.md — server-side prerequisites this contract assumes
"""
```

PowerShell files use the same three parts in a `<#  #>` comment block. TypeScript files use
a `/** */` block.

**Tags** are lowercase, hyphenated, comma-separated keywords describing the file's domain and
role. They make the repository searchable by concept rather than by filename, which matters most
when you are looking for code whose name you do not already know. Reuse an existing tag where one
fits — check `docs/tags.md` for the vocabulary before inventing a new one, and add any new tag to
that file in the same commit that introduces it.

**Links** are repo-relative paths. Each one carries a short note explaining *why* the file
is related, because a bare path tells the next reader nothing.

Enforced by `tests/meta/test_header_blocks.py`.

## 3. Every function and major method carries a docstring

Public functions, public methods, and any private helper longer than ten lines need a
docstring with a description and tags. `LINKS` is optional at function level and should
appear only when a specific other file is genuinely needed to understand this function.

```python
def build_plan(spec: DeploymentSpec, snap: InventorySnapshot) -> DeploymentPlan:
    """
    Turn a deployment request plus a server snapshot into an ordered, reversible plan.

    Every step the returned plan contains has an execute, a rollback, and a verify action;
    the executor relies on that invariant when it unwinds a failed apply.

    TAGS: planning, deployment, safety
    LINKS:
    - src/quayside/core/planner/steps/base.py — the Step contract this guarantees
    """
```

Dunder methods, trivial property getters, and one-line delegating wrappers are exempt.

Enforced by `tests/meta/test_docstrings.py`.

## 4. Layering: `core/` never imports Qt

The dependency direction is strictly `ui → controllers → core`. Nothing in
`src/quayside/core/` may import `PySide6`, and nothing in `core/` may import from
`controllers/` or `ui/`. Core reports progress through injected callbacks
(`Callable[[str], None]`), and controllers adapt those callbacks into Qt signals.

This keeps the entire deployment engine unit-testable without a GUI, and leaves the door
open for a CLI that reuses core untouched.

Enforced by `tests/meta/test_layering.py`.

## 5. Every folder contains a README.md

Every directory that holds code or content — including test directories and resource
directories — contains a `README.md` explaining what lives there, what each file is for,
and how the pieces relate. A folder README is a map, not a changelog.

Enforced by `tests/meta/test_folder_readmes.py`.

## 6. Safety rules for remote operations

These are correctness requirements, not style preferences. Each one exists because
violating it can break the user's production sites.

- **Never** emit `iisreset`, `Restart-Service W3SVC`, or `Stop-Service WAS`.
- **Never** operate on an IIS site or application pool that the ownership registry does not
  list as tool-owned.
- **Never** write `applicationHost.config` directly; go through `appcmd` or the IIS modules
  so schema validation and config history stay intact.
- **Never** create a non-SNI binding on port 443, and never touch the `0.0.0.0:443` HTTP.sys
  certificate binding.
- **Never** invoke `nvm use` — it swaps the global Node symlink for every service on the box.
- **Never** hardcode a bare `node.exe`; always pin an absolute interpreter path.
- Every mutating step must define `rollback()` and `verify()` alongside `execute()`.

The first six are enforced mechanically by `core/safety/banned.py`, which lints every
command before it is sent, and by `tests/unit/test_banned.py`. The last is enforced by
`tests/meta/test_step_contract.py`.

## 7. Read-only means read-only

`scripts/inventory.ps1` runs against live production servers. It may only call cmdlets that
read. No `Set-`, `New-`, `Remove-`, `Start-`, `Stop-`, `Restart-`, `Add-`, or `Install-`
verbs; no `appcmd add|set|delete`; no `netsh http add|delete|update`.

Enforced by `tests/meta/test_inventory_readonly.py`, which scans the script for mutating
verbs.

## 8. Root README

The repository root carries a `README.md` aimed at someone who has never seen the project:
what it does, why the safety model matters, screenshots, and a quickstart.

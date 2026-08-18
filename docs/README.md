# docs/

The project's reference documentation. Everything here explains a decision or a constraint that
the code cannot state for itself.

TAGS: documentation, navigation, project-standards
LINKS:
- [../README.md](../README.md) — the project introduction; these documents are its depth
- [../CODING_RULES.md](../CODING_RULES.md) — the binding conventions the whole repo is written to
- [codemap.md](codemap.md) — the per-module index, generated from the tree

---

## What lives here

| File | What it is for |
|---|---|
| [architecture.md](architecture.md) | The three layers and the one-way dependency rule; the module map; the data flow from inventory script to journal; the transport abstraction and why it has three implementations; the threading model and why it is `QThreadPool` rather than asyncio. Read this before writing code anywhere in `src/`. |
| [safety-model.md](safety-model.md) | The centrepiece. Threat model, the plan → approve → apply pipeline, all 18 preflight checks with their PASS/WARN/FAIL semantics, the banned-operation lint and the rationale for each ban, the ownership registry, gates and typed confirmation, the journal and rollback strategy, and an explicit list of what the tool will never do. |
| [server-prep.md](server-prep.md) | Operator runbook: what a Windows Server box needs before quayside can reach it. OpenSSH Server, the `administrators_authorized_keys` ACL that sshd enforces silently, the optional `DefaultShell` value, WinRM over HTTPS as the alternative transport, why CredSSP is refused, elevation requirements, and how to run `inventory.ps1` by hand. |
| [hosting-httpplatform.md](hosting-httpplatform.md) | Why HttpPlatformHandler instead of ARR or iisnode, the fully annotated generated `web.config`, the Next.js standalone build requirements, the on-server release layout, the known limitations, and the gated one-time module install. |
| [tags.md](tags.md) | The controlled `TAGS:` vocabulary, grouped by domain, with the rule for adding to it. Consult before inventing a tag. |
| [codemap.md](codemap.md) | One row per module: path, purpose, tags, and the files it relates to. Generated from the tree and verified by `tests/meta/test_codemap.py`, so it cannot drift. The fastest way to locate code by concept. |

## How they relate

```
README.md ──────────► the pitch: what and why, for someone who has never seen this
    │
    ├─► safety-model.md ──────► the claim the project rests on, in full
    │        ▲
    │        │ verifies the prerequisites set up by
    │        │
    ├─► server-prep.md ───────► get a real server ready
    │
    ├─► hosting-httpplatform.md ─► what the deploy actually produces on that server
    │
    └─► architecture.md ──────► how the code is arranged to make the above true
             │
             ├─► codemap.md ──► the per-module index, for finding a specific file
             │
             └─► tags.md ──► the vocabulary every file's header draws from
```

A useful reading order depends on why you are here:

- **Evaluating the project:** root `README.md`, then `safety-model.md`.
- **About to write code in this repo:** `CODING_RULES.md`, `architecture.md`, `codemap.md`,
  `tags.md`.
- **About to deploy something for real:** `server-prep.md`, then `hosting-httpplatform.md`.
- **Debugging a live site:** `hosting-httpplatform.md` §9.

## What is not here

Three documents stay at the repository root because tooling and readers expect them in that
location: [README.md](../README.md) (rendered by the forge as the project front page),
[CODING_RULES.md](../CODING_RULES.md) (referenced by `tests/meta/`), and
[NOTICE.md](../NOTICE.md) (third-party licensing, conventionally alongside `LICENSE`).

Per-directory `README.md` files under `src/` and `tests/` are maps of their own folders, not
reference documentation. `docs/` is for material that spans modules.

## Pending

`docs/images/` does not exist yet. Screenshots are produced headless by the GUI test suite via
`qtbot.screenshot()` into `tests/_artifacts/<ticket-id>/`, which is git-ignored; the reviewed subset
gets promoted into `docs/images/` and linked from the root README's Screenshots section.
Until that promotion happens, the screenshot section of the root README is explicitly marked as
unverified — do not treat its filenames as evidence that the UI exists in that form.

## Conventions for documents in this folder

Every file here opens with a title, a one-paragraph statement of what it covers, an `TAGS:`
line, and a `LINKS:` list whose entries each say *why* the target is related. That is the same
header contract `CODING_RULES.md` rule 2 imposes on source files, and it applies here for the same
reason: the next reader arrives by search, not by browsing.

Write for someone competent who lacks context, not for someone who needs convincing. State the
constraint, then the consequence, then the mitigation. When a decision was made because an obvious
alternative fails, say what the alternative was and how it fails — that is the part nobody can
reconstruct later.

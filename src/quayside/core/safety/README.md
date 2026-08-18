# `core/safety/` — the refusal layer

The part of the engine whose job is to say no.

Everything else in `core/` is trying to accomplish a deployment. This package exists to stop one,
and it is deliberately the least clever code in the repository: rules as data, matched against
command text, with no configuration surface and no way to opt out.

TAGS: safety, banned-operation, ownership-registry, preflight, veto, package-map
LINKS:
- [banned.py](banned.py) — the command lint every mutation passes through
- [../../../../docs/safety-model.md](../../../../docs/safety-model.md) — the threat model and the rationale for each rule
- [../errors.py](../errors.py) — `BannedOperationError` and `OwnershipError`
- [../models/checks.py](../models/checks.py) — `CheckResult`, the verdict type preflight returns
- [../../../../CODING_RULES.md](../../../../CODING_RULES.md) — rule 4, the layering this package sits inside

---

## What lives here

| File | Purpose |
| --- | --- |
| [`banned.py`](banned.py) | Inspects every command string before it reaches a transport. Refuses `iisreset`, machine-wide service control, direct `applicationHost.config` writes, non-SNI 443 bindings, `nvm use`, bare `node`, unsupervised config restores, and any mutation aimed at an IIS object this tool did not create |
| [`ownership.py`](ownership.py) | The registry of what this tool created, and therefore what it may touch. Answers the ownership question `banned.py` asks, stores the record on the server so it outlives the operator, and reports drift without correcting it |
| [`gates.py`](gates.py) | The consequential-but-legitimate actions, and the typed confirmation each requires |

## Three answers, not one

The package draws a deliberate three-way distinction, and conflating any two of them weakens all
three:

| Answer | Mechanism | Example |
| --- | --- | --- |
| **Never** | `banned.py` raises; no confirmation unlocks it | `iisreset` |
| **Not without someone typing an exact phrase** | `gates.py` | Installing the IIS module, which restarts every site |
| **A verdict, not a refusal** | `CheckResult` with `FAIL` | A port conflict |

A gate that could be satisfied by a checkbox would collapse into the third row; a banned operation
with a `force` flag would collapse into the second.

## The distinction that governs this package

A preflight check that finds a port conflict **has not failed**. It succeeded, and it returned
`FAIL` — a verdict, through `CheckResult`. Exceptions from this package mean something different:
the operation is refused outright, and no amount of user confirmation changes that.

Conflating the two is how a safety check ends up silently swallowed inside an `except` block, so
the types are deliberately different and cannot be mistaken for each other.

## Why the lint has no escape hatch

`lint_command` takes a command, an ownership view, and a token that unlocks exactly one rule. It
has no `force`, no `allow`, no `skip`. A test asserts that — by inspecting the signature — because
the pressure to add one arrives eventually and always sounds reasonable at the time.

Each banned operation affects sites this tool did not create, on a machine where the people who
own those sites are not in the room. An escape hatch converts a guarantee into a default, and
defaults get used at 2am by someone who is not thinking about whose site is on port 443.

The one exception proves the rule: a server-wide configuration restore is refused by default but
permitted when the caller passes `SUPERVISED_RESTORE_TOKEN`. It is a real operation an attending
operator may legitimately choose, the token unlocks nothing else, and passing it is greppable in
whatever code made that decision.

## What the lint is and is not for

It reads command *text*, so someone determined to defeat it can. That is not the threat being
modelled. The threat is a plausible-looking step, written months from now by someone who never
read `docs/safety-model.md`, that quietly takes down a stranger's website.

Which is why the lint runs in the executor rather than inside each step. A step cannot forget to
call it, because it does not call it — the executor lints what the step produced.

## Still to come

`ownership.py` (the registry backing the `OwnershipView` protocol), `gates.py` (typed
confirmation), and `checks/` (the eighteen preflight checks, one module per group) are described
in [docs/safety-model.md](../../../../docs/safety-model.md) sections 3, 5 and 6 and are not yet
written. `banned.py` depends on none of them: it consumes ownership through a `Protocol`, so it
was buildable and testable first — which is the right order for the file that has to be correct.

# `core/executor/` — the only part of quayside that changes a server

Everything before this package describes, inspects, or refuses. This is where a deployment
actually happens, and it is built around the assumption that the machine belongs to someone else's
running business.

TAGS: execution, apply, rollback, journal, write-ahead, health, enforcement, package-map
LINKS:
- [engine.py](engine.py) — `PlanExecutor`, and the `LintingTransport` every command passes through
- [journal.py](journal.py) — the append-only, write-ahead record of every mutation
- [health.py](health.py) — the loopback probe that asks the site for a page before declaring success
- [../planner/README.md](../planner/README.md) — the planning half, which produces what this consumes
- [../safety/banned.py](../safety/banned.py) — the lint this package is the enforcement point for
- [../../../../docs/safety-model.md](../../../../docs/safety-model.md) — sections 4 and 7, the bans and the journal
- [../../../../tests/integration/test_apply_and_rollback.py](../../../../tests/integration/test_apply_and_rollback.py) — the failure sweep that proves the unwind

---

## What lives here

| File | Purpose |
| --- | --- |
| [`engine.py`](engine.py) | `PlanExecutor.apply(plan, ledger)` — walk the plan, journal first, lint at dispatch, unwind on failure. `LintingTransport` is the wrapper that makes the lint unskippable |
| [`journal.py`](journal.py) | `Journal` and `JournalRecord`: seven record kinds, one JSONL file per release, flushed and synced before the call returns |
| [`health.py`](health.py) | `LoopbackHealthCheck`: one `curl.exe --resolve` request to `127.0.0.1` carrying the site's host header, and the verdict it produces |

## The order of operations, which is the whole design

```
plan.is_intact?                  a plan edited after approval is not the approved plan
every step implemented?          a plan naming a step nothing can run is refused
every gate confirmed?            checked before the first command, not on the way past
    │
    ├─ plan_started              the run opens
    ├─ gate_confirmed × n        the typed evidence, verbatim
    │
    └─ for each step:
         step_started            FLUSHED TO DISK before execute() is called
         execute()               every command linted at the moment of dispatch
         verify()                the server is asked whether it agrees
         step_finished
         │
         └─ on failure: stop here
    │
    ├─ health check              optional: does the site actually answer?
    ├─ rollback_started
    ├─ rollback_step × n         reverse order, and a failure does not stop the unwind
    └─ apply_finished            its presence is what marks the journal complete
```

Three of those positions carry the guarantees.

**The lint is applied by the transport, not by the step.** `LintingTransport` sits between every
step and the real channel. A step cannot forget to lint, cannot be edited into skipping it, and
has no flag that suppresses it, because it is not the step that calls it. `put_file` is linted too
— through a synthetic `Copy-Item` statement — so a payload written over `applicationHost.config`
is not the one mutation on the channel that nothing inspected. A `BannedOperationError` aborts the
apply and there is deliberately no override.

**Gates are checked before anything is dispatched, and again immediately before the step that
needs one.** `ConfirmationLedger` is immutable and the executor is handed a finished one, so a
gate cannot be satisfied mid-apply. A surprise prompt halfway through is exactly the moment people
click through to make it stop.

**The journal is written first.** `step_started` reaches disk — flushed and `fsync`ed — before
`execute()` is called. A process killed between the two leaves evidence of an attempt, which every
step's `rollback()` handles by probing before it undoes anything. The reverse ordering produces the
genuinely bad case: a change on a stranger's server that nothing on disk knows about.

## What the executor refuses to do

| Refusal | Why |
| --- | --- |
| Run a plan whose content hash no longer matches its steps | The operator approved what they read; a rebuilt plan is a different deployment |
| Run a plan naming a step no implementation was supplied for | The alternative is silently skipping part of what was approved |
| Reach a gated step with an unconfirmed gate | The confirmation is the safety measure; running without it removes it |
| Carry a banned command, under any flag | An escape hatch converts a guarantee into a default |
| Trust a zero exit code | `verify()` is asked after every step; a command that was accepted and a server in the intended state are different claims |

## Unwinding

On failure the executor stops where it is and rolls back every step it *entered*, most recent
first — including the one that just failed, because a step that started may have mutated before it
reported. Steps whose undo succeeds are marked `ROLLED_BACK` in the result; steps whose undo is
legitimately nothing (the configuration backup, the module registration, a recycle) stay
`SUCCEEDED`, which is honest: they are still applied.

**A rollback that fails does not stop the unwind.** Abandoning the remaining steps leaves strictly
more of this deployment on the server, not less. The failures are collected and the run is reported
as `partially_rolled_back`, with the ordered list of what needs finishing by hand carried on
`ApplyResult.aborted_reason`.

`rollback_on_failure=False` leaves everything in place and hands the caller `unwind(reason)` to
call later — an operator watching a failure often wants to look at the box before anything moves.

## Reading a journal cold

The file is written for a process that has none of this one's context: the one an operator starts
after the machine rebooted mid-deploy. Records carry the step id, its ordinal and the literal
commands it was about to run, not references to objects that no longer exist.

```python
from quayside.core.executor import is_unfinished, read_journal, steps_to_unwind

records = read_journal(path)
if is_unfinished(records):
    outstanding = steps_to_unwind(records)   # reverse order, already-undone steps dropped
```

The unwind is *offered*, never performed automatically. The server may have been repaired by hand
in the meantime, and an automatic unwind would undo the repair.

A malformed line in the middle of a file raises; a malformed final line is dropped, because that is
what a process killed mid-write leaves behind and surviving it is the reason for the discipline.

## The health check, and why it is `curl.exe`

The probe goes to `127.0.0.1` carrying the site's own host header, because IIS routes by host
header: that request reaches this site and no other, with no DNS anywhere and nothing written to
the machine's `hosts` file.

Windows PowerShell 5.1 — the only interpreter this tool uses remotely — refuses to set `Host`
through `Invoke-WebRequest -Headers`, since `Host` is a restricted header on the underlying
`HttpWebRequest`. `curl.exe --resolve host:port:127.0.0.1` does the same job in one command and
sends the correct SNI name on an HTTPS probe as well. It is invoked by absolute path from
`System32`, which is also what keeps PowerShell's `curl` alias for `Invoke-WebRequest` out of the
way.

The verdict distinguishes the two failures that need opposite responses:

| Result | Verdict | What it means |
| --- | --- | --- |
| below 400 | `HEALTHY` | The application answered |
| 400–499, or 5xx other than the gateway family | `DEGRADED` | The application is running and answering badly — there is a process to look at |
| 502, 503, 504 | `DOWN` | HttpPlatformHandler could not start or reach the Node process: a wrong interpreter path, a `server.js` that throws, a port taken |
| nothing answered | `DOWN` | Not up |
| the probe could not be issued | `UNKNOWN` | The channel failed. The site may be fine; what broke was the ability to ask |

## Testing this

`tests/integration/test_apply_and_rollback.py` is the important one. It injects a failure at every
step index of a full deployment onto the nine-site `crowded` estate in turn, and for each one
asserts that the apply stopped there, that every earlier step was undone in reverse, that the
modelled server came back to its exact prior shape, and that the journal recorded the attempt
before the mutation. It runs against `core/simulator/`, which is a model rather than a mock — the
junction really moves and the site really disappears, so a rollback that undid nothing cannot pass.

# `core/planner/` — turning a request into an ordered, reversible plan

A deployment is not a script. It is a list of described actions that a human approves before any
of them runs, and every one of them knows how to undo itself.

TAGS: planning, plan, step, ordering, rollback, package-map
LINKS:
- [steps/README.md](steps/README.md) — the step families and the order they run in
- [../models/plan.py](../models/plan.py) — `DeploymentPlan` and `PlanStep`, the inert descriptions
- [../executor/README.md](../executor/README.md) — the half of the split that actually runs a plan
- [../safety/banned.py](../safety/banned.py) — the lint every command produced here has to survive
- [../../../../docs/architecture.md](../../../../docs/architecture.md) — where planning sits in the engine
- [../../../../CODING_RULES.md](../../../../CODING_RULES.md) — the plan/apply separation this package is the planning half of

---

## What lives here

| Path | Purpose |
| --- | --- |
| [`steps/`](steps) | The executable actions. One class per action, each with `execute`, `rollback` and `verify` |

Modules that build a plan out of those steps land beside `steps/` as they are written. The package
`__init__` declares their public names up front and resolves them lazily, so a name asked for
before its module exists raises an `AttributeError` naming the module that owes it rather than an
import traceback.

## The rule that shapes this package

**Planning performs no I/O.** The planner takes a request and a snapshot of the server and returns
a plan. It has no transport handle, and if a plan needs a fact about the server that the snapshot
does not carry, the answer is a new preflight check or a new field on the snapshot — never a call
from inside the planner.

That rule is carried by the type system rather than by discipline. `StepContext.transport` is
optional, so a context built for planning is literally a context with no channel, and
`ctx.channel` raises `PlanError` explaining the rule. A step that tried to ask the server a
question while describing itself fails loudly at the point of the mistake.

## Description and behaviour are two different objects

`core/models/plan.py` holds `PlanStep`: an id, a title, a risk level, a gate, and the literal
command text. It has no behaviour and imports no transport, which is what lets a plan be
serialised, hashed, stored, and rendered in a UI that could not perform a deployment if it wanted
to.

This package holds the counterpart — a `Step` — paired to that description by id. `Step.as_plan_step(ctx)`
is the bridge, and it is the only place the two are joined.

The split has a practical consequence worth stating: the content hash that pins an approved plan
is computed over the descriptions, including their command previews. Change what a step *runs*
without changing what it *says*, and the hash stays the same while the deployment does not. So a
step's `commands_preview` is not documentation of the commands — it is the same strings the step
issues, built by the same code.

## Every step answers three questions

```
execute(ctx)  -> did the thing
rollback(ctx) -> undid the thing, or states why there is nothing to undo
verify(ctx)   -> is the server in the state this step claims?
```

All three return a `StepResult` rather than raising. A step that found nothing to do returns
`SKIPPED` with the reason, and a step whose undo is genuinely nothing returns `SKIPPED` saying so
— **never** an unimplemented method. "Nothing to undo" has to be a decision somebody made during
review, not a gap discovered at two in the morning by whoever is holding the failed deploy.

`verify` is asked in both directions. It runs after an execute to confirm the change landed, and
after a rollback to confirm the change is gone, so it answers what the server currently looks like
rather than assuming which way the caller came.

## Risk, gates, and what the operator is agreeing to

Each step declares a `RiskLevel`. `SITE_LOCAL` means the worst case is this deployment's own site;
`SERVER_GLOBAL` means the blast radius reaches sites nobody in the room is deploying. Only two
steps in the whole package are the second kind: installing the HttpPlatformHandler module, which
recycles every application pool on the machine, and recycling an application pool that is shared
with another site.

A step that is `SERVER_GLOBAL` carries a `GateId`, and the gate's own wording — in
`core/models/plan.py` — names the specific thing that breaks. That is what makes the confirmation
meaningful rather than a reflex click.

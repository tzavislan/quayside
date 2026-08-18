# `core/safety/checks/` — the eighteen preflight checks

The gate between "the operator asked for a deployment" and "a plan exists". A single **FAIL**
anywhere here ends the pipeline and no plan is produced.

TAGS: safety, preflight, safety-check, severity, package-map
LINKS:
- [base.py](base.py) — the contract every check implements, and the context they may read
- [../../../../../docs/safety-model.md](../../../../../docs/safety-model.md) — section 3, the full table with WARN and FAIL conditions
- [../../models/checks.py](../../models/checks.py) — `CheckResult`, `Severity`, `PreflightReport`
- [../banned.py](../banned.py) — the harder answer: operations no check verdict can authorise

---

## What lives here

| Module | Checks |
| --- | --- |
| [`base.py`](base.py) | The contract: `CheckContext`, the `PreflightCheck` protocol, and the `passed` / `warn` / `fail` constructors |
| [`environment.py`](environment.py) | `elevation`, `ps-edition`, `iis-present`, `transport-health`, `tar-present` |
| [`capability.py`](capability.py) | `module-httpplatform`, `node-runtime` |
| [`collision.py`](collision.py) | `site-name-collision`, `binding-uniqueness`, `port-conflict-union`, `sni-only`, `cert-available`, `physical-path-overlap` |
| [`currency.py`](currency.py) | `disk-space`, `arr-dormant-rules`, `standalone-build`, `snapshot-freshness`, `ownership-drift` |
| [`dns.py`](dns.py) | `dns-resolves` — deliberately beside the eighteen rather than among them; see below |
| [`registry.py`](registry.py) | The ordered suite and `run_preflight` |

All eighteen are implemented. Order is not cosmetic: environment runs first because every later
check reads data that is only meaningful once it passes, and the first FAIL is the one people act
on. Every check runs even after one fails — stopping early would hand the operator one problem at
a time across successive round trips to a production server.

## Why collision is the group that matters

Every other group answers *can we work here*. Collision answers *will we break what is already
running*, and it is the group most likely to FAIL on a real server — which is the point. A
crowded box should be hard to satisfy.

The recurring principle is that **absence of evidence is not evidence of absence**:

- a **stopped site** holds no listener but owns its port, and reclaims it the moment somebody
  starts it
- a **reverse-proxied app's loopback port** appears in no IIS binding at all
- a site whose **name matches** what we wanted is not ours; only the ownership registry decides that
- a **URL ACL reservation** with nothing listening is real but usually debris — reported as WARN,
  because treating years-old leftovers as fatal would block deploys for no safety benefit

`sni-only` deserves singling out. `sslFlags=0` on port 443 claims the machine's shared TLS
endpoint, so every other HTTPS site would be served this deployment's certificate. It is the most
damaging thing a deployment can do to a shared server, and it looks entirely routine in a config
file.

## The two rules that shape every check

**A check returns a verdict; it never raises.** Finding a port conflict is a check *succeeding*.
If a check cannot determine an answer it says so — FAIL where the unknown is dangerous, WARN where
it is merely unfortunate — because an exception escaping into a caller's `except` block turns "I
could not tell" into "nothing was wrong". That is precisely the failure this layer exists to
prevent, so it must not be the failure this layer produces.

**A check is a pure function of its context.** No I/O, no connections, nothing mutated. That is
why the whole suite runs against the simulator, why a plan can be reviewed offline from a cached
snapshot, and why `CheckContext` is a closed set: a check wanting one more fact has to add it
there, which keeps "what does preflight depend on?" answerable by reading one dataclass.

## Why environment runs first

Every later check reads data that is only meaningful once these five pass:

- an **unelevated** session reports a server with no sites, no bindings and no ports in use —
  indistinguishable from an empty machine, and every collision check would pass
- a **PowerShell 7** session returns deserialized objects with a broken `IIS:` drive, and nothing
  raises, so the inventory is quietly wrong rather than absent
- a **PTY-allocated** SSH channel reports exit status 0 for everything, so failures masquerade as
  successes for the entire deploy

In each case the later checks pass — on fiction. That is worse than failing, because it produces
a confident answer that happens to be false.

## The one check that is not one of the eighteen

`dns-resolves` implements the same contract and is registered as `DNS_CHECKS`, not in
`ALL_CHECKS`. It asks whether the hostname in the binding actually points at this server — the one
question preflight cannot answer by reading the machine, because the record that decides it lives
with a registrar.

It **warns and never fails**. Staging a site, verifying it on the server and only then moving the
record is a normal order of operations, and arguably the right one, since the cutover then happens
when the site is known to work. A FAIL would refuse that sequence, and a check that blocks correct
work is a check somebody switches off — which is how an override gets invented. Because it cannot
FAIL it also gates nothing, which is why it sits beside the gating suite rather than in it.

The lookup itself happens in `controllers/dns_controller.py` and arrives here through
`CheckContext.dns_resolution`, exactly as `transport-health` receives its probe. Nothing in this
package imports a resolver.

## Severity is not a dial

There is no override flag, and adding one would be a defect. `FAIL` means no plan; `WARN` means
the operator must see and acknowledge it; `PASS` means proceed. The guarantee that a FAIL stops
the pipeline is only credible while no mechanism exists to soften it.

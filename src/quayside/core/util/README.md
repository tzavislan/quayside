# `core/util/` — keeping secrets out of everything that leaves the engine

The server-side collector already redacts at capture time. This package is the same policy applied
to the three surfaces the collector does not reach: the **log pane**, the **apply journal**, and
any **screenshot** taken of either.

TAGS: security, secrets, redaction, sanitization, allowlist, defense-in-depth, package-map, readme
LINKS:
- [redaction.py](redaction.py) — the only module here
- [../executor/journal.py](../executor/journal.py) — `Journal.append` redacts every record before it reaches disk
- [../credentials/README.md](../credentials/README.md) — `scrub()`, which erases one *known* secret; this erases secret-*shaped* text
- [../../controllers/logbus.py](../../controllers/logbus.py) — redacts every line on its way to the log pane
- [../../../../scripts/collect/10-helpers.ps1](../../../../scripts/collect/10-helpers.ps1) — `Protect-EnvironmentEntry` and `Protect-SensitiveText`, the halves this mirrors
- [../../../../tests/meta/test_no_secrets_in_output.py](../../../../tests/meta/test_no_secrets_in_output.py) — fails the build if either surface stops routing through here

---

## What lives here

| File | Purpose |
| --- | --- |
| [`redaction.py`](redaction.py) | `redact()` for free text, `redact_environment_entry()` for name/value pairs, `redact_structure()` for journal payloads, and `LineRedactor` for a stream that arrives in instalments |

## Why the package exists at all

An early elevated run of the collector against a live host printed a database password, a JWT
signing secret, an API key and an OAuth client secret to the console — and wrote them into a JSON
file whose intended destination was a committed test fixture. `Protect-EnvironmentEntry` and
`Protect-SensitiveText` were the fix, and they closed the inventory path.

They did not close the others. The same server that leaked those four values can put them into:

- **stdout during an apply**, which the log bus buffers and the log pane renders;
- **a step's error message or command preview**, which the journal writes to disk as JSONL and
  keeps for as long as the release is retained;
- **a screenshot** under `tests/_artifacts/`, which is a picture of the log pane and cannot be
  scrubbed after the fact.

So redaction happens at the two chokepoints those three surfaces share: `LogBus.extend`, through
which every line reaches the pane, and `Journal.append`, through which every record reaches disk.
Neither has a bypass parameter, and neither should grow one.

## The policy, and why it is two policies

This is the same split the PowerShell collector makes, deliberately, so the two cannot drift:

| Input shape | Approach | Function |
| --- | --- | --- |
| Has a name and a value | **Allowlist** — keep the value only for a known-harmless name | `redact_environment_entry` |
| Has named keys | **Key match** — drop the value outright when the key reads as a credential | `redact_structure` |
| Free text | **Denylist** — match credential-looking shapes | `redact` |

Denylists lose: guessing which names look secret fails on the first `CONNECTION_STRING` nobody
thought of. An allowlist fails closed, and the cost of a false positive is one field a human reads
off the server themselves. So a denylist is used *only* where there is no structure to allowlist
against — a command line, a line of stdout, an exception message.

Note what the allowlist does **not** contain: anything ending in `_URL`. `DATABASE_URL` carries a
password in its query string, which is the exact case that made the collector's redaction
necessary.

## What `redact()` covers

- `key=value` and `"key": "value"` where the key is one of `password`, `passwd`, `pwd`, `secret`,
  `token`, `api[-_]?key`, `access[-_]?key`, `auth[-_]?token`, `client[-_]?secret`, `credential`,
  `connection[-_]?string` — the collector's `$secretish` list verbatim, plus up to three trailing
  qualifier words so `SECRET_KEY` and `clientSecretValue` are covered too
- `--password x`, `--password=x`, `-Token x` — switches, whose value crosses a space
- `<environmentVariable name="X" value="Y"/>` — the shape quayside's own `web.config` uses, where
  the name and the value are separate attributes and the assignment rule cannot see the pair.
  Here the allowlist applies, so `DATABASE_URL` loses its value. Any other element carrying a
  `name`/`key` and a `value` gets the weaker key test, because blanking every `<add …/>` in a
  site's configuration would destroy the diagnostic and protect nothing
- Connection strings: both `Server=x;Password=y;Database=z` and `postgres://user:secret@host/db`
- JWTs — three base64url segments beginning `eyJ`
- PEM private key blocks, including one truncated mid-transfer
- AWS access key ids (`AKIA…`, `ASIA…`, and the other type prefixes) and GitHub tokens
  (`ghp_…`, `gho_…`, `ghu_…`, `ghs_…`, `ghr_…`, `github_pat_…`)

**The key is kept and the value is replaced.** `DATABASE_PASSWORD=[redacted]` still tells the
reader that the variable was set, which is usually the fact they were after. The marker is
`[redacted]`, character for character what the collector writes, so an inventory file and a log
pane read the same way.

## Two things it is not

**It is not exact.** It over-redacts by design — `PasswordPolicy=Strict` loses its value — because
that failure costs a lookup and the opposite one cannot be undone. It also under-matches: a
password with no name beside it and no recognisable shape survives. That is why the collector's
capture-time allowlist is still the primary defence and this is the second layer.

**It is not `scrub()`.** [`credentials/store.py`](../credentials/store.py) erases a secret it was
handed — it knows the exact string. This module knows only what a secret tends to look like. Use
`scrub` when the value is in hand; use this when it is not.

## Multi-line keys and the line-at-a-time problem

A PEM block's body is unremarkable base64, recognisable only from a `-----BEGIN` marker that may
have arrived in an earlier batch. `redact()` on a whole string handles it; a per-line scan cannot.

`LineRedactor` holds that one piece of state: the begin marker sets a flag, and every line until
the matching end marker is replaced wholesale. The markers themselves are kept, because they tell
whoever reads the log afterwards exactly what was removed. `LogBus` owns one instance and resets
it when a run is cleared.

The class is not thread-safe on its own. Callers that feed it from more than one thread hold their
own lock — which the log bus already does, for its buffer.

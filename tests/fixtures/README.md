# tests/fixtures/

Recorded, sanitized data that the tests read. Data only — no code, no test modules.

TAGS: fixtures, test-data, sanitization, inventory
LINKS:
- [tests/integration/README.md](../integration/README.md) — the main consumer of these files
- [tests/unit/README.md](../unit/README.md) — reads single files here for realistic input
- [.gitignore](../../.gitignore) — the rule that lets these `.json` files be committed

---

## What lives here

This directory holds captured inputs: inventory snapshots produced by `scripts/inventory.ps1`,
`applicationHost.config` excerpts, certificate listings, and any other server output the engine
has to parse. Files are added as the tests that need them are written.

There is no `__init__.py`. This is not a package and nothing here is imported — tests open
these files by path, usually from the `repo_root` fixture.

## Sanitizing is mandatory

`.gitignore` excludes `*.local.json` and `inventory-output/` from the repository precisely
because real inventory output carries hostnames, certificate subjects, thumbprints, account
names and absolute paths from someone's production server. An explicit exception —
`!tests/fixtures/**/*.json` — lets files *in this directory* be committed.

That exception is a promise. Before a capture lands here:

- Replace hostnames and FQDNs with example equivalents (`web01.example.internal`).
- Replace certificate subjects and thumbprints with synthetic values of the same shape, so
  parsers and length checks still get exercised.
- Replace account and share names, and rewrite absolute paths to a neutral root.
- Remove anything that is a secret in any form. A fixture never needs one.

Keep the *shape* of the data exactly as the server produced it — key order, casing, empty
strings, nulls, line endings. The parser bugs worth catching live in those details, and a
prettified fixture stops finding them.

## Naming

Name a file after what it represents and what makes it interesting:
`inventory-single-site.json`, `inventory-sni-binding-conflict.json`,
`apphost-legacy-apppool.xml`. A test reading `case3.json` tells the next reader nothing.

When this directory grows subdirectories, each one needs its own `README.md` — rule 5 applies
to content directories, not just code.

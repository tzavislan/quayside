# tests/fixtures/inventory/

Sanitized inventory captures. These are the contract between the collector and the parser, and
they are what the preflight checks are tested against.

TAGS: fixtures, inventory, testing, sanitization, port-conflict
LINKS:
- [../../../tools/sanitize_inventory.py](../../../tools/sanitize_inventory.py) — turns a raw capture into a file that belongs here
- [../../../docs/inventory-schema.md](../../../docs/inventory-schema.md) — the contract every fixture satisfies
- [../../../scripts/collect/](../../../scripts/collect/) — the collector that produces them
- [../../meta/test_fixture_sanitized.py](../../meta/test_fixture_sanitized.py) — refuses to let an unsanitized capture be committed

---

## What lives here

| Fixture | What it represents |
|---|---|
| `crowded_server.json` | A real Windows Server 2025 host running nine sites — a mix of ARR-proxied Node apps, static content, and .NET — captured from production and sanitized. This is the primary fixture. |

## Why these come from real servers

A hand-written fixture contains only the shapes its author already thought of, which is exactly
the set of cases the code already handles. It cannot fail in an interesting way.

`crowded_server.json` earns its place by containing situations nobody would have invented:

- **A duplicate binding.** Two sites both claim `*:80:api.alpha-example.com`, one `Started` and
  one `Stopped`. Starting the stopped one fails. This is the stopped-site hazard as it actually
  occurs, not as imagined.
- **Six ARR-proxied sites** forwarding to loopback ports 3000, 3001, 5000, 5050, 5100 and 41236 —
  ports that appear in no IIS binding and would be invisible to a naive port scan.
- **Two services configured for the same `PORT=3000`**, one running and one paused. A latent
  collision that only materializes when somebody resumes the paused service.
- **A site whose run state is `Unknown`**, because `appcmd` did not report it.
- **A recorded section failure** in `errors[]`, so parser tests exercise partial data rather than
  only the happy path.
- **`sslFlags: 0` on port 443 bindings that carry a host header** — an IP-based binding leaning on
  a wildcard certificate, which the SNI check has to reason about correctly.

## Sanitization

Real captures name real domains, real paths, and a real host. This repository is public, so a
capture is sanitized before it lands here:

```bash
python tools/sanitize_inventory.py raw-capture.json tests/fixtures/inventory/crowded_server.json
```

Replacement is deterministic and structure-preserving. Domains become `alpha-example.com`,
`beta-example.com`, `gamma-example.com`; the host becomes `WIN-EXAMPLE01`; certificate thumbprints
become stable hashes of themselves, so the cross-references between `httpSysBindings`,
`certificates`, and each site's `certThumbprint` still line up. Every count, every relationship,
and every conflict in the original survives intact.

## The rule

**Never commit a raw capture.** Credentials are redacted by the collector at capture time, and
`tools/sanitize_inventory.py` refuses to run on a file where that redaction appears to have
failed — a sanitizer that quietly cleaned up a leak would hide a collector bug. Raw captures are
git-ignored via the `inventory-output/` and `*.local.json` patterns; keep them there or outside
the repository entirely.

# tools/

Repository maintenance scripts. Nothing here ships in the wheel or runs against a server — these
are development-time utilities for keeping the repository's own documentation honest.

TAGS: tooling, documentation, navigation, repository-layout
LINKS:
- [codemap.py](codemap.py) — generates `docs/codemap.md` from the source tree
- [../docs/codemap.md](../docs/codemap.md) — the generated artifact
- [../tests/meta/](../tests/meta/) — the enforcement tests; `test_codemap.py` calls into `codemap.py`
- [../scripts/](../scripts/) — by contrast, scripts that *do* run against a real server

---

## What lives here

| File | What it does |
|---|---|
| [codemap.py](codemap.py) | Walks every source file, reads its header block through the same parser the tests use, and renders `docs/codemap.md` — a single table mapping each module to its purpose and tags. |

## Usage

```bash
python tools/codemap.py --write
```

`--check` exits non-zero when the committed `docs/codemap.md` no longer matches the tree, which
is what `tests/meta/test_codemap.py` asserts. With no flag, the map is written to stdout.

## Why the map is generated

A hand-maintained index of a growing codebase is stale within a week, and a stale index is worse
than no index because people trust it. Generating it from the header blocks that
[CODING_RULES.md](../CODING_RULES.md) already requires means the map costs nothing to maintain and
cannot describe a module that does not exist.

`codemap.py` deliberately does not implement its own header parser. It loads
`tests/meta/conventions.py` by path and uses that, so the map and the convention tests can never
disagree about what a header block says.

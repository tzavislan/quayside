# `quayside/` — the application package

The installable package. `pyproject.toml` maps this directory into the wheel, and the
`quayside` GUI entry point resolves to `quayside.__main__:main`.

TAGS: documentation, readme, package-map, repository-layout, architecture
LINKS:
- [core/README.md](core/README.md) — the deployment engine, which never imports Qt
- [../../CODING_RULES.md](../../CODING_RULES.md) — the conventions every file here follows
- [../../pyproject.toml](../../pyproject.toml) — packaging, dependencies, and the entry point

## What lives here

| Path | Purpose |
| --- | --- |
| [`__init__.py`](__init__.py) | Exposes `__version__` and nothing else — importing the package pulls in no subpackage, and therefore no Qt |
| [`core/`](core/) | The deployment engine: models today, transport, inventory, safety, planner, and registry to come |

## Layout the rest of the package follows

The three layers below map directly onto the dependency rule in `CODING_RULES.md`:
`ui → controllers → core`, never the reverse.

- **`core/`** — the engine. Pure Python, no Qt, no knowledge that a GUI exists. Reports progress
  through injected callbacks.
- **`controllers/`** — the boundary. Drives core operations on worker threads and adapts their
  callbacks into Qt signals. The only layer that knows about both sides.
- **`ui/`** — widgets, dialogs, and models. Renders state and collects intent; contains no
  deployment logic of its own.
- **`resources/`** — non-Python assets shipped inside the wheel, including the inventory
  PowerShell script, which is authored at `scripts/inventory.ps1` and force-included at build
  time so the two copies cannot drift.

Only `core/` exists so far. Its `models/` subpackage holds the types everything else will be
written against — start at [`core/models/README.md`](core/models/README.md).

## Why the version is read from metadata

`__init__.py` asks `importlib.metadata` for the installed distribution version and falls back to
a literal when running from a source checkout that was never installed. That keeps the version
in `pyproject.toml` as the single source of truth for anything that was actually built, while a
plain `python -c "import quayside"` from a clone still works.

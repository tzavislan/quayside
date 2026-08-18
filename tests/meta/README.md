# tests/meta/

The tests that make `CODING_RULES.md` binding. A rule that is only written down decays; a rule
with a test behind it is a red build.

TAGS: meta-tests, enforcement, conventions, static-analysis, quality-assurance
LINKS:
- [CODING_RULES.md](../../CODING_RULES.md) — the rules; every module here implements one
- [tests/meta/conventions.py](conventions.py) — the shared parsing and discovery engine
- [tests/README.md](../README.md) — the four suites and how to run them

---

## What lives here

| File | Rule | What it checks |
| --- | --- | --- |
| `conventions.py` | — | The shared engine: discovery, line counting, header parsing, docstring analysis, import extraction |
| `test_file_length.py` | 1 | No `.py` or `.ps1` file exceeds 600 executable lines |
| `test_header_blocks.py` | 2 | Every file opens with a description, tags, and a LINKS list |
| `test_docstrings.py` | 3 | Public functions, methods and classes carry a tagged docstring |
| `test_layering.py` | 4 | `core/` imports no Qt and no upper layer; `controllers/` imports no `ui` |
| `test_folder_readmes.py` | 5 | Every directory holding content has a `README.md` |
| `test_inventory_readonly.py` | 7 | `scripts/inventory.ps1` calls nothing that mutates a server |
| `test_inventory_packaged.py` | — | The authored and packaged copies of that script cannot drift |

Every test carries `@pytest.mark.meta`, so `pytest -m meta` runs exactly this suite.

## Parse, do not grep

Python files are read with `ast` and `tokenize`. This is not fussiness — it is what makes the
suite trustworthy enough to be strict:

- A core module that *documents* rule 4 by naming PySide6 in its docstring must not fail
  `test_layering`. Only a real import counts, and `importlib.import_module("PySide6")` counts
  too, because a rule enforced solely against the `import` keyword invites that dodge.
- A forty-line docstring is not forty lines of code. `count_code_lines` locates each docstring
  by its exact `(line, column)` position rather than its line span, so `def f(): """doc"""`
  still counts its `def`.
- Relative imports are resolved to absolute names before the layering check, because
  `from ..ui import MainWindow` inside `core/` is the same violation spelled differently.

PowerShell has no parser in the standard library, so `conventions.py` carries a small scanner
that tracks quoting, `<# #>` blocks and here-strings — enough to tell code from commentary.

## Skipping while the tree is incomplete

Every test skips with a stated reason when the directory it targets does not exist. The
repository is built incrementally, and a test that errored on a missing `src/`
would be noise today and forgotten tomorrow. A skip names exactly what is absent, so an
unexpected one is visible in the `-q` summary.

Skips never hide a real failure: they are conditioned on a path not existing, never on a check
being inconvenient.

## Judgment calls worth knowing about

These are the places where a rule needed interpretation. Each one is a deliberate choice to
avoid a false positive, and each is checked somewhere it cannot silently widen.

**Header blocks.** Exempt: `test_*.py` modules, and any `__init__.py` containing nothing but
imports and `__all__`. A shim has no behaviour to describe; the moment it grows a statement the
exemption lapses. An `__init__.py` that already has a docstring is never treated as a shim, so
a half-written header gets validated rather than skipped. `conftest.py` and `conventions.py`
are *not* exempt, and `test_header_blocks.py` asserts that separately so the exemption cannot
quietly grow to cover the engine that implements it.

**tags** must be lowercase and hyphenated. Digits, dots and plus signs are allowed so real
names — `pyside6`, `next.js` — need not be mangled.

**Docstrings** are required across `src/`, `scripts/` and every non-`test_*`
module under `tests/`. Test functions are excluded: `test_core_never_imports_qt` explains
itself, and demanding a tagged docstring per assertion buys noise. Exemptions follow rule 3 —
dunders, `@overload` stubs, one-line property accessors, one-line delegating wrappers, and
private helpers of ten executable lines or fewer. A body of `...`, `pass`, or
`raise NotImplementedError` is *not* exempt: those declare a contract on an abstract base, and
the contract is the thing that needs writing down. Body size is measured with any docstring
removed, so adding an optional docstring can never make an exempt one-liner start failing.

**Layering** forbids `shiboken6` and `qdarkstyle` in `core/` alongside the three modules rule 4
names. Both are meaningless without a widget, so importing either into the engine is the same
mistake.

**The read-only scan** strips comments before matching. `inventory.ps1` is expected to describe
the verbs it must never call — its header block should say so plainly — and a scanner that
could not tell prose from code would fail the build for documenting the safety rule correctly.
String literals are still scanned, so a mutation hidden in a here-string and handed to
`Invoke-Expression` is caught.

A short allowlist covers cmdlets that carry a banned verb but touch only the in-memory session:
`Set-StrictMode`, `Set-Location`, `Set-Variable`, `Set-Alias`, `Set-PSDebug`, `New-Object`,
`New-Variable`, `New-TimeSpan`, `New-Guid`, `Add-Type`, `Add-Member`, `Remove-Variable`. None
can reach IIS, the filesystem, the registry or a service. Without the allowlist the script
could not set `Set-StrictMode -Version Latest`, and the cheapest way to get a green build would
be to delete a safety directive. Matching is anchored at a word boundary and requires a hyphen
plus a word character, so `Get-WindowsOptionalFeature` and a variable named `$newPath` are
untouched. A second test covers `iisreset`, `appcmd recycle|start|stop` and
`.CommitChanges()` — none of which is a hyphenated verb the first sweep would see.

## Scope

`.ts` and `.tsx` are named by rule 2 but are not checked. No TypeScript exists in this
repository and no parser for it ships with Python; a half-checked language would be worse than
an honestly unchecked one. If TypeScript arrives, `conventions.py` is where the extractor goes.

Rules 6 and 8 are enforced elsewhere: the safety rules by `core/safety/banned.py` and
`tests/unit/test_banned.py`, the step contract by `tests/meta/test_step_contract.py`, and the
root README by review.

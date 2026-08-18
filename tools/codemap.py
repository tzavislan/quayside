"""
Generate `docs/codemap.md`, the per-module index of the repository.

Every source file in this project carries a header block with a description, a `TAGS:` line and
a `LINKS:` list. Individually those headers help whoever already has the file open. Collected
into one table they answer the harder question — *which file do I want?* — for someone who knows
the concept but not the filename.

The map is generated rather than hand-maintained, and `tests/meta/test_codemap.py` regenerates it
during the test run and fails if the committed copy differs. A stale index is worse than none,
because it is trusted.

Header parsing is deliberately not reimplemented here: this module loads the same
`tests/meta/conventions.py` used by every other convention check, so the map can never disagree
with the tests about what a header block says.

TAGS: documentation, codemap, module-index, tooling, cross-links, navigation
LINKS:
- tests/meta/conventions.py — the header-block parser this loads; the single source of truth
- tests/meta/test_codemap.py — regenerates this output and fails when the committed file drifts
- docs/codemap.md — the generated artifact
- docs/tags.md — the controlled vocabulary the `TAGS:` column draws from
- CODING_RULES.md — rule 2, which makes the header blocks this reads mandatory
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

GENERATED_BANNER = (
    "<!-- GENERATED FILE — do not edit by hand.\n"
    "     Regenerate with: python tools/codemap.py --write\n"
    "     tests/meta/test_codemap.py fails if this file drifts from the source tree. -->"
)

# Ordered so the map reads as a tour of the system rather than an alphabetical dump.
SECTIONS: tuple[tuple[str, str], ...] = (
    ("src/quayside/core/models", "Data model — the vocabulary every other layer speaks"),
    ("src/quayside/core/transport", "Transport — running PowerShell on a remote host"),
    ("src/quayside/core/inventory", "Inventory — turning the collector's JSON into a snapshot"),
    ("src/quayside/core/safety", "Safety — preflight checks, bans, ownership, gates"),
    ("src/quayside/core/planner", "Planner — turning a request into an ordered, reversible plan"),
    ("src/quayside/core/executor", "Executor — applying a plan and journaling every mutation"),
    ("src/quayside/core/localbuild", "Local build — producing the Next.js standalone artifact"),
    ("src/quayside/core/simulator", "Simulator — a virtual server so tests need no real VPS"),
    ("src/quayside/core", "Core — remaining engine modules"),
    ("src/quayside/controllers", "Controllers — adapting core callbacks into Qt signals"),
    ("src/quayside/ui", "UI — views only, no business logic"),
    ("src/quayside", "Application entry points"),
    ("scripts", "Operator scripts run directly against a server"),
    ("tools", "Repository maintenance tooling"),
    ("tests/meta", "Meta-tests — the enforcement layer for CODING_RULES.md"),
    ("tests", "Test suites and fixtures"),
)


def load_conventions(repo_root: Path) -> ModuleType:
    """
    Import `tests/meta/conventions.py` by path and return it as a module.

    It lives under `tests/` and `tests/` is not an importable package, so a normal import will
    not reach it. Loading by path keeps one parser in the project instead of two that can
    silently disagree.

    TAGS: tooling, imports, importlib
    """
    conventions_path = repo_root / "tests" / "meta" / "conventions.py"
    if not conventions_path.is_file():
        raise FileNotFoundError(f"cannot locate the header parser at {conventions_path}")

    module_name = "_codemap_conventions"
    spec = importlib.util.spec_from_file_location(module_name, conventions_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"could not build an import spec for {conventions_path}")

    module = importlib.util.module_from_spec(spec)
    # Register before executing: @dataclass resolves cls.__module__ through sys.modules while
    # the class body runs, and raises AttributeError on an unregistered module.
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def find_repo_root(start: Path) -> Path:
    """
    Walk upwards from `start` until a directory containing `pyproject.toml` is found.

    TAGS: tooling, repository-layout
    """
    for candidate in (start, *start.parents):
        if (candidate / "pyproject.toml").is_file():
            return candidate
    raise FileNotFoundError(f"no pyproject.toml found at or above {start}")


def summarize(description: str) -> str:
    """
    Reduce a header description to a single table-safe sentence.

    Header descriptions run to several paragraphs; the map wants the first sentence only, with
    pipes escaped so a description containing one cannot break the markdown table.

    TAGS: documentation, formatting
    """
    first_paragraph = description.strip().split("\n\n", 1)[0]
    collapsed = " ".join(first_paragraph.split())
    if not collapsed:
        return "_(no description)_"

    # Cut at the first sentence end that is followed by a space, so "e.g. foo" survives intact.
    for index, char in enumerate(collapsed):
        if char == "." and index + 1 < len(collapsed) and collapsed[index + 1] == " ":
            collapsed = collapsed[: index + 1]
            break

    return collapsed.replace("|", r"\|")


def assign_sections(paths: list[Path], repo_root: Path) -> dict[str, list[Path]]:
    """
    Bucket each source file into the first SECTIONS prefix that contains it.

    Prefixes are ordered most-specific first, so `core/models` claims its files before the
    broader `core` entry sees them and every file lands in exactly one section.

    TAGS: tooling, navigation, repository-layout
    """
    buckets: dict[str, list[Path]] = {prefix: [] for prefix, _ in SECTIONS}

    for path in paths:
        relative = path.relative_to(repo_root).as_posix()
        for prefix, _ in SECTIONS:
            if relative.startswith(f"{prefix}/"):
                buckets[prefix].append(path)
                break

    return buckets


def render(repo_root: Path, conventions: ModuleType) -> str:
    """
    Build the full markdown text of `docs/codemap.md`.

    TAGS: documentation, codemap, module-index, formatting
    """
    source_files = sorted(
        p for p in conventions.iter_source_files(repo_root) if p.name != "__init__.py"
    )
    buckets = assign_sections(source_files, repo_root)

    lines: list[str] = [
        "# Code map",
        "",
        "One row per module: what it is for, the concepts it covers, and the files it relates to.",
        "Use it to find code by concept when you do not already know the filename.",
        "",
        "TAGS: documentation, codemap, module-index, navigation, cross-links",
        "LINKS:",
        "- [architecture.md](architecture.md) — the layering and data flow these modules implement",
        "- [tags.md](tags.md) — the controlled vocabulary behind the Tags column",
        "- [../CODING_RULES.md](../CODING_RULES.md) — rule 2, which requires the headers this reads",
        "",
        GENERATED_BANNER,
        "",
        "---",
        "",
    ]

    total = 0
    for prefix, heading in SECTIONS:
        files = buckets[prefix]
        if not files:
            continue
        total += len(files)

        lines.append(f"## `{prefix}/`")
        lines.append("")
        lines.append(heading + ".")
        lines.append("")
        lines.append("| Module | Purpose | Tags |")
        lines.append("|---|---|---|")

        for path in files:
            relative = path.relative_to(repo_root).as_posix()
            name = relative[len(prefix) + 1 :]
            try:
                block = conventions.parse_header_block(path)
            except Exception:  # noqa: BLE001 - a malformed header is reported, never fatal
                lines.append(f"| `{name}` | _(header block unreadable)_ | — |")
                continue

            purpose = summarize(block.description or "")
            tags = ", ".join(f"`{tag}`" for tag in block.tags) or "—"
            lines.append(f"| `{name}` | {purpose} | {tags} |")

        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(f"{total} modules indexed.")
    lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """
    Print the generated code map, or write it to `docs/codemap.md` with `--write`.

    Returns 0 on success and 1 when `--check` finds the committed file out of date.

    TAGS: tooling, entry-point, codemap
    """
    parser = argparse.ArgumentParser(description="Generate the repository code map.")
    parser.add_argument("--write", action="store_true", help="write docs/codemap.md in place")
    parser.add_argument("--check", action="store_true", help="exit 1 if the file is out of date")
    args = parser.parse_args(argv)

    repo_root = find_repo_root(Path(__file__).resolve().parent)
    conventions = load_conventions(repo_root)
    content = render(repo_root, conventions)
    target = repo_root / "docs" / "codemap.md"

    if args.check:
        current = target.read_text(encoding="utf-8") if target.is_file() else ""
        if current != content:
            print("docs/codemap.md is out of date; run: python tools/codemap.py --write")
            return 1
        print("docs/codemap.md is up to date.")
        return 0

    if args.write:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        print(f"wrote {target.relative_to(repo_root).as_posix()}")
        return 0

    sys.stdout.write(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

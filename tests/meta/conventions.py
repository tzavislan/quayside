"""
Shared parsing and discovery engine for the tests that enforce CODING_RULES.md.

Every `tests/meta/test_*.py` module stays short because the work each one needs is expressed
here as a small, pure function: give it a path, it reads the file and returns data. Nothing in
this module imports pytest, so the same helpers drive a pre-commit hook or a one-off script
just as well as they drive the suite.

Python source is inspected with `ast` and `tokenize`, never with regular expressions over raw
text. That distinction is the whole reason these tests can be strict without being wrong: a
rule name quoted inside a docstring is not a violation, `import PySide6` written inside a
string literal is not an import, and a triple-quoted block spanning forty lines is not forty
lines of code. PowerShell has no equivalent parser in the standard library, so it gets a small
hand-written scanner that understands quoting, `<# #>` blocks and here-strings well enough to
tell code from commentary.

TAGS: conventions, static-analysis, ast, tokenize, meta-tests, documentation-rules
LINKS:
- CODING_RULES.md — the rules encoded here; each section below maps to a numbered rule
- tests/meta/test_file_length.py — uses count_code_lines for rule 1
- tests/meta/test_header_blocks.py — uses parse_header_block for rule 2
- tests/meta/test_docstrings.py — uses find_undocumented_functions for rule 3
- tests/meta/test_layering.py — uses module_imports for rule 4
- tests/meta/test_folder_readmes.py — uses iter_code_dirs for rule 5
- tests/meta/test_inventory_readonly.py — uses strip_powershell_comments for rule 7
- tests/conftest.py — exposes the discovery helpers to the rest of the suite as fixtures
"""

from __future__ import annotations

import ast
import io
import os
import re
import tokenize
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

# Rule 1. Comments, docstrings and blank lines are free; only executable lines are budgeted.
MAX_CODE_LINES = 600

# Rule 3. A private helper at or below this many executable lines is small enough to read at a
# glance, so it does not need a docstring.
PRIVATE_HELPER_MAX_LINES = 10

# Directories that hold generated, vendored or version-control data. None of it is authored in
# this repository, so none of it is subject to the rules.
EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        "node_modules",
        "build",
        "dist",
        ".eggs",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
        "htmlcov",
        ".idea",
        ".vscode",
        "site-packages",
        # Screenshots and other test output written by the GUI suite.
        "_artifacts",
    }
)

PYTHON_SUFFIXES = frozenset({".py"})
POWERSHELL_SUFFIXES = frozenset({".ps1", ".psm1"})
SOURCE_SUFFIXES = PYTHON_SUFFIXES | POWERSHELL_SUFFIXES

_TAGS_RE = re.compile(r"^\s*TAGS\s*:\s*(?P<tags>.*)$", re.IGNORECASE)
_LINKS_RE = re.compile(r"^\s*LINKS\s*:\s*(?P<rest>.*)$", re.IGNORECASE)
_LINK_ENTRY_RE = re.compile(r"^\s*[-*+]\s+(?P<body>.+?)\s*$")
_MARKDOWN_LINK_RE = re.compile(r"\[(?P<text>[^\]]*)\]\((?P<url>[^)]+)\)")

# Rule 2 calls for lowercase, hyphenated keywords. Digits, dots and plus signs are allowed so
# that real technology names — pyside6, next.js — do not have to be mangled to pass.
TAG_PATTERN = re.compile(r"^[a-z0-9]+(?:[-._+][a-z0-9]+)*$")

_NONE_LITERALS = frozenset({"none", "none.", "(none)", "n/a", "-"})

# Token types that never contribute an executable line.
_NON_CODE_TOKENS = frozenset(
    {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENDMARKER,
        tokenize.ENCODING,
    }
)

_DEFINITION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
_PROPERTY_DECORATORS = ("property", "cached_property", "setter", "getter", "deleter")
_DYNAMIC_IMPORT_CALLS = frozenset({"__import__", "import_module", "importlib.import_module"})


class SourceReadError(Exception):
    """
    Raised when a file cannot be decoded as text.

    TAGS: errors, encoding
    """


class SourceSyntaxError(Exception):
    """
    Raised when a Python file cannot be parsed.

    A parse failure is reported as its own error rather than swallowed, because a source file
    the tools cannot read is a real defect and every rule check downstream would silently pass.

    TAGS: errors, parsing
    """


# --------------------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------------------


def is_excluded_dir(name: str) -> bool:
    """
    Report whether a directory name should be skipped during a walk.

    Hidden directories and egg-info build residue are excluded alongside the fixed list, since
    neither is hand-authored content the rules apply to.

    TAGS: discovery, filtering
    """
    return name in EXCLUDED_DIR_NAMES or name.startswith(".") or name.endswith(".egg-info")


def iter_files(root: Path, suffixes: frozenset[str]) -> Iterator[Path]:
    """
    Yield every file under `root` whose suffix is in `suffixes`, in sorted order.

    A missing root yields nothing rather than raising, so callers can ask about directories
    that have not been created yet and decide for themselves whether to skip.

    TAGS: discovery, filtering, filesystem
    """
    root = Path(root)
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if not is_excluded_dir(name))
        current = Path(dirpath)
        for name in sorted(filenames):
            if Path(name).suffix.lower() in suffixes:
                yield current / name


def iter_python_files(root: Path) -> Iterator[Path]:
    """
    Yield every `.py` file under `root`.

    TAGS: discovery, python
    """
    return iter_files(root, PYTHON_SUFFIXES)


def iter_powershell_files(root: Path) -> Iterator[Path]:
    """
    Yield every `.ps1` and `.psm1` file under `root`.

    TAGS: discovery, powershell
    """
    return iter_files(root, POWERSHELL_SUFFIXES)


def iter_source_files(root: Path) -> Iterator[Path]:
    """
    Yield every source file the rules apply to: Python and PowerShell.

    TypeScript is named by rule 2 but no `.ts` file exists in this repository and no parser for
    it ships with Python, so it is deliberately out of scope here rather than half-checked.

    TAGS: discovery, python, powershell
    """
    return iter_files(root, SOURCE_SUFFIXES)


def iter_code_dirs(root: Path) -> Iterator[Path]:
    """
    Yield every directory at or below `root` that directly contains at least one visible file.

    Directories holding nothing but other directories are not yielded: rule 5 asks for a map of
    a folder's contents, and a pure waypoint has nothing to map.

    TAGS: discovery, folder-readmes, filesystem
    """
    root = Path(root)
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if not is_excluded_dir(name))
        if any(not name.startswith(".") for name in filenames):
            yield Path(dirpath)


# --------------------------------------------------------------------------------------
# Reading and parsing
# --------------------------------------------------------------------------------------


def read_source_text(path: Path) -> str:
    """
    Read a source file as text, honouring any byte-order mark it carries.

    PowerShell files authored on Windows are frequently UTF-8 with a BOM, and occasionally
    UTF-16; decoding those as plain UTF-8 either fails outright or leaves a stray marker glued
    to the first token, which would make a valid header block look malformed.

    TAGS: encoding, filesystem, powershell
    """
    data = Path(path).read_bytes()
    boms = (
        (b"\xff\xfe\x00\x00", "utf-32-le"),
        (b"\x00\x00\xfe\xff", "utf-32-be"),
        (b"\xef\xbb\xbf", "utf-8-sig"),
        (b"\xff\xfe", "utf-16-le"),
        (b"\xfe\xff", "utf-16-be"),
    )
    for bom, encoding in boms:
        if data.startswith(bom):
            return data.decode(encoding)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SourceReadError(f"{path} is not valid UTF-8: {exc}") from exc


def parse_python(path: Path) -> tuple[ast.Module, str]:
    """
    Parse a Python file, returning its syntax tree and its source text.

    TAGS: parsing, ast, python
    """
    source = read_source_text(path)
    if not source.endswith("\n"):
        source += "\n"
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        raise SourceSyntaxError(f"{path}:{exc.lineno}: {exc.msg}") from exc
    return tree, source


# --------------------------------------------------------------------------------------
# Rule 1 — executable line counting
# --------------------------------------------------------------------------------------


def _docstring_anchors(tree: ast.Module) -> set[tuple[int, int]]:
    """
    Collect the (line, column) start of every docstring in a module.

    Positions rather than line ranges, because `def f(): \"\"\"doc\"\"\"` puts a docstring and a
    real statement on the same physical line; discarding the whole line would lose the `def`.

    TAGS: ast, docstrings, line-counting
    """
    anchors: set[tuple[int, int]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module,) + _DEFINITION_NODES):
            continue
        body = getattr(node, "body", None)
        if not body:
            continue
        first = body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            anchors.add((first.value.lineno, first.value.col_offset))
    return anchors


def python_code_lines(source: str) -> set[int]:
    """
    Return the set of physical line numbers in `source` that carry executable code.

    A line counts when it holds at least one token that is not a comment, not whitespace
    bookkeeping, and not part of a docstring. Multi-line expressions therefore contribute every
    line they span, which is what a reader scrolling the file actually experiences.

    TAGS: tokenize, ast, line-counting, python
    """
    tree = ast.parse(source)
    anchors = _docstring_anchors(tree)
    lines: set[int] = set()
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type in _NON_CODE_TOKENS:
            continue
        if token.type == tokenize.STRING and token.start in anchors:
            continue
        lines.update(range(token.start[0], token.end[0] + 1))
    return lines


def count_python_code_lines(path: Path) -> int:
    """
    Count the executable lines in a Python file.

    TAGS: line-counting, python
    """
    _, source = parse_python(path)
    return len(python_code_lines(source))


@dataclass(frozen=True)
class ScriptLine:
    """
    One physical line of a PowerShell script, with its comments removed.

    `code` keeps the original column positions of everything that survived, so a match found in
    it can still be reported against `raw` without confusing the reader.

    TAGS: powershell, parsing, comments
    """

    number: int
    raw: str
    code: str


def _strip_powershell_line(
    raw: str, in_block: bool, here_terminator: str | None
) -> tuple[str, bool, str | None]:
    """
    Remove comment text from a single PowerShell line, carrying scanner state across lines.

    Quoting is tracked because `Write-Output "issue #42"` contains no comment, and here-strings
    are tracked because their contents are data that must survive intact for the read-only scan
    to see anything hidden inside them.

    TAGS: powershell, parsing, comments, here-strings
    """
    if here_terminator is not None:
        return raw, in_block, None if raw.strip() == here_terminator else here_terminator

    kept: list[str] = []
    index = 0
    length = len(raw)
    quote: str | None = None
    while index < length:
        char = raw[index]
        if in_block:
            if char == "#" and index + 1 < length and raw[index + 1] == ">":
                in_block = False
                index += 2
                continue
            index += 1
            continue
        if quote is not None:
            kept.append(char)
            if quote == '"' and char == "`" and index + 1 < length:
                kept.append(raw[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if (
            char == "@"
            and index + 1 < length
            and raw[index + 1] in "\"'"
            and not raw[index + 2 :].strip()
        ):
            kept.append(char)
            kept.append(raw[index + 1])
            return "".join(kept), in_block, raw[index + 1] + "@"
        if char == "<" and index + 1 < length and raw[index + 1] == "#":
            in_block = True
            index += 2
            continue
        if char == "#":
            break
        if char in "\"'":
            quote = char
        kept.append(char)
        index += 1
    return "".join(kept), in_block, here_terminator


def strip_powershell_comments(text: str) -> list[ScriptLine]:
    """
    Split a PowerShell script into lines paired with their comment-free equivalents.

    The read-only scan in rule 7 depends on this: `inventory.ps1` is expected to *describe* the
    verbs it must never call, and a scanner that could not tell prose from code would fail the
    build for documenting the safety rule correctly.

    TAGS: powershell, parsing, comments, read-only-scan
    LINKS:
    - tests/meta/test_inventory_readonly.py — the caller that relies on comments being ignored
    """
    lines: list[ScriptLine] = []
    in_block = False
    here_terminator: str | None = None
    for number, raw in enumerate(text.splitlines(), start=1):
        code, in_block, here_terminator = _strip_powershell_line(raw, in_block, here_terminator)
        lines.append(ScriptLine(number=number, raw=raw, code=code))
    return lines


def count_powershell_code_lines(path: Path) -> int:
    """
    Count the executable lines in a PowerShell file.

    TAGS: line-counting, powershell
    """
    lines = strip_powershell_comments(read_source_text(path))
    return sum(1 for line in lines if line.code.strip())


def count_code_lines(path: Path) -> int:
    """
    Count executable lines in a source file, dispatching on its suffix.

    TAGS: line-counting, rule-1
    """
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix in PYTHON_SUFFIXES:
        return count_python_code_lines(path)
    if suffix in POWERSHELL_SUFFIXES:
        return count_powershell_code_lines(path)
    raise ValueError(f"no line counter for {suffix!r} files: {path}")


# A generated file announces itself with this token near the top. Only the line budget is
# relaxed for such files: they still need a header block, and their sources are held to every
# rule, which is where the maintainability the budget protects actually lives.
GENERATED_MARKER = "GENERATED FILE"
GENERATED_SCAN_LINES = 60


def is_generated(path: Path) -> bool:
    """
    Report whether a file declares itself generated by a tool.

    The marker is looked for only near the top of the file so that a passing mention deeper in
    a document — this very docstring, for instance — cannot exempt anything by accident.

    TAGS: rule-1, exemptions, generated-files, drift-detection
    """
    try:
        text = read_source_text(Path(path))
    except SourceReadError:
        return False

    head = text.splitlines()[:GENERATED_SCAN_LINES]
    return any(GENERATED_MARKER in line for line in head)


# --------------------------------------------------------------------------------------
# Rule 2 — header blocks
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class HeaderLink:
    """
    One entry from a header block's LINKS list.

    TAGS: header-blocks, documentation
    """

    target: str
    note: str
    raw: str


@dataclass
class HeaderBlock:
    """
    The parsed contents of a file's opening documentation block.

    TAGS: header-blocks, documentation, rule-2
    """

    path: Path
    found: bool = False
    at_top: bool = True
    raw: str = ""
    description: str = ""
    tags: tuple[str, ...] = ()
    links: tuple[HeaderLink, ...] = ()
    has_tags_line: bool = False
    has_links_section: bool = False
    links_declared_none: bool = False


def _python_header_text(path: Path) -> tuple[str | None, bool]:
    """
    Return the module docstring of a Python file.

    A module docstring is by definition the first statement, so position is never in question.

    TAGS: header-blocks, python, ast
    """
    tree, _ = parse_python(path)
    return ast.get_docstring(tree, clean=True), True


def _powershell_header_text(path: Path) -> tuple[str | None, bool]:
    """
    Return the first `<# #>` block of a PowerShell file and whether the file opens with it.

    Blank lines and `#` lines — `#Requires` statements in particular — are allowed to precede
    the block; anything else means the file does not open with its header.

    TAGS: header-blocks, powershell
    """
    text = read_source_text(path)
    match = re.search(r"<#(?P<body>.*?)#>", text, re.DOTALL)
    if match is None:
        return None, True
    at_top = all(
        not stripped or stripped.startswith("#")
        for stripped in (line.strip() for line in text[: match.start()].splitlines())
    )
    return match.group("body"), at_top


def _split_link_note(body: str) -> tuple[str, str]:
    """
    Split one LINKS entry into its target and the note explaining why it is related.

    The documented separator is an em dash. A spaced hyphen and a colon are accepted as well,
    both anchored on surrounding whitespace so that `docs/server-prep.md` is not cut in half.

    TAGS: header-blocks, parsing, documentation
    """
    for dash in ("—", "–", "--"):
        if dash in body:
            left, _, right = body.partition(dash)
            return left.strip(), right.strip()
    for pattern in (r"\s+-\s+", r"\s*:\s+"):
        match = re.search(pattern, body)
        if match is not None:
            return body[: match.start()].strip(), body[match.end() :].strip()
    return body.strip(), ""


def _parse_link_entry(body: str) -> HeaderLink:
    """
    Turn one `- path — why` line into a HeaderLink.

    TAGS: header-blocks, parsing, documentation
    """
    target, note = _split_link_note(body)
    markdown = _MARKDOWN_LINK_RE.search(target)
    if markdown is not None:
        target = markdown.group("url")
    return HeaderLink(target=target.strip().strip("`"), note=note, raw=body)


def _parse_links_section(lines: Sequence[str], start: int) -> tuple[list[HeaderLink], bool]:
    """
    Read the LINKS section beginning at `lines[start]`.

    TAGS: header-blocks, parsing, documentation
    """
    links: list[HeaderLink] = []
    opening = _LINKS_RE.match(lines[start])
    rest = opening.group("rest").strip() if opening else ""
    if rest.lower() in _NONE_LITERALS:
        return links, True
    if rest:
        links.append(_parse_link_entry(rest))
    for line in lines[start + 1 :]:
        stripped = line.strip()
        if not stripped:
            continue
        entry = _LINK_ENTRY_RE.match(line)
        if entry is None:
            if not links and stripped.lower() in _NONE_LITERALS:
                return links, True
            break
        links.append(_parse_link_entry(entry.group("body")))
    return links, False


def _parse_header_text(path: Path, text: str, at_top: bool) -> HeaderBlock:
    """
    Turn the raw text of a header block into its three mandated parts.

    TAGS: header-blocks, parsing, rule-2
    """
    lines = text.splitlines()
    tags_index = next((i for i, line in enumerate(lines) if _TAGS_RE.match(line)), None)
    links_index = next((i for i, line in enumerate(lines) if _LINKS_RE.match(line)), None)

    markers = [i for i in (tags_index, links_index) if i is not None]
    description_end = min(markers) if markers else len(lines)
    description = "\n".join(lines[:description_end]).strip()

    tags: tuple[str, ...] = ()
    if tags_index is not None:
        match = _TAGS_RE.match(lines[tags_index])
        raw_tags = match.group("tags") if match else ""
        tags = tuple(tag.strip() for tag in raw_tags.split(",") if tag.strip())

    links: list[HeaderLink] = []
    declared_none = False
    if links_index is not None:
        links, declared_none = _parse_links_section(lines, links_index)

    return HeaderBlock(
        path=Path(path),
        found=True,
        at_top=at_top,
        raw=text,
        description=description,
        tags=tags,
        links=tuple(links),
        has_tags_line=tags_index is not None,
        has_links_section=links_index is not None,
        links_declared_none=declared_none,
    )


def parse_header_block(path: Path) -> HeaderBlock:
    """
    Extract the opening documentation block from a Python or PowerShell file.

    TAGS: header-blocks, documentation, rule-2
    """
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix in PYTHON_SUFFIXES:
        text, at_top = _python_header_text(path)
    elif suffix in POWERSHELL_SUFFIXES:
        text, at_top = _powershell_header_text(path)
    else:
        raise ValueError(f"no header parser for {suffix!r} files: {path}")
    if text is None:
        return HeaderBlock(path=path, found=False, at_top=at_top)
    return _parse_header_text(path, text, at_top)


def validate_header_block(block: HeaderBlock) -> list[str]:
    """
    List everything rule 2 requires of a header block and this one does not supply.

    An empty list means the block is complete. Each problem is phrased as an instruction so the
    failure output tells the reader what to write, not merely that something is wrong.

    TAGS: header-blocks, validation, rule-2
    """
    if not block.found:
        return ["there is no header block at all"]

    problems: list[str] = []
    if not block.at_top:
        problems.append("the header block is not the first thing in the file")
    if not block.description:
        problems.append("the header block has no plain-language description")

    if not block.has_tags_line:
        problems.append('there is no "TAGS:" line')
    elif not block.tags:
        problems.append('the "TAGS:" line lists no tags')
    else:
        malformed = [tag for tag in block.tags if not TAG_PATTERN.match(tag)]
        if malformed:
            problems.append(
                "these tags are not lowercase, hyphenated keywords: " + ", ".join(malformed)
            )

    if not block.has_links_section:
        problems.append('there is no "LINKS:" section (write "LINKS: none" if truly unrelated)')
    elif not block.links_declared_none and not block.links:
        problems.append('the "LINKS:" section is empty — list a path or write "LINKS: none"')
    else:
        unexplained = [link.raw for link in block.links if not link.note]
        if unexplained:
            problems.append(
                "these LINKS entries have no note saying why the file is related: "
                + "; ".join(unexplained)
            )
    return problems


def is_reexport_shim(path: Path) -> bool:
    """
    Report whether a module contains nothing but imports and an `__all__` list.

    Rule 2 is waived for these because a package `__init__.py` that only re-exports names has
    no behaviour of its own to describe; the moment it grows a statement, the waiver lapses. A
    file that already carries a docstring is never treated as a shim, so a half-written header
    is validated rather than skipped.

    TAGS: header-blocks, packages, rule-2
    """
    tree, _ = parse_python(path)
    if ast.get_docstring(tree):
        return False
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        if targets and all(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            continue
        return False
    return True


def requires_header_block(path: Path, root: Path) -> bool:
    """
    Report whether rule 2 applies to this file.

    Test modules are exempt: their name and their assertions are their documentation. Test
    *helpers* are not exempt — `conventions.py` and any `conftest.py` carry real machinery that
    a reader has to understand before trusting a failure it reports.

    TAGS: header-blocks, scope, rule-2
    """
    path = Path(path)
    if path.suffix.lower() in POWERSHELL_SUFFIXES:
        return True
    try:
        parts = path.resolve().relative_to(Path(root).resolve()).parts
    except ValueError:
        parts = path.parts
    if path.name.startswith("test_") and "tests" in parts:
        return False
    return not (path.name == "__init__.py" and is_reexport_shim(path))


# --------------------------------------------------------------------------------------
# Rule 3 — docstrings on definitions
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DocIssue:
    """
    One definition that rule 3 requires documentation for and does not have it.

    TAGS: docstrings, validation, rule-3
    """

    path: Path
    lineno: int
    name: str
    kind: str
    problem: str

    def __str__(self) -> str:
        return f"{self.path}:{self.lineno}: {self.kind} {self.name!r} {self.problem}"


def _parent_map(tree: ast.Module) -> dict[ast.AST, ast.AST]:
    """
    Build a child-to-parent index for a syntax tree.

    TAGS: ast, traversal
    """
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    return parents


def _dotted_name(node: ast.AST) -> str:
    """
    Render an expression that names something — `property`, `x.setter`, `importlib` — as text.

    TAGS: ast, decorators, imports
    """
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return ""


def _decorator_names(node: ast.AST) -> list[str]:
    """
    List the dotted names of a definition's decorators.

    TAGS: ast, decorators
    """
    return [_dotted_name(d) for d in getattr(node, "decorator_list", [])]


def _effective_body(node: ast.AST) -> list[ast.stmt]:
    """
    Return a definition's body with any leading docstring removed.

    Measuring the body without its docstring means adding an optional docstring to an exempt
    one-liner can never make that one-liner suddenly fail a stricter check.

    TAGS: ast, docstrings
    """
    body = list(getattr(node, "body", []))
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


def _is_dunder(name: str) -> bool:
    """
    Report whether a name is a dunder such as `__init__`.

    TAGS: naming, conventions
    """
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _is_ellipsis(node: ast.AST | None) -> bool:
    """
    Report whether an expression is the literal `...`.

    TAGS: ast, stubs
    """
    return isinstance(node, ast.Constant) and node.value is Ellipsis


def _is_trivial_one_liner(node: ast.AST) -> bool:
    """
    Report whether a definition's body is a single one-line return or delegating call.

    A body of `...`, `pass`, or `raise NotImplementedError` is deliberately excluded: those are
    contract declarations on an abstract base, and the contract is exactly what needs writing
    down.

    TAGS: docstrings, exemptions, rule-3
    """
    body = _effective_body(node)
    if len(body) != 1:
        return False
    statement = body[0]
    if statement.lineno != statement.end_lineno:
        return False
    if isinstance(statement, ast.Return):
        return not _is_ellipsis(statement.value)
    if isinstance(statement, ast.Expr):
        return isinstance(statement.value, (ast.Call, ast.Await))
    return False


def _is_property(node: ast.AST) -> bool:
    """
    Report whether a definition is decorated as a property, setter, getter or deleter.

    TAGS: ast, decorators, properties
    """
    for name in _decorator_names(node):
        tail = name.rsplit(".", 1)[-1]
        if tail in _PROPERTY_DECORATORS:
            return True
    return False


def _code_line_count(node: ast.AST, code_lines: set[int]) -> int:
    """
    Count the executable lines a definition spans.

    TAGS: line-counting, ast
    """
    start = node.lineno
    end = getattr(node, "end_lineno", None) or start
    return sum(1 for line in code_lines if start <= line <= end)


def _enclosing_function(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> ast.AST | None:
    """
    Walk up the parent chain to the nearest enclosing function, if any.

    TAGS: ast, traversal, scope
    """
    current = parents.get(node)
    while current is not None:
        if isinstance(current, _FUNCTION_NODES):
            return current
        current = parents.get(current)
    return None


def _is_documentation_exempt(
    node: ast.AST, parents: dict[ast.AST, ast.AST], code_lines: set[int]
) -> bool:
    """
    Apply the rule 3 exemptions to one definition.

    Exempt: dunder methods, `@overload` stubs, one-line property accessors, one-line delegating
    wrappers, private helpers of ten executable lines or fewer, and closures of the same size.

    TAGS: docstrings, exemptions, rule-3
    """
    if isinstance(node, _FUNCTION_NODES):
        if _is_dunder(node.name):
            return True
        if any(name.rsplit(".", 1)[-1] == "overload" for name in _decorator_names(node)):
            return True
        if _is_property(node) and _is_trivial_one_liner(node):
            return True
        if _is_trivial_one_liner(node):
            return True
    size = _code_line_count(node, code_lines)
    if size > PRIVATE_HELPER_MAX_LINES:
        return False
    if node.name.startswith("_"):
        return True
    return _enclosing_function(node, parents) is not None


def _definition_kind(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str:
    """
    Describe a definition as a class, a method or a function for the failure message.

    TAGS: ast, reporting
    """
    if isinstance(node, ast.ClassDef):
        return "class"
    return "method" if isinstance(parents.get(node), ast.ClassDef) else "function"


def has_tags(docstring: str) -> bool:
    """
    Report whether a docstring carries an TAGS line.

    TAGS: docstrings, validation
    """
    return any(_TAGS_RE.match(line) for line in docstring.splitlines())


def find_undocumented_functions(path: Path) -> list[DocIssue]:
    """
    List every definition in a Python file that rule 3 requires documentation for.

    Two problems are reported: a missing docstring, and a docstring that exists but carries no
    tags. Both matter for the same reason — searching the repository by concept
    finds neither an undocumented function nor an untagged one.

    TAGS: docstrings, validation, ast, rule-3
    LINKS:
    - tests/meta/test_docstrings.py — turns these issues into a build failure
    """
    path = Path(path)
    tree, source = parse_python(path)
    code_lines = python_code_lines(source)
    parents = _parent_map(tree)

    issues: list[DocIssue] = []
    for node in ast.walk(tree):
        if not isinstance(node, _DEFINITION_NODES):
            continue
        if _is_documentation_exempt(node, parents, code_lines):
            continue
        kind = _definition_kind(node, parents)
        docstring = ast.get_docstring(node, clean=True)
        if not docstring or not docstring.strip():
            issues.append(DocIssue(path, node.lineno, node.name, kind, "has no docstring"))
        elif not has_tags(docstring):
            issues.append(
                DocIssue(path, node.lineno, node.name, kind, 'has no "TAGS:" line')
            )
    return sorted(issues, key=lambda issue: issue.lineno)


# --------------------------------------------------------------------------------------
# Rule 4 — imports and layering
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ImportRef:
    """
    One module name a file pulls in, with the source line that pulls it.

    TAGS: imports, layering, rule-4
    """

    module: str
    lineno: int
    statement: str


def module_package(path: Path, root: Path) -> str | None:
    """
    Work out the dotted package a file belongs to, so relative imports can be resolved.

    A `src/` layout is assumed: `src/quayside/core/planner.py` belongs to `quayside.core`.

    TAGS: imports, packages, layering
    """
    try:
        relative = Path(path).resolve().relative_to(Path(root).resolve())
    except ValueError:
        return None
    parts = list(relative.parts)
    if parts and parts[0] == "src":
        parts = parts[1:]
    if not parts:
        return None
    parts = parts[:-1]
    return ".".join(parts) if parts else None


def _absolute_base(node: ast.ImportFrom, package: str | None) -> str:
    """
    Resolve the module a `from ... import ...` statement reads from.

    Relative imports are resolved against the importing file's own package, because
    `from ..ui import MainWindow` inside `core/` is the same layering violation as spelling the
    package out in full.

    TAGS: imports, relative-imports, layering
    """
    if node.level == 0:
        return node.module or ""
    if not package:
        return node.module or ""
    parts = package.split(".")
    trim = node.level - 1
    if trim > len(parts):
        return node.module or ""
    base = ".".join(parts[: len(parts) - trim] if trim else parts)
    if not base:
        return node.module or ""
    return f"{base}.{node.module}" if node.module else base


def _dynamic_import_refs(tree: ast.Module) -> list[ImportRef]:
    """
    Find imports written as calls: `importlib.import_module("PySide6")` and `__import__`.

    A layering rule enforced only against import statements invites exactly this workaround, so
    the constant-string form is treated as the import it is.

    TAGS: imports, importlib, layering
    """
    refs: list[ImportRef] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted_name(node.func)
        if name not in _DYNAMIC_IMPORT_CALLS or not node.args:
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            refs.append(ImportRef(first.value, node.lineno, f"{name}({first.value!r})"))
    return refs


def module_imports(path: Path, root: Path | None = None) -> list[ImportRef]:
    """
    List every module a Python file imports, with relative imports resolved to absolute names.

    `from a.b import c` yields both `a.b` and `a.b.c`, because the imported name may itself be
    a submodule and a layering check has to catch `from quayside import ui`.

    TAGS: imports, ast, layering, rule-4
    LINKS:
    - tests/meta/test_layering.py — enforces the dependency direction with this list
    """
    path = Path(path)
    tree, _ = parse_python(path)
    package = module_package(path, root) if root is not None else None

    refs: list[ImportRef] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                refs.append(ImportRef(alias.name, node.lineno, f"import {alias.name}"))
        elif isinstance(node, ast.ImportFrom):
            base = _absolute_base(node, package)
            names = ", ".join(alias.name for alias in node.names)
            statement = f"from {'.' * node.level}{node.module or ''} import {names}"
            if not base:
                continue
            refs.append(ImportRef(base, node.lineno, statement))
            for alias in node.names:
                if alias.name != "*":
                    refs.append(ImportRef(f"{base}.{alias.name}", node.lineno, statement))
    refs.extend(_dynamic_import_refs(tree))
    return sorted(refs, key=lambda ref: (ref.lineno, ref.module))


def imports_any(refs: Sequence[ImportRef], forbidden: Sequence[str]) -> list[ImportRef]:
    """
    Select the imports that match a forbidden module or any module beneath it.

    TAGS: imports, layering, validation
    """
    hits: list[ImportRef] = []
    for ref in refs:
        module = ref.module.lower()
        for prefix in forbidden:
            lowered = prefix.lower()
            if module == lowered or module.startswith(lowered + "."):
                hits.append(ref)
                break
    return hits

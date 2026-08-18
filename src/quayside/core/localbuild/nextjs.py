"""
Detect a Next.js project on the operator's machine and drive its production build.

The build runs as a child process rather than through any Node binding: the project's own package
manager is the only thing that knows how to build it, and its output is what a human needs to see
when a build fails. Every line either stream produces is handed to an injected callback as it
arrives, so a controller can put it on screen while the build is still running rather than after.

Two outcomes here are deliberately different in kind. A build that ran and exited non-zero is an
*answer*, and it comes back as a `BuildResult` carrying the exit code and the tail of both
streams. A build that could not be attempted at all — no package manager on PATH, no build script,
a project directory that vanished — raises `BuildError`, because there is no verdict to report.
`build_standalone` is the strict wrapper for callers that need a usable build or nothing.

TAGS: build, nextjs, standalone, project, package-manager, lockfile, detection, native-command
LINKS:
- src/quayside/core/models/project.py — NextProject, BuildResult and PackageManager, filled in here
- src/quayside/core/localbuild/package.py — packages what a successful build leaves behind
- src/quayside/core/safety/checks/currency.py — the check that reads has_standalone_output
- src/quayside/core/errors.py — BuildError, raised when a build cannot be attempted at all
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from quayside.core.errors import BuildError
from quayside.core.models import (
    STANDALONE_ENTRY_POINT,
    BuildResult,
    NextProject,
    PackageManager,
)

LineCallback = Callable[[str], None]

MANIFEST_NAME = "package.json"

# The script Next projects use for a production build. Every `create-next-app` template defines
# it, and a project without one has no build this tool knows how to run.
BUILD_SCRIPT = "build"

# Order matters: the first name that exists wins, and Next itself resolves them in this order.
NEXT_CONFIG_NAMES: tuple[str, ...] = (
    "next.config.js",
    "next.config.mjs",
    "next.config.cjs",
    "next.config.ts",
    "next.config.mts",
)

# Ordered most-deliberate first. A repository that migrated to pnpm or yarn frequently still has
# a stale `package-lock.json` committed, because npm is where every project starts; the reverse
# almost never happens. So when several lockfiles are present, npm's is the one to disbelieve.
LOCKFILES: tuple[tuple[str, PackageManager], ...] = (
    (PackageManager.PNPM.lockfile_name, PackageManager.PNPM),
    (PackageManager.BUN.lockfile_name, PackageManager.BUN),
    # Bun 1.2 replaced the binary lockfile with a text one; both identify the same manager.
    ("bun.lock", PackageManager.BUN),
    (PackageManager.YARN.lockfile_name, PackageManager.YARN),
    (PackageManager.NPM.lockfile_name, PackageManager.NPM),
)

# A Next build on a cold cache with a large dependency tree can run for many minutes. The budget
# is a guard against a hung child process, not a performance target.
DEFAULT_BUILD_TIMEOUT_SECONDS = 1800.0

# How many lines of each stream are kept for the failure report. The error that matters is at the
# end, and a Next build can emit megabytes of warnings before it.
TAIL_LINES = 200

POLL_INTERVAL_SECONDS = 0.25

_STDOUT = "stdout"
_STDERR = "stderr"

# Environment applied to every build. NO_COLOR and FORCE_COLOR keep ANSI escapes out of the
# streamed lines, which would otherwise reach a log pane as literal control characters; the
# telemetry switch keeps Next's first-run notice from interleaving with real build output.
BUILD_ENVIRONMENT: Mapping[str, str] = {
    "NEXT_TELEMETRY_DISABLED": "1",
    "NO_COLOR": "1",
    "FORCE_COLOR": "0",
}

# `output: "standalone"`, however the key and the value happen to be quoted — a JSON-style
# `"output": "standalone"` is as valid in a config object as the bare key. Anchored on a word
# boundary so a longer key ending in "output" cannot match.
_STANDALONE_OUTPUT_RE = re.compile(r"\boutput[\"'`]?\s*:\s*([\"'`])standalone\1")


@dataclass(frozen=True, slots=True)
class CommandOutcome:
    """
    What a streamed child process left behind: its exit code, its stream tails, and its duration.

    Separate from `BuildResult` because this type says nothing about Next.js — it is the raw
    result of running a command, and the build-specific reading of it happens in `run_build`.

    TAGS: build, native-command, stdout, stderr, result
    """

    exit_code: int
    stdout_tail: str = ""
    stderr_tail: str = ""
    duration_seconds: float = 0.0


# --------------------------------------------------------------------------------------
# Reading the project
# --------------------------------------------------------------------------------------


def read_package_json(root: Path) -> dict[str, object]:
    """
    Read and parse a project's `package.json`.

    Raises `BuildError` when the file is absent or malformed rather than returning an empty
    manifest: every downstream answer — which package manager, which build script, which Next
    version — would otherwise be a confident guess drawn from nothing.

    TAGS: build, nextjs, project, validation, errors
    """
    manifest_path = Path(root) / MANIFEST_NAME
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BuildError(
            f"{manifest_path} could not be read, so this directory is not a buildable "
            f"Node project: {exc}"
        ) from exc

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BuildError(f"{manifest_path} is not valid JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise BuildError(f"{manifest_path} does not contain a JSON object.")
    return parsed


def find_next_config(root: Path) -> Path | None:
    """
    Locate the project's Next config file, or None when it has none.

    TAGS: build, nextjs, project, detection
    """
    root = Path(root)
    for name in NEXT_CONFIG_NAMES:
        candidate = root / name
        if candidate.is_file():
            return candidate
    return None


def strip_js_comments(text: str) -> str:
    """
    Remove `//` and `/* */` comments from JavaScript or TypeScript source, keeping strings intact.

    This exists for one reason: a `next.config.js` that carries `// output: "standalone"` as a
    reminder must read as *not configured*. Treating a commented-out line as configuration would
    let a project sail through the standalone check and deploy a build with no `server.js` in it.

    The scanner understands single quotes, double quotes, template literals and backslash escapes.
    It does not understand regular-expression literals, so a regex containing comment characters
    would confuse it — no Next config in practice contains one, and the failure direction is a
    false *negative* on the standalone check, which reports a problem rather than hiding one.

    TAGS: build, nextjs, parsing, detection
    """
    kept: list[str] = []
    index = 0
    length = len(text)
    quote: str | None = None

    while index < length:
        char = text[index]
        if quote is not None:
            if char == "\\" and index + 1 < length:
                kept.append(text[index : index + 2])
                index += 2
                continue
            if char == quote:
                quote = None
            kept.append(char)
            index += 1
            continue

        following = text[index + 1] if index + 1 < length else ""
        if char == "/" and following == "/":
            newline = text.find("\n", index)
            index = length if newline == -1 else newline
            continue
        if char == "/" and following == "*":
            closing = text.find("*/", index + 2)
            index = length if closing == -1 else closing + 2
            continue
        if char in "\"'`":
            quote = char
        kept.append(char)
        index += 1

    return "".join(kept)


def declares_standalone_output(config_text: str) -> bool:
    """
    Report whether a Next config sets `output: "standalone"`.

    The config is read as text, never executed. A value computed at runtime —
    `output: process.env.STANDALONE ? "standalone" : undefined` — therefore reads as absent, which
    is the honest answer: this tool cannot prove such a build produces a standalone server, and
    reporting it as configured would move the discovery to the deployed machine.

    TAGS: build, nextjs, standalone, detection, validation
    """
    return _STANDALONE_OUTPUT_RE.search(strip_js_comments(config_text)) is not None


def _read_config_text(path: Path) -> str:
    """
    Read a Next config file as text.

    Decoding is lenient because the file may carry a BOM or a stray byte from an editor, and the
    only thing being looked for in it is an ASCII key and value.

    TAGS: build, nextjs, encoding, filesystem
    """
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        raise BuildError(f"{path} could not be read: {exc}") from exc


def _dependency_version(manifest: Mapping[str, object], package: str) -> str:
    """
    Return the version range a manifest declares for one dependency, or an empty string.

    Both dependency maps are consulted: `next` belongs in `dependencies`, but a project that only
    builds and exports sometimes carries it as a dev dependency instead.

    TAGS: build, nextjs, project, version
    """
    for section in ("dependencies", "devDependencies"):
        block = manifest.get(section)
        if isinstance(block, dict):
            value = block.get(package)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def _declared_package_manager(manifest: Mapping[str, object]) -> PackageManager | None:
    """
    Read the corepack `packageManager` field, which names a manager and pins its version.

    TAGS: build, package-manager, detection, project
    """
    declared = manifest.get("packageManager")
    if not isinstance(declared, str) or not declared.strip():
        return None
    name = declared.strip().split("@", 1)[0].lower()
    for manager in PackageManager:
        if manager is not PackageManager.UNKNOWN and manager.value == name:
            return manager
    return None


def detect_package_manager(
    root: Path, manifest: Mapping[str, object] | None = None
) -> PackageManager:
    """
    Work out which package manager a project uses, from its lockfile first.

    The lockfile is the evidence that matters: it is what an install actually reads, and it is
    committed. The corepack `packageManager` field is consulted only to break a tie between
    several lockfiles, or when there are none at all.

    Getting this wrong is not cosmetic. Running `npm run build` in a pnpm workspace resolves
    dependencies through a `node_modules` tree that pnpm did not create, and the build either
    fails outright or — worse — succeeds against the wrong versions.

    TAGS: build, package-manager, lockfile, detection, project
    """
    root = Path(root)
    present = [manager for name, manager in LOCKFILES if (root / name).is_file()]
    declared = _declared_package_manager(manifest) if manifest is not None else None

    if len(present) == 1:
        return present[0]
    if present:
        return declared if declared in present else present[0]
    return declared or PackageManager.UNKNOWN


def detect_project(root: Path) -> NextProject:
    """
    Inspect a directory and describe the Next.js project in it.

    What raises and what does not is the point of this function. A directory that is not a Next
    project, a manifest that cannot be parsed, and a project with no build script all raise
    `BuildError`: there is nothing to deploy and no useful partial answer. A project that simply
    lacks `output: "standalone"` does **not** raise — it comes back with `has_standalone_output`
    false, because that is a preflight verdict an operator has to see and act on in their own
    repository, not an internal failure.

    TAGS: build, nextjs, standalone, project, detection, package-manager
    LINKS:
    - src/quayside/core/safety/checks/currency.py — turns has_standalone_output into a verdict
    """
    root = Path(root)
    if not root.is_dir():
        raise BuildError(f"{root} is not a directory, so there is no project to build.")

    manifest = read_package_json(root)
    config_path = find_next_config(root)
    next_version = _dependency_version(manifest, "next")

    if not next_version and config_path is None:
        raise BuildError(
            f"{root} does not look like a Next.js project: its {MANIFEST_NAME} declares no "
            f"'next' dependency and there is no {NEXT_CONFIG_NAMES[0]} beside it."
        )

    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict) or not str(scripts.get(BUILD_SCRIPT, "")).strip():
        raise BuildError(
            f"{root / MANIFEST_NAME} defines no {BUILD_SCRIPT!r} script, so there is no "
            "production build to run."
        )

    name = manifest.get("name")
    return NextProject(
        root=root,
        package_manager=detect_package_manager(root, manifest),
        has_standalone_output=(
            config_path is not None and declares_standalone_output(_read_config_text(config_path))
        ),
        next_config_path=config_path,
        package_json_path=root / MANIFEST_NAME,
        name=name.strip() if isinstance(name, str) else "",
        next_version=next_version,
        build_script=BUILD_SCRIPT,
    )


# --------------------------------------------------------------------------------------
# Running the build
# --------------------------------------------------------------------------------------


def resolve_executable(name: str) -> str | None:
    """
    Find a package manager on PATH and return its absolute path, or None.

    Windows makes this mandatory rather than tidy. `npm`, `pnpm` and `yarn` install as `.cmd`
    shims, and `CreateProcess` — which is what `subprocess` calls — appends `.exe` and nothing
    else, so a bare "npm" in an argument list fails with a file-not-found error on a machine where
    npm is plainly installed. `shutil.which` applies PATHEXT and hands back the real shim.

    Pinning the absolute path has a second benefit worth keeping: the resolved path is recorded on
    the `BuildResult`, so a build that used the wrong Node toolchain says so in its own record.

    TAGS: build, package-manager, windows, native-command, path
    """
    return shutil.which(name)


def build_environment(overrides: Mapping[str, str] | None = None) -> dict[str, str]:
    """
    Compose the environment a build child process runs with.

    The caller's overrides are the build-time half of the environment partition, and
    `NEXT_PUBLIC_*` variables are exactly why that partition exists: Next inlines their values
    into the client bundle during this build, so changing one afterwards on the server does
    nothing at all until the project is built again.

    TAGS: build, nextjs, environment, build-time
    """
    environment = dict(os.environ)
    environment.update(BUILD_ENVIRONMENT)
    for key, value in (overrides or {}).items():
        environment[str(key)] = str(value)
    return environment


def _pump(stream: IO[str], tag: str, sink: queue.Queue[tuple[str, str | None]]) -> None:
    """
    Read one pipe to exhaustion, posting each line to the shared queue.

    A sentinel `None` is posted on the way out so the consumer learns the stream closed even when
    the child produced nothing on it.

    TAGS: build, native-command, stdout, stderr
    """
    try:
        for line in stream:
            sink.put((tag, line.rstrip("\r\n")))
    finally:
        sink.put((tag, None))


def _terminate(process: subprocess.Popen[str]) -> None:
    """
    Kill a child process that outlived its budget and wait briefly for it to go.

    TAGS: build, native-command, timeout
    """
    process.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=5.0)


def stream_command(
    argv: Sequence[str],
    *,
    cwd: Path,
    on_output: LineCallback | None = None,
    env: Mapping[str, str] | None = None,
    timeout_seconds: float = DEFAULT_BUILD_TIMEOUT_SECONDS,
    tail_lines: int = TAIL_LINES,
) -> CommandOutcome:
    """
    Run a command to completion, handing every output line to `on_output` as it arrives.

    Both pipes are drained by their own reader thread and merged through one queue, so the
    callback is always invoked on the caller's thread and in arrival order. That matters at the
    controller boundary: the callback there emits a Qt signal, and one predictable calling thread
    is the difference between a live log pane and an intermittent crash.

    Reading both pipes concurrently is not optional either — a child that fills the 4 KB stderr
    buffer while the parent is blocked reading stdout deadlocks, and a Next build with warnings
    reaches that point routinely.

    Raises `BuildError` if the command cannot be started, or if it outlives `timeout_seconds`, in
    which case the child is killed first.

    TAGS: build, native-command, stdout, stderr, timeout, error-handling
    """
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            list(argv),
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env) if env is not None else None,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    except OSError as exc:
        raise BuildError(f"could not start {argv[0]!r} in {cwd}: {exc}") from exc

    lines: queue.Queue[tuple[str, str | None]] = queue.Queue()
    for stream, tag in ((process.stdout, _STDOUT), (process.stderr, _STDERR)):
        threading.Thread(target=_pump, args=(stream, tag, lines), daemon=True).start()

    tails = {
        _STDOUT: deque[str](maxlen=max(tail_lines, 1)),
        _STDERR: deque[str](maxlen=max(tail_lines, 1)),
    }
    deadline = started + timeout_seconds
    open_streams = 2

    while open_streams:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate(process)
            raise BuildError(
                f"{argv[0]} did not finish within {timeout_seconds:.0f}s and was killed."
            )
        try:
            tag, line = lines.get(timeout=min(POLL_INTERVAL_SECONDS, max(remaining, 0.01)))
        except queue.Empty:
            continue
        if line is None:
            open_streams -= 1
            continue
        tails[tag].append(line)
        if on_output is not None:
            on_output(line)

    try:
        exit_code = process.wait(timeout=max(deadline - time.monotonic(), 1.0))
    except subprocess.TimeoutExpired as exc:
        _terminate(process)
        raise BuildError(
            f"{argv[0]} closed its output but did not exit within {timeout_seconds:.0f}s "
            "and was killed."
        ) from exc

    return CommandOutcome(
        exit_code=int(exit_code),
        stdout_tail="\n".join(tails[_STDOUT]),
        stderr_tail="\n".join(tails[_STDERR]),
        duration_seconds=time.monotonic() - started,
    )


def run_build(
    project: NextProject,
    on_output: LineCallback | None = None,
    *,
    env: Mapping[str, str] | None = None,
    timeout_seconds: float = DEFAULT_BUILD_TIMEOUT_SECONDS,
) -> BuildResult:
    """
    Build a project with its own package manager and report what the build left behind.

    A build that ran and failed comes back as an unsuccessful `BuildResult`, not an exception: the
    exit code and the tail of both streams are what the operator needs on screen, and losing them
    inside an exception message helps nobody. `BuildError` is reserved for a build that could not
    be attempted — the manifest has gone, the build script is missing, the package manager is not
    installed — and for a child process that had to be killed.

    The standalone directory is examined afterwards rather than assumed, because a project whose
    config lost `output: "standalone"` builds perfectly and produces nothing shippable.

    TAGS: build, nextjs, standalone, native-command, package-manager, result
    """
    root = Path(project.root)
    if not root.is_dir():
        raise BuildError(f"{root} is not a directory, so there is nothing to build.")

    manifest = read_package_json(root)
    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict) or project.build_script not in scripts:
        raise BuildError(
            f"{root / MANIFEST_NAME} defines no {project.build_script!r} script, so "
            f"{' '.join(project.build_argv)} would do nothing."
        )

    argv = list(project.build_argv)
    executable = resolve_executable(argv[0])
    if executable is None:
        raise BuildError(
            f"{argv[0]!r} was not found on PATH. The project's lockfile says it is built with "
            f"{project.package_manager.value}, so install that package manager or open the "
            "project with the one it was locked against."
        )
    argv[0] = executable

    outcome = stream_command(
        argv,
        cwd=root,
        on_output=on_output,
        env=build_environment(env),
        timeout_seconds=timeout_seconds,
    )

    standalone = project.expected_standalone_dir
    produced = standalone.is_dir()
    return BuildResult(
        succeeded=outcome.exit_code == 0,
        duration_seconds=outcome.duration_seconds,
        exit_code=outcome.exit_code,
        command=tuple(argv),
        stdout_tail=outcome.stdout_tail,
        stderr_tail=outcome.stderr_tail,
        standalone_path=standalone if produced else None,
        server_js_present=produced and (standalone / STANDALONE_ENTRY_POINT).is_file(),
    )


def _last_meaningful_line(result: BuildResult) -> str:
    """
    Pick the most useful single line out of a failed build's captured output.

    TAGS: build, failure-messages, presentation
    """
    for tail in (result.stderr_tail, result.stdout_tail):
        for line in reversed(tail.splitlines()):
            if line.strip():
                return line.strip()
    return ""


def build_standalone(
    project: NextProject,
    on_output: LineCallback | None = None,
    *,
    env: Mapping[str, str] | None = None,
    timeout_seconds: float = DEFAULT_BUILD_TIMEOUT_SECONDS,
) -> BuildResult:
    """
    Build a project and insist the result is deployable, raising `BuildError` when it is not.

    The strict counterpart to `run_build`, for the packaging path: everything after this point
    assumes a `server.js` exists, and discovering otherwise while assembling an archive produces a
    far worse error message than refusing here does.

    TAGS: build, nextjs, standalone, validation, errors
    """
    result = run_build(project, on_output, env=env, timeout_seconds=timeout_seconds)
    if result.is_usable:
        return result

    detail = _last_meaningful_line(result)
    message = f"{result.failure_summary} in {project.root}."
    raise BuildError(f"{message} {detail}".strip() if detail else message)

"""
Assemble the three trees a standalone Next.js deployment needs, and pack them into one archive.

`next build` with `output: "standalone"` writes a self-contained server under `.next/standalone`
— and deliberately leaves two things out of it. `.next/static` holds the hashed JS and CSS chunks
every page requests, and `public/` holds the images, fonts and icons the project ships. Neither is
copied into the standalone tree, because Next assumes a CDN might serve them.

Deploy the standalone tree alone and the site starts, answers on its port, passes a health check,
and serves an unstyled page whose every asset returns 404. It is the most common way a Next site
is broken on IIS, and it survives casual testing because the HTML is fine. So the copy is three
separate operations here, and `verify_standalone` runs over the assembled tree afterwards — a
release that lost one of them never reaches an archive.

Copying uses `robocopy` on Windows. `shutil.copytree` is not equivalent: a pnpm standalone tree
contains directory junctions, which Python's copy walks as ordinary directories and mishandles,
while robocopy resolves them into the real files the deployed server needs. Elsewhere the copy
falls back to `copytree` so this module is testable on any machine.

TAGS: build, artifact, standalone, nextjs, junction, windows, sha256, verification
LINKS:
- src/quayside/core/localbuild/nextjs.py — produces the build this module packages
- src/quayside/core/models/project.py — ReleaseArtifact, the digest-carrying result returned here
- src/quayside/core/safety/checks/currency.py — the check that consumes verify_standalone
- src/quayside/core/errors.py — BuildError, raised when a release cannot be assembled
- docs/hosting-httpplatform.md — how the deployed tree is served once it lands
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import zipfile
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path

from quayside.core.errors import BuildError
from quayside.core.models import (
    STANDALONE_ENTRY_POINT,
    NextProject,
    ReleaseArtifact,
    new_release_id,
)

LineCallback = Callable[[str], None]

STATIC_TREE = Path(".next") / "static"
PUBLIC_TREE = Path("public")

# What an assembled release must contain to be worth shipping. `public/` is absent from this list
# on purpose: a project with no static assets legitimately has no `public/` directory, so its
# absence is not evidence of a broken copy the way a missing `.next/static` is.
REQUIRED_ARTIFACTS: tuple[str, ...] = (STANDALONE_ENTRY_POINT, STATIC_TREE.as_posix())

ROBOCOPY = "robocopy"

# /E copies subdirectories including empty ones. The /N* switches silence the per-file log, which
# is tens of thousands of lines for a node_modules tree. /MT:8 is the difference between a two
# minute copy and a ten minute one on that same tree. Junctions are deliberately NOT excluded
# (/XJ): pnpm links dependencies into its store, and the deployed tree has to hold real files.
ROBOCOPY_ARGS: tuple[str, ...] = (
    "/E",
    "/NFL",
    "/NDL",
    "/NJH",
    "/NJS",
    "/NP",
    "/R:1",
    "/W:1",
    "/MT:8",
)

# robocopy reports its work in a bit field: 1 copied, 2 extra files, 4 mismatches. Only 8 and
# above are failures, so a plain non-zero return is success in every ordinary case.
ROBOCOPY_FAILURE_FLOOR = 8

ARCHIVE_SUFFIX = ".zip"

DIGEST_BLOCK_BYTES = 1 << 20

# Deep enough to find a workspace app inside a monorepo standalone tree, shallow enough that the
# scan stays cheap.
NESTED_ENTRY_SEARCH_DEPTH = 4


def _emit(on_output: LineCallback | None, message: str) -> None:
    """
    Hand one progress line to the injected callback, if there is one.

    TAGS: build, presentation
    """
    if on_output is not None:
        on_output(message)


# --------------------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------------------


def verify_standalone(build_root: Path) -> tuple[str, ...]:
    """
    List what an assembled release is missing, empty when it is complete.

    Returns rather than raises, because this same answer has two audiences. The packaging path
    turns a non-empty result into a `BuildError`; the `standalone-build` preflight check turns it
    into a FAIL verdict with the missing names as evidence, and a check that raised would abort
    the whole report instead of contributing one line to it.

    TAGS: build, standalone, verification, safety-check, preflight
    LINKS:
    - src/quayside/core/safety/checks/currency.py — the check that renders this as a verdict
    """
    root = Path(build_root)
    return tuple(name for name in REQUIRED_ARTIFACTS if not (root / name).exists())


def _nested_server_entry(standalone_root: Path) -> Path | None:
    """
    Search a standalone tree for a `server.js` that is not at its root.

    `node_modules` is pruned because packages inside it ship files of that name in quantity, and
    every one of them would be a false positive.

    TAGS: build, standalone, nextjs, traversal
    """
    for dirpath, dirnames, filenames in os.walk(standalone_root):
        current = Path(dirpath)
        depth = len(current.relative_to(standalone_root).parts)
        if depth >= NESTED_ENTRY_SEARCH_DEPTH:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(name for name in dirnames if name != "node_modules")
        if current != standalone_root and STANDALONE_ENTRY_POINT in filenames:
            return current / STANDALONE_ENTRY_POINT
    return None


def find_server_entry(standalone_root: Path) -> Path:
    """
    Return the `server.js` at the root of a standalone tree.

    A monorepo build puts it one or more directories down — `.next/standalone/apps/web/server.js`
    — with `node_modules` hoisted above it, and the whole tree has to travel together for that
    layout to run. Packaging it as though it were flat produces an archive that unpacks with no
    entry point where the deployment expects one, so the nested case is refused by name here
    rather than discovered on the server.

    TAGS: build, standalone, nextjs, validation, errors
    """
    standalone_root = Path(standalone_root)
    entry = standalone_root / STANDALONE_ENTRY_POINT
    if entry.is_file():
        return entry

    nested = _nested_server_entry(standalone_root)
    if nested is not None:
        raise BuildError(
            f"{standalone_root} holds no {STANDALONE_ENTRY_POINT} at its root; the entry point is "
            f"at {nested}. That is a workspace build, whose standalone output has to be deployed "
            "whole with the entry point addressed inside it, which this tool does not do yet. "
            "Build the application as a standalone project instead."
        )
    raise BuildError(
        f"{standalone_root} contains no {STANDALONE_ENTRY_POINT}. The build did not produce "
        'standalone output — check that next.config sets output: "standalone".'
    )


# --------------------------------------------------------------------------------------
# Copying
# --------------------------------------------------------------------------------------


def _copy_with_robocopy(source: Path, destination: Path) -> None:
    """
    Mirror one directory into another with robocopy.

    Output is captured and discarded: it is per-file noise, and the return code is the only part
    that carries information. Anything at or above the failure floor becomes a `BuildError`
    carrying robocopy's own summary, which names the file it could not copy.

    TAGS: build, windows, junction, native-command, errors
    """
    argv = [ROBOCOPY, str(source), str(destination), *ROBOCOPY_ARGS]
    completed = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if completed.returncode >= ROBOCOPY_FAILURE_FLOOR:
        detail = (completed.stdout or completed.stderr or "").strip().splitlines()
        tail = " ".join(line.strip() for line in detail[-3:]) if detail else "no output"
        raise BuildError(
            f"robocopy failed with code {completed.returncode} copying {source} to "
            f"{destination}: {tail}"
        )


def copy_tree(source: Path, destination: Path, *, on_output: LineCallback | None = None) -> None:
    """
    Copy a directory tree, resolving Windows junctions into the files behind them.

    robocopy is used wherever it exists, which on Windows is always. It also copes with paths
    past the 260-character limit, which a traced `node_modules` tree reaches routinely and which
    stops several other copy tools dead. The `copytree` fallback keeps this module runnable — and
    testable — on a machine that has no robocopy, and is correct for any tree without junctions.

    TAGS: build, windows, junction, filesystem, artifact
    """
    source = Path(source)
    if not source.is_dir():
        raise BuildError(f"{source} is not a directory, so there is nothing to copy from it.")

    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)

    if os.name == "nt" and shutil.which(ROBOCOPY) is not None:
        _copy_with_robocopy(source, destination)
    else:
        shutil.copytree(source, destination, dirs_exist_ok=True, symlinks=False)

    _emit(on_output, f"Copied {source} -> {destination}")


# --------------------------------------------------------------------------------------
# Assembling and packing a release
# --------------------------------------------------------------------------------------


def assemble_release(
    project: NextProject,
    staging_root: Path,
    *,
    on_output: LineCallback | None = None,
) -> Path:
    """
    Build the directory that will be deployed, out of the three trees a standalone build produces.

    The order is fixed: the standalone tree first, because it is the one that carries
    `node_modules` and `server.js`, then `.next/static` and `public/` on top of it. Both of the
    latter are separate copies rather than part of the first one, and forgetting either is the
    failure this whole module exists to prevent — the site starts, serves HTML, and returns 404
    for every asset the page asks for.

    `public/` is optional and its absence is reported through the callback rather than treated as
    an error; a project with no images or icons genuinely has no such directory.

    TAGS: build, standalone, nextjs, artifact, filesystem
    """
    root = Path(project.root)
    standalone = project.expected_standalone_dir
    if not standalone.is_dir():
        raise BuildError(
            f"{standalone} does not exist, so this project has not been built with "
            'output: "standalone". Build it before packaging a release.'
        )
    find_server_entry(standalone)

    static_source = root / STATIC_TREE
    if not static_source.is_dir():
        raise BuildError(
            f"{static_source} does not exist. Every page in a Next build requests the hashed "
            "chunks under it, so a release assembled without it serves an unstyled page whose "
            "assets all 404."
        )

    staging_root = Path(staging_root)
    staging_root.mkdir(parents=True, exist_ok=True)

    _emit(on_output, f"Assembling release in {staging_root}")
    copy_tree(standalone, staging_root, on_output=on_output)
    copy_tree(static_source, staging_root / STATIC_TREE, on_output=on_output)

    public_source = root / PUBLIC_TREE
    if public_source.is_dir():
        copy_tree(public_source, staging_root / PUBLIC_TREE, on_output=on_output)
    else:
        _emit(on_output, f"No {PUBLIC_TREE.as_posix()}/ directory in {root}; nothing to copy.")

    missing = verify_standalone(staging_root)
    if missing:
        raise BuildError(
            f"the assembled release in {staging_root} is missing {', '.join(missing)}. "
            "It would deploy a site that starts and serves nothing."
        )
    return staging_root


def file_digest(path: Path) -> str:
    """
    Compute the SHA-256 of a file as it exists on disk.

    Read in blocks because a release archive is routinely hundreds of megabytes, and the digest
    is taken over the written file rather than over the bytes on their way to it — that is the
    number the far side recomputes after the transfer, so it has to describe what actually landed
    on this disk.

    TAGS: artifact, sha256, hashing, verification, transfer
    """
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(DIGEST_BLOCK_BYTES), b""):
            digest.update(block)
    return digest.hexdigest()


def _iter_entries(root: Path) -> Iterator[Path]:
    """
    Walk a tree yielding every directory and file in a stable order.

    Sorted, so two packs of the same tree produce the same archive layout and a digest difference
    means the content differed rather than the walk did.

    TAGS: artifact, filesystem, iteration, normalization
    """
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        current = Path(dirpath)
        for name in dirnames:
            yield current / name
        for name in sorted(filenames):
            yield current / name


def pack_release(
    staging_root: Path,
    archive_path: Path,
    *,
    release_id: str,
    on_output: LineCallback | None = None,
) -> ReleaseArtifact:
    """
    Zip an assembled release and describe it with its size and digest.

    Zip rather than tar because the server side unpacks with `tar.exe`, which is bsdtar on Windows
    Server 2019 and later and reads zip archives natively — and because it is what every operator
    can also open by hand if they have to inspect what was sent.

    The tree is verified again here. The archive is the last artifact anyone inspects before it
    crosses the wire, and packing a broken release is how a missing asset directory reaches a
    production machine.

    TAGS: artifact, standalone, transfer, sha256, release-id
    """
    staging_root = Path(staging_root)
    archive_path = Path(archive_path)

    missing = verify_standalone(staging_root)
    if missing:
        raise BuildError(
            f"{staging_root} is missing {', '.join(missing)}, so there is no complete release "
            "to pack."
        )
    if archive_path.resolve().is_relative_to(staging_root.resolve()):
        raise BuildError(
            f"the archive {archive_path} would be written inside the release tree it is packing."
        )

    archive_path.parent.mkdir(parents=True, exist_ok=True)
    files = 0
    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as bundle:
        for entry in _iter_entries(staging_root):
            bundle.write(entry, entry.relative_to(staging_root).as_posix())
            if entry.is_file():
                files += 1

    artifact = ReleaseArtifact(
        path=archive_path,
        size_bytes=archive_path.stat().st_size,
        sha256=file_digest(archive_path),
        release_id=release_id,
        created_at=datetime.now(timezone.utc),
        source_root=staging_root,
    )
    _emit(
        on_output,
        f"Packed {files} file(s) into {archive_path.name} "
        f"({artifact.size_mb:.1f} MB, sha256 {artifact.short_digest})",
    )
    return artifact


def package_release(
    project: NextProject,
    output_dir: Path,
    *,
    release_id: str | None = None,
    staging_root: Path | None = None,
    on_output: LineCallback | None = None,
) -> ReleaseArtifact:
    """
    Assemble and pack a built project in one call, returning the artifact to transfer.

    The staging tree is kept rather than deleted. It is what an operator compares against the
    server when a deployment behaves oddly, and it costs nothing but disk on a machine that just
    built the thing.

    TAGS: build, artifact, standalone, deployment, release-id
    """
    release = release_id or new_release_id()
    output_dir = Path(output_dir)
    staging = Path(staging_root) if staging_root is not None else output_dir / release

    assemble_release(project, staging, on_output=on_output)
    archive_path = output_dir / f"{release}{ARCHIVE_SUFFIX}"
    return pack_release(staging, archive_path, release_id=release, on_output=on_output)

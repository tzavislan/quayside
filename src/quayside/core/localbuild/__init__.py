"""
The local build pipeline: inspect a Next.js project, build it, and pack the result for transfer.

Everything in this package runs on the operator's own machine, before any transport is opened.
Its job is to turn a repository on disk into one `ReleaseArtifact` — a zip with a SHA-256 — and to
refuse to produce one that would deploy a broken site.

Import from this package rather than from its modules; the split between detection, building and
packaging is an implementation detail.

TAGS: build, nextjs, standalone, artifact, package, re-export
LINKS:
- src/quayside/core/localbuild/README.md — what each module does, and why the copy is three trees
- src/quayside/core/localbuild/nextjs.py — project detection and the streamed build
- src/quayside/core/localbuild/package.py — assembling and packing the release
- src/quayside/core/models/project.py — NextProject, BuildResult and ReleaseArtifact
"""

from quayside.core.localbuild.nextjs import (
    BUILD_ENVIRONMENT,
    BUILD_SCRIPT,
    DEFAULT_BUILD_TIMEOUT_SECONDS,
    LOCKFILES,
    NEXT_CONFIG_NAMES,
    TAIL_LINES,
    CommandOutcome,
    LineCallback,
    build_environment,
    build_standalone,
    declares_standalone_output,
    detect_package_manager,
    detect_project,
    find_next_config,
    read_package_json,
    resolve_executable,
    run_build,
    stream_command,
    strip_js_comments,
)
from quayside.core.localbuild.package import (
    ARCHIVE_SUFFIX,
    PUBLIC_TREE,
    REQUIRED_ARTIFACTS,
    ROBOCOPY_ARGS,
    STATIC_TREE,
    assemble_release,
    copy_tree,
    file_digest,
    find_server_entry,
    pack_release,
    package_release,
    verify_standalone,
)

__all__ = [
    # detecting the project
    "BUILD_SCRIPT",
    "LOCKFILES",
    "NEXT_CONFIG_NAMES",
    "declares_standalone_output",
    "detect_package_manager",
    "detect_project",
    "find_next_config",
    "read_package_json",
    "strip_js_comments",
    # running the build
    "BUILD_ENVIRONMENT",
    "DEFAULT_BUILD_TIMEOUT_SECONDS",
    "TAIL_LINES",
    "CommandOutcome",
    "LineCallback",
    "build_environment",
    "build_standalone",
    "resolve_executable",
    "run_build",
    "stream_command",
    # assembling and packing the release
    "ARCHIVE_SUFFIX",
    "PUBLIC_TREE",
    "REQUIRED_ARTIFACTS",
    "ROBOCOPY_ARGS",
    "STATIC_TREE",
    "assemble_release",
    "copy_tree",
    "file_digest",
    "find_server_entry",
    "pack_release",
    "package_release",
    "verify_standalone",
]

"""
The local side of a deployment: the Next.js project on disk, its build, and the zip that comes
out of it.

Everything here describes work that happens on the operator's machine before anything touches a
server. The only object that crosses the wire is the ReleaseArtifact, and it carries its own
SHA-256 so the far side can prove it received what was sent.

TAGS: nextjs, standalone, build, artifact, value-object
LINKS:
- src/quayside/core/models/deployment.py — Release records an artifact after it lands on a server
- src/quayside/core/models/plan.py — build and package steps are planned against these results
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

# Release directories are named by timestamp so they sort chronologically in Explorer and in a
# plain directory listing, which is how an operator finds "the one from before lunch".
RELEASE_ID_FORMAT = "%Y%m%d-%H%M%S"

STANDALONE_ENTRY_POINT = "server.js"


def new_release_id(moment: datetime | None = None) -> str:
    """
    Mint the timestamp id that names a release directory and its artifact.

    Local time is deliberate: the operator compares this string against their own clock and
    against the server's Explorer window, and a UTC name reads as an hour-off mistake to anyone
    outside that zone.

    TAGS: retention, artifact, deployment
    """
    return (moment or datetime.now()).strftime(RELEASE_ID_FORMAT)


def parse_release_id(release_id: str) -> datetime | None:
    """
    Read a release id back into a datetime, or None when the name is not one of ours.

    Deploy roots collect stray folders, and the retention sweep must never treat one it cannot
    date as a release it is allowed to delete.

    TAGS: retention, deployment, parsing
    """
    try:
        return datetime.strptime(release_id.strip(), RELEASE_ID_FORMAT)
    except (ValueError, TypeError):
        return None


class PackageManager(Enum):
    """
    Which package manager the project uses, detected from its lockfile.

    The manager is not interchangeable: pnpm's symlinked store means a `node_modules` copied
    from a pnpm install is useless anywhere else, which is exactly why the standalone output is
    what gets shipped instead.

    TAGS: nextjs, build, detection, enum
    """

    NPM = "npm"
    PNPM = "pnpm"
    YARN = "yarn"
    BUN = "bun"
    UNKNOWN = "unknown"

    @property
    def lockfile_name(self) -> str:
        """
        The lockfile whose presence identifies this manager.

        TAGS: nextjs, detection
        """
        return {
            PackageManager.NPM: "package-lock.json",
            PackageManager.PNPM: "pnpm-lock.yaml",
            PackageManager.YARN: "yarn.lock",
            PackageManager.BUN: "bun.lockb",
            PackageManager.UNKNOWN: "",
        }[self]

    @property
    def run_command(self) -> tuple[str, ...]:
        """
        The argv prefix that runs a package script with this manager.

        npm needs its `run` verb; the others accept the script name directly.

        TAGS: nextjs, build, command
        """
        if self in (PackageManager.NPM, PackageManager.UNKNOWN):
            return ("npm", "run")
        return (self.value,)

    @property
    def install_command(self) -> tuple[str, ...]:
        """
        The argv that installs dependencies reproducibly from the lockfile.

        TAGS: nextjs, install, command
        """
        return {
            PackageManager.NPM: ("npm", "ci"),
            PackageManager.PNPM: ("pnpm", "install", "--frozen-lockfile"),
            PackageManager.YARN: ("yarn", "install", "--immutable"),
            PackageManager.BUN: ("bun", "install", "--frozen-lockfile"),
            PackageManager.UNKNOWN: ("npm", "install"),
        }[self]


@dataclass(frozen=True, slots=True)
class NextProject:
    """
    A Next.js project on the local disk, inspected but not yet built.

    `has_standalone_output` is the gate for everything downstream. Without
    `output: 'standalone'` in the Next config there is no self-contained server to ship, and the
    only honest fix is a config change in the user's repository — so the flag is surfaced rather
    than worked around.

    TAGS: nextjs, standalone, project, value-object
    """

    root: Path
    package_manager: PackageManager = PackageManager.UNKNOWN
    has_standalone_output: bool = False
    next_config_path: Path | None = None
    package_json_path: Path | None = None
    name: str = ""
    next_version: str = ""
    build_script: str = "build"

    @property
    def display_name(self) -> str:
        """
        The project name from package.json, falling back to its folder name.

        TAGS: project, presentation
        """
        return self.name.strip() or self.root.name

    @property
    def is_deployable(self) -> bool:
        """
        True when the project is configured to produce a standalone server.

        TAGS: nextjs, standalone, preflight
        """
        return self.has_standalone_output

    @property
    def expected_standalone_dir(self) -> Path:
        """
        Where Next writes the standalone output for this project.

        TAGS: nextjs, standalone, build
        """
        return self.root / ".next" / "standalone"

    @property
    def build_argv(self) -> tuple[str, ...]:
        """
        The full command that builds this project with its detected package manager.

        TAGS: nextjs, build, command
        """
        return (*self.package_manager.run_command, self.build_script)


@dataclass(frozen=True, slots=True)
class BuildResult:
    """
    The outcome of one local build, including enough output to explain a failure.

    Only the tail of each stream is retained. A Next build can emit megabytes of warnings, and
    the failure that matters is always at the end; keeping the whole thing would push the log
    into memory and into every exported diagnostic.

    TAGS: build, nextjs, standalone, value-object
    """

    succeeded: bool
    duration_seconds: float = 0.0
    exit_code: int | None = None
    command: tuple[str, ...] = ()
    stdout_tail: str = ""
    stderr_tail: str = ""
    standalone_path: Path | None = None
    server_js_present: bool = False

    @property
    def is_usable(self) -> bool:
        """
        True when the build both succeeded and left behind a standalone server to package.

        A green exit code is not enough: a project whose config lost `output: 'standalone'`
        builds perfectly and produces nothing shippable.

        TAGS: build, standalone, preflight
        """
        return self.succeeded and self.standalone_path is not None and self.server_js_present

    @property
    def server_js_path(self) -> Path | None:
        """
        The standalone entry point that HttpPlatformHandler will be pointed at.

        TAGS: standalone, httpplatform, build
        """
        if self.standalone_path is None:
            return None
        return self.standalone_path / STANDALONE_ENTRY_POINT

    @property
    def failure_summary(self) -> str:
        """
        A short reason the build is unusable, empty when it is fine.

        TAGS: build, failure-messages, presentation
        """
        if self.is_usable:
            return ""
        if not self.succeeded:
            code = "unknown" if self.exit_code is None else str(self.exit_code)
            return f"Build failed with exit code {code}"
        if self.standalone_path is None:
            return "Build produced no .next/standalone directory"
        return f"Standalone output is missing {STANDALONE_ENTRY_POINT}"


@dataclass(frozen=True, slots=True)
class ReleaseArtifact:
    """
    The zipped payload of one build, ready to be transferred.

    The digest is computed over the file as written and is what the server-side verify step
    recomputes; the release id ties the archive to the directory it will be unpacked into.

    TAGS: artifact, transfer, deployment, value-object
    """

    path: Path
    size_bytes: int
    sha256: str
    release_id: str
    created_at: datetime | None = None
    source_root: Path | None = None

    @property
    def size_mb(self) -> float:
        """
        Artifact size in megabytes, for the transfer estimate shown in the UI.

        TAGS: artifact, transfer, presentation
        """
        return self.size_bytes / (1024**2)

    @property
    def short_digest(self) -> str:
        """
        The first twelve hex characters of the digest, which is what fits in a log line.

        TAGS: artifact, presentation
        """
        return self.sha256[:12]

    @property
    def timestamp(self) -> datetime | None:
        """
        When this release was minted, read back from its id.

        TAGS: artifact, retention, deployment
        """
        return parse_release_id(self.release_id)

    def matches_digest(self, digest: str) -> bool:
        """
        True when a digest reported by the server equals this artifact's, ignoring case.

        TAGS: artifact, verification
        """
        return bool(digest) and digest.strip().lower() == self.sha256.strip().lower()

    @property
    def created_at_utc(self) -> datetime | None:
        """
        The creation time normalised to UTC for comparison against server timestamps.

        TAGS: artifact, normalization
        """
        if self.created_at is None:
            return None
        if self.created_at.tzinfo is None:
            return self.created_at.replace(tzinfo=timezone.utc)
        return self.created_at.astimezone(timezone.utc)

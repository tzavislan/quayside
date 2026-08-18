"""
quayside — a safety-first deployment tool for putting Next.js sites on Windows Server and IIS.

The root package exposes the version and nothing else. It deliberately imports no subpackage, so
that reading the version, or importing anything under `quayside.core`, never drags in Qt.

TAGS: package, version, entry-point, architecture
LINKS:
- src/quayside/core/ — the deployment engine, which never imports Qt
- CODING_RULES.md — the conventions every module in this package follows
- pyproject.toml — the distribution metadata this version is read from when installed
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version

# Falls back to the literal when running from a source checkout that was never installed, which
# is the normal state during development.
try:
    __version__ = _distribution_version("quayside")
except PackageNotFoundError:  # pragma: no cover - only hit outside an installed environment
    __version__ = "0.1.0"

__all__ = ["__version__"]

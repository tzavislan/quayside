"""
The transport package: one contract, several channels, one public name for each of them.

Callers import from this package rather than from its modules, so a transport can move, be
renamed, or gain a dependency without a repo-wide edit. `Transport` and `ExecResult` are the
contract, `build_encoded_command` is the payload builder every channel funnels through.

The concrete channels are resolved lazily through a module-level `__getattr__`. Two reasons, and
neither is stylistic. The first is dependency weight: importing this package must not drag in
paramiko and pypsrp for a caller that only wanted to type-annotate a `Transport`, and the meta
suite in particular imports core modules on machines where the optional extras may not be
installed. The second is ordering: the channels are being written after this contract, and a
package that lists its full surface up front means each one drops into place as its module
appears, with no edit here and no window during which half the surface is missing. A name whose
module does not exist yet raises `AttributeError` naming the module that owes it, which is a
readable answer rather than an import traceback from three frames down.

TAGS: transport, remoting, package, re-export, detection
LINKS:
- src/quayside/core/transport/base.py — Transport and ExecResult, the contract itself
- src/quayside/core/transport/encoded.py — build_encoded_command, the -EncodedCommand builder
- src/quayside/core/transport/README.md — what each channel is for and when to choose it
- docs/architecture.md — section 4, why there is more than one implementation
"""

from __future__ import annotations

import importlib
from typing import Any

from quayside.core.transport.base import ExecResult, Transport
from quayside.core.transport.encoded import build_encoded_command

__all__ = [
    "ExecResult",
    "NativeSshTransport",
    "ParamikoSshTransport",
    "PsrpWinRmTransport",
    "Transport",
    "build_encoded_command",
    "detect_transport",
]

# Public name -> the module that must define it. This table is the contract between this package
# and the modules that implement the channels: whoever writes one of them defines the name here
# in the module named here, and it becomes importable from the package with no change to this
# file.
_LAZY_EXPORTS = {
    "ParamikoSshTransport": "quayside.core.transport.ssh_paramiko",
    "NativeSshTransport": "quayside.core.transport.ssh_native",
    "PsrpWinRmTransport": "quayside.core.transport.winrm_pypsrp",
    "detect_transport": "quayside.core.transport.detect",
}


def __getattr__(name: str) -> Any:
    """
    Import a channel module the first time one of its names is asked for.

    The resolved object is cached in the module globals, so this runs once per name and every
    later access is an ordinary attribute lookup.

    A `ModuleNotFoundError` naming the channel module itself means that channel is not written
    yet, and is reported as an `AttributeError` saying which module owes the name. Any other
    `ModuleNotFoundError` — paramiko missing, pypsrp missing — is re-raised untouched, because
    "install the dependency" and "the file does not exist" are different problems and collapsing
    them would send the reader looking in the wrong place.

    TAGS: transport, package, re-export, imports
    """
    module_name = _LAZY_EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name != module_name:
            raise
        raise AttributeError(
            f"{name!r} is declared by {__name__} but {module_name} does not exist yet"
        ) from exc
    value = getattr(module, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(__all__)

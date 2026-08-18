"""
The simulated Windows server: why the test suite, the demo mode and CI need no real VPS.

A `VirtualServer` models one Windows web host — IIS sites and pools, HTTP.sys URL groups and
reservations, the listening-socket table, Node installations and a filesystem with working
junctions. A `SimulatedTransport` implements the same `Transport` contract the SSH and WinRM
channels implement and answers out of that model, so the inventory runner, every preflight check
and every executor step drive it with no branch in the calling code.

It is a *model*, not a mock. State persists and a mutation is visible to every later command,
which is the only reason a rollback test proves anything: a mock answering each call from a canned
table would let a rollback that undid nothing pass, because nothing it did was ever observable.

Import from this package rather than from its modules. The internal split — errors, filesystem,
IIS objects, HTTP.sys tables, the server, the transport, the scenarios — is an arrangement of one
idea, and `virtual_server.py` re-exports the value objects it used to define so an older import
path still resolves.

TAGS: test-infrastructure, iis, http-sys, filesystem, transport, fixtures, package, re-export
LINKS:
- src/quayside/core/simulator/README.md — what each module holds and how to extend the vocabulary
- src/quayside/core/simulator/virtual_server.py — the model everything else is arranged around
- src/quayside/core/simulator/fake_transport.py — the Transport implementation over that model
- src/quayside/core/simulator/scenarios.py — the named estates and the failure-injection rules
- src/quayside/core/transport/base.py — the contract SimulatedTransport implements
"""

from quayside.core.simulator.errors import (
    ForbiddenCommandError,
    ServerRefusal,
    SimulatorError,
    UnknownCommandError,
)
from quayside.core.simulator.fake_transport import (
    CommandHandler,
    SimulatedTransport,
    split_commands,
)
from quayside.core.simulator.filesystem import (
    DIRECTORY,
    FILE,
    JUNCTION,
    VirtualFile,
    VirtualFilesystem,
    normalize_path,
)
from quayside.core.simulator.http_sys import (
    HttpSysState,
    ListeningSocket,
    NodeInstall,
    UrlAcl,
    UrlGroup,
    url_port,
)
from quayside.core.simulator.iis_objects import (
    STARTED,
    STOPPED,
    UNKNOWN,
    WEB_CONFIG_NAME,
    VirtualAppPool,
    VirtualBinding,
    VirtualSite,
    empty_web_config,
    read_handlers,
    read_web_config,
)
from quayside.core.simulator.scenarios import (
    CHANNEL,
    REFUSAL,
    TIMEOUT,
    FailureInjector,
    FailureRule,
    Scenario,
    ScenarioNotFoundError,
    available_scenarios,
    build_server,
    capture_root,
    load_scenario,
)
from quayside.core.simulator.virtual_server import SCHEMA_VERSION, VirtualServer

__all__ = [
    # the model
    "SCHEMA_VERSION",
    "VirtualServer",
    # IIS objects and their run states
    "STARTED",
    "STOPPED",
    "UNKNOWN",
    "WEB_CONFIG_NAME",
    "VirtualAppPool",
    "VirtualBinding",
    "VirtualSite",
    "empty_web_config",
    "read_handlers",
    "read_web_config",
    # the filesystem
    "DIRECTORY",
    "FILE",
    "JUNCTION",
    "VirtualFile",
    "VirtualFilesystem",
    "normalize_path",
    # HTTP.sys, sockets and Node
    "HttpSysState",
    "ListeningSocket",
    "NodeInstall",
    "UrlAcl",
    "UrlGroup",
    "url_port",
    # the transport
    "CommandHandler",
    "SimulatedTransport",
    "split_commands",
    # named estates and failure injection
    "CHANNEL",
    "REFUSAL",
    "TIMEOUT",
    "FailureInjector",
    "FailureRule",
    "Scenario",
    "ScenarioNotFoundError",
    "available_scenarios",
    "build_server",
    "capture_root",
    "load_scenario",
    # errors
    "ForbiddenCommandError",
    "ServerRefusal",
    "SimulatorError",
    "UnknownCommandError",
]

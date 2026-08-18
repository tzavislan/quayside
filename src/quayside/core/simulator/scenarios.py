"""
The named servers tests and the demo mode run against, and the way a test makes one of them fail.

Two things live here because they are the same concern: what shape of estate a run meets, and what
goes wrong while it is running. A scenario is a seed document plus a name; a `FailureInjector` is a
small set of rules saying "fail the second command matching this, and nothing else". Together they
are the whole configuration surface of a simulated run, so a test that wants a partially applied
deployment writes two lines rather than monkey-patching a transport.

`crowded` is the important one, and it is a real capture rather than an invention. Nine sites, two
of them both claiming `*:80:api.alpha-example.com` with one `Stopped`, six ARR-proxied sites on
loopback ports that appear in no binding table, a site whose run state `appcmd` would not report,
and no `httpPlatformHandler` module registered at all. A hand-written fixture contains only the
cases its author already thought of, which is exactly the set the code already handles.

Captures are read from `tests/fixtures/inventory/`, which is present because this project is
distributed from source. An installed copy without the repository beside it still has the
synthesized scenarios; a missing capture raises rather than falling back to something emptier,
because a scenario that silently degraded into a bare server would turn every conflict assertion
into a pass.

TAGS: test-infrastructure, fixtures, inventory, scenario, port-conflict, arr, failure-messages
LINKS:
- src/quayside/core/simulator/virtual_server.py — the model each scenario document is loaded into
- src/quayside/core/simulator/fake_transport.py — consumes a FailureInjector and a built server
- src/quayside/core/simulator/errors.py — SimulatorError, which ScenarioNotFoundError extends
- tests/fixtures/inventory/crowded_server.json — the capture behind the `crowded` scenario
- tests/fixtures/inventory/README.md — why the primary fixture comes from a production estate
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from quayside.core.simulator.errors import SimulatorError
from quayside.core.simulator.virtual_server import SCHEMA_VERSION, VirtualServer

__all__ = [
    "CHANNEL",
    "FIXTURE_SUFFIX",
    "REFUSAL",
    "SCENARIO_DIR_VARIABLE",
    "TIMEOUT",
    "FailureInjector",
    "FailureRule",
    "Scenario",
    "ScenarioNotFoundError",
    "available_scenarios",
    "build_server",
    "capture_root",
    "load_scenario",
]

# How a rule makes its command fail. A refusal is the ordinary case — the server ran the command
# and said no — and the other two are the failures that leave the engine with no answer at all,
# which are the ones a rollback path is least often tested against.
REFUSAL = "refusal"
CHANNEL = "channel"
TIMEOUT = "timeout"

_KINDS = frozenset({REFUSAL, CHANNEL, TIMEOUT})

# A capture named `crowded_server.json` is the scenario `crowded`.
FIXTURE_SUFFIX = "_server.json"

# Overrides where captures are read from, for a checkout laid out differently or a private estate
# of captures kept outside the repository.
SCENARIO_DIR_VARIABLE = "QUAYSIDE_SCENARIO_DIR"

_DEFAULT_CAPTURE_RELATIVE = Path("tests") / "fixtures" / "inventory"


class ScenarioNotFoundError(SimulatorError):
    """
    A scenario was asked for by a name nothing supplies.

    A `SimulatorError` rather than a `KeyError` for the same reason everything else in that family
    is: it must not be caught by any handler in the engine and reported as a server problem. The
    message names every scenario that does exist and the directory that was searched, because the
    usual cause is a checkout without its fixtures rather than a typo.

    TAGS: test-infrastructure, fixtures, errors, enforcement
    """


@dataclass
class FailureRule:
    """
    One instruction of the form "fail the Nth command matching this pattern".

    `pattern` is a regular expression searched, case-insensitively, against each command as the
    transport is about to run it — not against the whole script — so counting matches the way a
    reader counts them. `occurrence` is 1-based; 0 means every match, which is how a permanently
    broken operation is modelled rather than a transient one.

    Each rule counts for itself. `matched` is how many commands the pattern has seen and `fired`
    is how many of those it actually failed, and a test asserting "nowhere else" reads the second
    number rather than reconstructing it from the transport's command log.

    TAGS: test-infrastructure, failure-messages, regression, validation
    """

    pattern: str
    occurrence: int = 1
    kind: str = REFUSAL
    exit_code: int = 1
    message: str = ""
    matched: int = 0
    fired: int = 0

    def __post_init__(self) -> None:
        if self.kind not in _KINDS:
            raise SimulatorError(
                f"Unknown failure kind {self.kind!r}. Use one of: {', '.join(sorted(_KINDS))}."
            )
        if self.occurrence < 0:
            raise SimulatorError(
                f"occurrence must be 0 (every match) or a 1-based position, not {self.occurrence}."
            )

    def matches(self, command: str) -> bool:
        """
        Report whether this rule's pattern appears anywhere in a command.

        TAGS: test-infrastructure, validation
        """
        return re.search(self.pattern, command, re.IGNORECASE) is not None

    def fires_on(self, match_number: int) -> bool:
        """
        Report whether the match just counted is the one this rule was asked to fail.

        TAGS: test-infrastructure, validation
        """
        return self.occurrence == 0 or match_number == self.occurrence

    def detail(self) -> str:
        """
        The text this failure reports, defaulting to something that names the rule that caused it.

        A default rather than an empty message because an operator — or the next reader of a test
        failure — otherwise sees a bare non-zero exit with no explanation, which is precisely the
        diagnosis problem the simulator exists to make easy.

        TAGS: test-infrastructure, failure-messages
        """
        if self.message:
            return self.message
        position = "every match" if self.occurrence == 0 else f"match {self.occurrence}"
        return (
            f"Injected {self.kind} failure: the simulator was configured to fail {position} of "
            f"the pattern {self.pattern!r}."
        )


@dataclass
class FailureInjector:
    """
    A set of failure rules, and the record of which ones actually fired.

    The record is half the point. A test that injects a failure into the third `appcmd add site`
    wants two assertions: that the failure happened where it was asked for, and that nothing else
    failed. `fired` and `pending` answer both, so an injector that silently never matched — the
    way a typo in a pattern would produce — cannot leave a green test behind.

    TAGS: test-infrastructure, failure-messages, rollback, regression
    """

    rules: list[FailureRule] = field(default_factory=list)
    firings: list[tuple[str, FailureRule]] = field(default_factory=list)

    def fail_nth(
        self,
        pattern: str,
        occurrence: int = 1,
        *,
        kind: str = REFUSAL,
        exit_code: int = 1,
        message: str = "",
    ) -> FailureRule:
        """
        Fail the `occurrence`-th command matching `pattern`, and no other.

        TAGS: test-infrastructure, failure-messages
        """
        rule = FailureRule(pattern=pattern, occurrence=occurrence, kind=kind,
                           exit_code=exit_code, message=message)
        self.rules.append(rule)
        return rule

    def fail_every(self, pattern: str, *, kind: str = REFUSAL, exit_code: int = 1,
                   message: str = "") -> FailureRule:
        """
        Fail every command matching `pattern` — an operation that is broken rather than flaky.

        TAGS: test-infrastructure, failure-messages
        """
        return self.fail_nth(pattern, 0, kind=kind, exit_code=exit_code, message=message)

    def consider(self, command: str) -> FailureRule | None:
        """
        Count this command against every rule and return the first one it makes fire.

        Counting happens for every matching rule even after one has fired, so two rules watching
        overlapping patterns stay independently accurate — a count that depended on whether an
        earlier rule had already fired would make "the second matching command" mean something
        different depending on the order the rules were added. Only one rule can fail a given
        command, and that is the first one added.

        TAGS: test-infrastructure, failure-messages, invariant
        """
        firing: FailureRule | None = None
        for rule in self.rules:
            if not rule.matches(command):
                continue
            rule.matched += 1
            if firing is None and rule.fires_on(rule.matched):
                rule.fired += 1
                firing = rule
        if firing is not None:
            self.firings.append((command, firing))
        return firing

    @property
    def fired(self) -> tuple[FailureRule, ...]:
        """
        Every rule that has failed at least one command, in the order the failures happened.

        TAGS: test-infrastructure, result
        """
        return tuple(rule for _, rule in self.firings)

    @property
    def pending(self) -> tuple[FailureRule, ...]:
        """
        Rules that have never fired — the ones whose pattern may simply match nothing at all.

        TAGS: test-infrastructure, validation, enforcement
        """
        return tuple(rule for rule in self.rules if rule.fired == 0)

    def reset(self) -> None:
        """
        Forget every count and every firing, keeping the rules.

        TAGS: test-infrastructure
        """
        for rule in self.rules:
            rule.matched = 0
            rule.fired = 0
        self.firings.clear()


@dataclass(frozen=True)
class Scenario:
    """
    One named estate: a collector document, and a sentence saying what makes it worth running.

    TAGS: test-infrastructure, fixtures, inventory, scenario
    """

    name: str
    summary: str
    document: dict[str, Any]
    source: str = "built-in"

    def build(self) -> VirtualServer:
        """
        Load this scenario into a fresh model, so two builds never share mutable state.

        TAGS: test-infrastructure, factory, inventory
        """
        return VirtualServer.from_inventory_document(self.document)


def capture_root() -> Path:
    """
    The directory sanitized captures are read from.

    `QUAYSIDE_SCENARIO_DIR` wins when it is set. Otherwise the repository root is found by walking
    up from this file for a `pyproject.toml`, which works because this project is distributed from
    source — an installed wheel with no checkout beside it simply finds nothing there, and the
    synthesized scenarios still load.

    TAGS: test-infrastructure, fixtures, repository-layout, filesystem
    """
    override = os.environ.get(SCENARIO_DIR_VARIABLE, "").strip()
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    for candidate in here.parents:
        if (candidate / "pyproject.toml").is_file():
            return candidate / _DEFAULT_CAPTURE_RELATIVE
    return here.parent / _DEFAULT_CAPTURE_RELATIVE


def _capture_names() -> dict[str, Path]:
    """
    Map every capture in the fixture directory to the scenario name it supplies.

    TAGS: test-infrastructure, fixtures, discovery
    """
    root = capture_root()
    if not root.is_dir():
        return {}
    return {
        path.name[: -len(FIXTURE_SUFFIX)]: path
        for path in sorted(root.glob(f"*{FIXTURE_SUFFIX}"))
    }


def available_scenarios() -> tuple[str, ...]:
    """
    Every scenario name that can be loaded right now, synthesized and captured together.

    TAGS: test-infrastructure, fixtures, discovery
    """
    return tuple(sorted({*_BUILT_IN_SUMMARIES, *_capture_names()}))


def load_scenario(name: str) -> Scenario:
    """
    Look up one scenario by name, refusing rather than substituting when it is missing.

    A capture on disk wins over a synthesized document of the same name, so replacing a built-in
    with a real capture of the same estate is a matter of dropping the file in.

    TAGS: test-infrastructure, fixtures, inventory, lookup
    """
    key = name.strip().lower()
    captures = _capture_names()
    if key in captures:
        path = captures[key]
        document = json.loads(path.read_text(encoding="utf-8"))
        summary = _BUILT_IN_SUMMARIES.get(key, f"Captured estate from {path.name}.")
        return Scenario(name=key, summary=summary, document=document, source=str(path))
    if key in _BUILT_IN_SUMMARIES:
        return Scenario(name=key, summary=_BUILT_IN_SUMMARIES[key],
                        document=_BUILT_IN_BUILDERS[key]())
    raise ScenarioNotFoundError(
        f"No scenario named {name!r}. Available: {', '.join(available_scenarios()) or 'none'}. "
        f"Captures are read from {capture_root()} (override with {SCENARIO_DIR_VARIABLE}); a "
        f"capture must be named <scenario>{FIXTURE_SUFFIX}."
    )


def build_server(name: str) -> VirtualServer:
    """
    Load a scenario and return the model built from it — the one-line form tests use.

    TAGS: test-infrastructure, fixtures, factory
    """
    return load_scenario(name).build()


def _bare_document(host: str, *, modules: list[dict[str, str]],
                   node_installs: list[dict[str, str]]) -> dict[str, Any]:
    """
    The collector document a freshly provisioned IIS box produces, with nothing deployed on it.

    Default Web Site and DefaultAppPool are present because a real IIS installation has them, and
    a scenario that pretended otherwise would let a plan pass that collides with them on a real
    server. Port 80 and 443 appear in the excluded ranges because HTTP.sys reserves them on every
    machine running IIS — a check that read that as a conflict would fail on every server.

    TAGS: test-infrastructure, fixtures, inventory, iis, defaults
    """
    return {
        "schemaVersion": SCHEMA_VERSION,
        "collectedAt": "2026-01-01T00:00:00Z",
        "collector": {
            "scriptVersion": "1.0.0", "elevated": True, "psVersion": "5.1.26100.2161",
            "psEdition": "Desktop", "hostName": host,
            "osVersion": "Microsoft Windows Server 2025 Standard 10.0.26100",
            "is64BitProcess": True,
        },
        "errors": [],
        "iis": {
            "installed": True, "version": "10.0",
            "sites": [{
                "id": 1, "name": "Default Web Site", "state": "Started",
                "physicalPath": "C:\\inetpub\\wwwroot", "appPool": "DefaultAppPool",
                "bindings": [{"protocol": "http", "bindingInformation": "*:80:", "ip": "*",
                              "port": 80, "hostHeader": "", "sslFlags": 0,
                              "certThumbprint": None}],
                "applications": [{"path": "/", "appPool": "DefaultAppPool",
                                  "physicalPath": "C:\\inetpub\\wwwroot"}],
                "vdirs": [{"path": "/", "physicalPath": "C:\\inetpub\\wwwroot"}],
                "webConfig": {"present": False, "parseError": None, "hostingPattern": "unknown",
                              "handlers": [], "proxyTargets": [],
                              "httpPlatform": {"processPath": None, "arguments": None,
                                               "envPort": None}},
            }],
            "appPools": [{"name": "DefaultAppPool", "state": "Started",
                          "managedRuntimeVersion": "v4.0", "managedPipelineMode": "Integrated",
                          "identityType": "ApplicationPoolIdentity", "userName": "",
                          "enable32BitAppOnWin64": False}],
            "globalModules": modules,
            "arr": {"installed": False, "proxyEnabled": False},
            "serverLevelRewrite": {"allowedServerVariables": [], "globalRules": []},
            "configBackups": [],
        },
        "ssl": {"httpSysBindings": [], "certificates": []},
        "ports": {
            "iisBindingPorts": [{"port": 80, "hostHeader": "", "siteName": "Default Web Site",
                                 "siteState": "Started"}],
            "httpSysUrlGroups": [{"url": "HTTP://+:80/", "pid": 4, "processName": "System"}],
            "urlAcls": [{"url": "http://+:80/Temporary_Listen_Addresses/",
                         "users": ["\\Everyone"]}],
            "tcpListeners": [{"address": "0.0.0.0", "port": 80, "pid": 4,
                              "processName": "System", "commandLine": ""}],
            "excludedPortRanges": [{"start": 80, "end": 80}, {"start": 443, "end": 443}],
        },
        "node": {"onPath": None, "msiInstalls": [], "nvm": None,
                 "toolOwnedInstalls": node_installs, "processes": [], "services": [],
                 "pm2": None},
        "system": {
            "disks": [{"drive": "C:", "freeBytes": 64 * 1024**3, "totalBytes": 128 * 1024**3}],
            "tar": {"present": True, "path": "C:\\WINDOWS\\system32\\tar.exe"},
            "openssh": {"sshdState": "Running", "defaultShell": None},
            "winrm": {"listening": True, "httpsListener": False},
        },
    }


_BASE_MODULES = [
    {"name": "HttpLoggingModule", "image": "C:\\WINDOWS\\System32\\inetsrv\\loghttp.dll"},
    {"name": "StaticFileModule", "image": "C:\\WINDOWS\\System32\\inetsrv\\static.dll"},
    {"name": "DefaultDocumentModule", "image": "C:\\WINDOWS\\System32\\inetsrv\\defdoc.dll"},
    {"name": "AnonymousAuthenticationModule",
     "image": "C:\\WINDOWS\\System32\\inetsrv\\authanon.dll"},
]

_HTTP_PLATFORM_MODULE = {
    "name": "httpPlatformHandler",
    "image": "C:\\Program Files\\IIS\\HttpPlatformHandler\\httpplatformhandler.dll",
}


def _empty_document() -> dict[str, Any]:
    """
    A bare IIS box with no HttpPlatformHandler — the server before anyone prepared it.

    The missing module is deliberate. HttpPlatformHandler ships as a separate MSI, so a real fresh
    server does not have it, and a deployment onto one has to cross the server-global install gate
    rather than assume its way past it.

    TAGS: test-infrastructure, fixtures, httpplatform, gate
    """
    return _bare_document("WIN-EMPTY01", modules=list(_BASE_MODULES), node_installs=[])


def _ready_document() -> dict[str, Any]:
    """
    The same bare box after preparation: HttpPlatformHandler registered, a tool-owned Node pinned.

    TAGS: test-infrastructure, fixtures, httpplatform, node, runtime
    """
    return _bare_document(
        "WIN-READY01",
        modules=[*_BASE_MODULES, dict(_HTTP_PLATFORM_MODULE)],
        node_installs=[{"path": "C:\\ProgramData\\quayside\\node\\v20.11.1\\node.exe",
                        "version": "20.11.1", "source": "toolOwned"}],
    )


_BUILT_IN_BUILDERS = {
    "empty": _empty_document,
    "ready": _ready_document,
}

_BUILT_IN_SUMMARIES = {
    "crowded": (
        "Nine sites captured from a production Windows Server 2025 host: two of them both bind "
        "*:80:api.alpha-example.com with one Stopped, six are ARR-proxied onto loopback ports "
        "3000, 3001, 5000, 5050, 5100 and 41236, one reports its run state as Unknown, and "
        "httpPlatformHandler is not registered at all."
    ),
    "empty": (
        "A freshly provisioned IIS box: Default Web Site, DefaultAppPool, and no "
        "HttpPlatformHandler, so a deployment onto it must cross the server-global install gate."
    ),
    "ready": (
        "The bare box after preparation — HttpPlatformHandler registered and a tool-owned Node "
        "20.11.1 pinned by absolute path, which is the happy path for a first deployment."
    ),
}

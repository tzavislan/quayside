"""
The two checks that ask whether the machinery this deployment depends on is already on the box.

Both have the same shape, and it is the shape that matters more than either check: a missing
prerequisite is a FAIL *only because the alternative is installing it silently*. The
HttpPlatformHandler MSI restarts IIS, which drops connections for all nine sites on this server;
a Node runtime is new software on somebody's machine. So the assertions below come in pairs —
absent and refused, then absent and gated — and the pairs are what prove that the gate is the only
way through and that an unrelated gate does not open it.

The crowded-server fixture is the FAIL case for `module-httpplatform` as it stands: the real
server has forty-two global modules and HttpPlatformHandler is not among them.

TAGS: unit-tests, safety, preflight, httpplatform, global-module, node, nvm, gate, veto
LINKS:
- src/quayside/core/safety/checks/capability.py — the module under test
- src/quayside/core/safety/gates.py — the gate definitions whose ids unlock these two checks
- tests/fixtures/inventory/crowded_server.json — the real server, which lacks the handler
- docs/safety-model.md — section 3, "Platform capability", the WARN/FAIL spec asserted here
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from quayside.core.inventory import parse_inventory
from quayside.core.models import (
    CheckResult,
    DeploymentSpec,
    GateId,
    GlobalModule,
    InventorySnapshot,
    NodeRuntimeInfo,
    Severity,
)
from quayside.core.safety.checks.base import CheckContext
from quayside.core.safety.checks.capability import (
    check_module_httpplatform,
    check_node_runtime,
)
from quayside.core.safety.ownership import OwnershipRegistry

SERVER = "vps-1"

HANDLER = GlobalModule(
    name="httpPlatformHandler",
    image="%windir%\\System32\\inetsrv\\httpplatformhandler.dll",
)

# Where the tool puts its own interpreter: a directory it owns, named absolutely, so nothing
# anybody does to PATH or to the global nvm symlink can change what this site runs.
TOOL_OWNED_NODE = (("C:\\ProgramData\\quayside\\node\\v22.20.0", "22.20.0"),)


@pytest.fixture(scope="module")
def snapshot(repo_root: Path) -> InventorySnapshot:
    """
    The real nine-site server, parsed once for the whole module.

    TAGS: unit-tests, fixtures, snapshot, inventory
    """
    document = json.loads(
        (repo_root / "tests" / "fixtures" / "inventory" / "crowded_server.json").read_text(
            encoding="utf-8"
        )
    )
    return parse_inventory(document, server_profile_id=SERVER)


def make_context(
    snapshot: InventorySnapshot,
    *,
    node_version: str = "",
    gates: frozenset[str] = frozenset(),
) -> CheckContext:
    """
    A context around one snapshot, with the requested runtime version and the granted gates.

    TAGS: unit-tests, fixtures, preflight, gate
    """
    spec = DeploymentSpec(
        server_profile_id=SERVER,
        site_name="zavventures",
        app_pool_name="zavventures-pool",
        deploy_root=Path(r"C:\sites\zavventures"),
        node_version=node_version,
    )
    return CheckContext(
        spec=spec,
        snapshot=snapshot,
        ownership=OwnershipRegistry(SERVER),
        confirmed_gates=gates,
    )


def evidence(result: CheckResult) -> dict[str, str]:
    """
    A result's evidence rows as a mapping, so a test can name one fact instead of matching prose.

    TAGS: unit-tests, evidence, preflight
    """
    return {row.label: row.detail for row in result.evidence}


def with_modules(snapshot: InventorySnapshot, *extra: GlobalModule) -> InventorySnapshot:
    """
    The same snapshot with more global modules registered.

    TAGS: unit-tests, fixtures, global-module
    """
    return replace(snapshot, global_modules=(*snapshot.global_modules, *extra))


def with_node(snapshot: InventorySnapshot, runtime: NodeRuntimeInfo) -> InventorySnapshot:
    """
    The same snapshot with a different Node picture on the server.

    TAGS: unit-tests, fixtures, node, runtime
    """
    return replace(snapshot, node_runtime=runtime)


# --------------------------------------------------------------------------------------
# module-httpplatform
# --------------------------------------------------------------------------------------


def test_the_real_server_fails_because_the_handler_is_not_installed(
    snapshot: InventorySnapshot,
) -> None:
    """
    The fixture is a live server that has never hosted a Node site, so the handler is absent.

    TAGS: unit-tests, preflight, httpplatform, global-module, veto
    """
    assert not any(
        "httpplatform" in module.name.casefold() for module in snapshot.global_modules
    )

    result = check_module_httpplatform(make_context(snapshot))
    assert result.severity is Severity.FAIL
    assert result.name == "module-httpplatform"
    assert int(evidence(result)["globalModules"]) == len(snapshot.global_modules)
    assert "maintenance-window" in result.remediation


def test_the_maintenance_window_gate_turns_the_refusal_into_a_pass(
    snapshot: InventorySnapshot,
) -> None:
    """
    The install restarts IIS, dropping connections for every site on the box. That is a fine thing
    to do at 6am by arrangement and a terrible thing to do because a tool decided to, so the gate
    is the only route from FAIL to PASS here.

    TAGS: unit-tests, preflight, httpplatform, gate, approval
    """
    gated = frozenset({GateId.MAINTENANCE_WINDOW_MODULE_INSTALL.value})
    result = check_module_httpplatform(make_context(snapshot, gates=gated))

    assert result.severity is Severity.PASS
    assert evidence(result)["gate"] == GateId.MAINTENANCE_WINDOW_MODULE_INSTALL.value


@pytest.mark.parametrize(
    "gate",
    [
        GateId.NODE_RUNTIME_INSTALL,
        GateId.ARR_PROXY_ENABLE,
        GateId.EXISTING_SITE_ADOPTION,
        GateId.SHARED_APP_POOL_CHANGE,
    ],
)
def test_some_other_confirmed_gate_does_not_authorise_the_install(
    snapshot: InventorySnapshot, gate: GateId
) -> None:
    """
    Consent is per-gate. Agreeing to one consequential act is not agreeing to a different one.

    TAGS: unit-tests, preflight, httpplatform, gate, veto, safety
    """
    result = check_module_httpplatform(make_context(snapshot, gates=frozenset({gate.value})))
    assert result.severity is Severity.FAIL


@pytest.mark.parametrize(
    "name", ["httpPlatformHandler", "HTTPPLATFORMHANDLER", "httpplatformhandler"]
)
def test_an_installed_handler_passes_whatever_its_casing(
    snapshot: InventorySnapshot, name: str
) -> None:
    """
    IIS spells this module's name inconsistently across its own tooling, so the match is folded.

    TAGS: unit-tests, preflight, httpplatform, global-module
    """
    installed = with_modules(snapshot, replace(HANDLER, name=name))
    result = check_module_httpplatform(make_context(installed))

    assert result.severity is Severity.PASS
    assert evidence(result)["image"] == HANDLER.image


def test_an_installed_handler_needs_no_gate(snapshot: InventorySnapshot) -> None:
    """
    Nothing is being installed, so nothing has to be agreed to.

    TAGS: unit-tests, preflight, httpplatform, gate
    """
    result = check_module_httpplatform(make_context(with_modules(snapshot, HANDLER)))
    assert result.severity is Severity.PASS


@pytest.mark.parametrize("reported", ["1.1.1932.0", "1.0", "1.1"])
def test_a_handler_older_than_1_2_warns(snapshot: InventorySnapshot, reported: str) -> None:
    """
    The version is the DLL's own version resource, which the collector reads from the image path
    because applicationHost.config records no version at all. Before 1.2 there is no
    <environmentVariables> element, so the port has to travel in `arguments`.

    This branch was unreachable until the collector reported the version: the check read
    `.version` off a model that had no such field, so the comparison was always against an empty
    string and the warning could never fire on any server.

    TAGS: unit-tests, preflight, httpplatform, global-module, version, regression
    """
    old = with_modules(snapshot, replace(HANDLER, version=reported))
    result = check_module_httpplatform(make_context(old))

    assert result.severity is Severity.WARN
    assert evidence(result)["version"] == reported
    assert "environmentVariables" in result.remediation


@pytest.mark.parametrize("reported", ["1.2", "1.2.1073.0", "2.0.0.0"])
def test_a_handler_at_or_past_1_2_passes_and_reports_its_version(
    snapshot: InventorySnapshot, reported: str
) -> None:
    """
    1.2.1073.0 is the shipping build, and a four-part version must not read as older than the
    two-part minimum it is compared with.

    TAGS: unit-tests, preflight, httpplatform, version
    """
    current = with_modules(snapshot, replace(HANDLER, version=reported))
    result = check_module_httpplatform(make_context(current))

    assert result.severity is Severity.PASS
    assert evidence(result)["version"] == reported


def test_an_unreadable_version_passes_rather_than_reading_as_old(
    snapshot: InventorySnapshot,
) -> None:
    """
    An empty version means the collector could not read the image, not that the module is
    ancient. Treating "could not tell" as "old" would make the warning permanent on every server
    whose DLL is not readable, which is how a warning stops being read at all.

    TAGS: unit-tests, preflight, httpplatform, version, defensive
    """
    result = check_module_httpplatform(make_context(with_modules(snapshot, HANDLER)))

    assert result.severity is Severity.PASS
    assert evidence(result)["version"] == "(not determined)"


# --------------------------------------------------------------------------------------
# node-runtime
# --------------------------------------------------------------------------------------


def test_no_tool_owned_runtime_fails(snapshot: InventorySnapshot) -> None:
    """
    quayside pins an absolute interpreter path in `web.config` rather than resolving through PATH,
    so it needs a runtime of its own. Nothing on the server is a refusal, not a fallback to PATH.

    TAGS: unit-tests, preflight, node, runtime, veto
    """
    result = check_node_runtime(make_context(with_node(snapshot, NodeRuntimeInfo())))

    assert result.severity is Severity.FAIL
    assert result.name == "node-runtime"
    assert "node-runtime gate" in result.remediation


def test_the_node_runtime_gate_turns_the_refusal_into_a_pass(
    snapshot: InventorySnapshot,
) -> None:
    """
    TAGS: unit-tests, preflight, node, runtime, gate, approval
    """
    gated = frozenset({GateId.NODE_RUNTIME_INSTALL.value})
    result = check_node_runtime(make_context(with_node(snapshot, NodeRuntimeInfo()), gates=gated))
    assert result.severity is Severity.PASS


def test_the_maintenance_window_gate_does_not_authorise_a_runtime_install(
    snapshot: InventorySnapshot,
) -> None:
    """
    TAGS: unit-tests, preflight, node, runtime, gate, veto, safety
    """
    wrong = frozenset({GateId.MAINTENANCE_WINDOW_MODULE_INSTALL.value})
    result = check_node_runtime(make_context(with_node(snapshot, NodeRuntimeInfo()), gates=wrong))
    assert result.severity is Severity.FAIL


def test_a_tool_owned_runtime_alone_passes(snapshot: InventorySnapshot) -> None:
    """
    Nothing else on PATH, no nvm: the pinned interpreter is the only Node story on the machine.

    TAGS: unit-tests, preflight, node, runtime
    """
    clean = NodeRuntimeInfo(installations=TOOL_OWNED_NODE)
    result = check_node_runtime(make_context(with_node(snapshot, clean)))

    assert result.severity is Severity.PASS
    assert "1 installation" in result.message


def test_a_system_wide_node_on_path_warns(snapshot: InventorySnapshot) -> None:
    """
    The real server has Node 22 in `C:\\Program Files\\nodejs`, serving three running processes.

    It cannot shadow the absolute path this deployment pins, so nothing is wrong — but somebody
    will eventually run `nvm use` or upgrade that install and wonder why this site did not change.
    Naming it up front is the whole value of the warning.

    TAGS: unit-tests, preflight, node, nvm, runtime
    """
    result = check_node_runtime(make_context(snapshot))

    assert result.severity is Severity.WARN
    assert evidence(result)["onPath"] == "C:\\Program Files\\nodejs\\node.exe"


def test_an_nvm_install_with_nothing_on_path_still_warns(snapshot: InventorySnapshot) -> None:
    """
    nvm is worth reporting on its own: `nvm use` swaps the global symlink for every service here.

    TAGS: unit-tests, preflight, node, nvm, runtime
    """
    managed = NodeRuntimeInfo(nvm_present=True, installations=TOOL_OWNED_NODE)
    result = check_node_runtime(make_context(with_node(snapshot, managed)))

    assert result.severity is Severity.WARN
    assert evidence(result)["nvm"] == "present"
    assert "nvm use" in result.remediation


def test_a_requested_major_version_with_no_match_fails(snapshot: InventorySnapshot) -> None:
    """
    Next.js standalone output is built against one major version and fails at startup on another.

    That failure mode is the reason this is a FAIL rather than a WARN: the site deploys cleanly,
    reports success, and then does not serve — which is discovered by a visitor, not by the deploy.

    TAGS: unit-tests, preflight, node, runtime, version, nextjs, veto
    """
    result = check_node_runtime(make_context(snapshot, node_version="20"))

    assert result.severity is Severity.FAIL
    assert evidence(result)["requested"] == "20"
    assert "standalone" in result.remediation

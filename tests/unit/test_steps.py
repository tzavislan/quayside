"""
The step contract, and every deployment step, driven against the modelled server.

Four claims are load-bearing here and everything else supports them. Every step implements all
three verbs, and the ones with nothing to undo say so rather than omitting the method. Each
execute genuinely changes the `VirtualServer` — a site appears, a junction resolves somewhere new,
a directory is gone — and each rollback puts the IIS shape back. `verify()` is asked in both
directions and answers correctly in both, which is the only way an executor can trust it while
unwinding. And every command any of these steps produced survives `lint_command` with the
ownership registry, which is the assertion that would catch an `iisreset`, a foreign site name, or
a non-SNI binding on 443 before any of it reached a real server.

The simulator refuses to answer an unrecognised command with success, so the seven commands these
steps issue that are outside its built-in vocabulary get handlers registered here. Each one
answers out of the model — the hash is computed over the bytes actually stored, the junction
target is read out of the filesystem, the warm-up answers from whether the site is started — so a
step that stopped doing its job could not pass by talking to a stub.

TAGS: unit-tests, step, execution, rollback, verification, iis, junction, safety, enforcement
LINKS:
- src/quayside/core/planner/steps/base.py — the contract under test
- src/quayside/core/planner/steps/README.md — the canonical order, and this registration list
- src/quayside/core/simulator/fake_transport.py — the transport these run against
- src/quayside/core/safety/banned.py — lint_command, applied to every command produced here
"""

from __future__ import annotations

import hashlib
import re
import tarfile
from collections.abc import Sequence
from pathlib import Path

import pytest

from quayside.core.errors import ConfigurationError, PlanError
from quayside.core.models import (
    BindingRequest,
    DeploymentRecord,
    DeploymentSpec,
    ReleaseArtifact,
    RiskLevel,
    SslFlags,
    StepStatus,
)
from quayside.core.planner import (
    BackupServerConfigStep,
    ConfigureBindingsStep,
    CreateAppPoolStep,
    CreateSiteStep,
    EnsureHttpPlatformHandlerStep,
    EnsureNodeRuntimeStep,
    ExtractReleaseStep,
    PrepareDeployRootStep,
    PruneReleasesStep,
    RecycleAppPoolStep,
    StartSiteStep,
    Step,
    StepContext,
    SwapCurrentJunctionStep,
    UploadReleaseArchiveStep,
    WarmUpStep,
    WriteWebConfigStep,
    commit_delay_batch,
    safe_argument,
)
from quayside.core.planner.steps import IIS_BACKUP_ROOT, binding_specification
from quayside.core.safety import OwnershipRegistry, lint_command
from quayside.core.simulator import (
    STARTED,
    FailureInjector,
    ServerRefusal,
    SimulatedTransport,
    VirtualServer,
    normalize_path,
)

Sim = SimulatedTransport

PROFILE, SITE, POOL = "demo-server", "quayside-demo", "quayside-demo-pool"
ROOT = "C:\\inetpub\\quayside\\demo"
RELEASE, OLDER = "20260101-120000", "20251231-090000"
HOST, NODE_VERSION = "app.example.com", "20.11.1"
RELEASE_PATH = f"{ROOT}\\releases\\{RELEASE}"
CURRENT_PATH = f"{ROOT}\\current"
NODE_EXE = "C:\\ProgramData\\quayside\\node\\v20.11.1\\node-v20.11.1-win-x64\\node.exe"

WEB_CONFIG = (
    '<?xml version="1.0" encoding="utf-8"?>\n<configuration><system.webServer>\n'
    '<handlers><add name="httpPlatformHandler" path="*" verb="*"\n'
    ' modules="httpPlatformHandler" resourceType="Unspecified" /></handlers>\n'
    f'<httpPlatform processPath="{NODE_EXE}" arguments="server.js"\n'
    ' stdoutLogEnabled="true" />\n</system.webServer></configuration>\n'
)

SPEC = DeploymentSpec(
    server_profile_id=PROFILE, site_name=SITE, app_pool_name=POOL, deploy_root=Path(ROOT),
    host_header=HOST, releases_to_retain=2,
    bindings=(
        BindingRequest(port=80, protocol="http", ip="*", host_header=HOST),
        BindingRequest(port=443, protocol="https", ip="*", host_header=HOST,
                       ssl_flags=SslFlags.SNI, certificate_thumbprint="AA11BB22CC33DD44EE55FF66"),
    ),
)

REGISTRY = OwnershipRegistry(PROFILE, [DeploymentRecord(
    server_profile_id=PROFILE, site_name=SITE, app_pool_name=POOL, deploy_root=Path(ROOT),
)])

_ARGUMENT_RE = "-{name}(?:\\s+|:)(?:\"([^\"]*)\"|'([^']*)'|([^\\s]+))"
_URL_RE = re.compile(r"(?P<scheme>https?)://(?P<host>[^:/]+)(?::(?P<port>\d+))?", re.IGNORECASE)


# --------------------------------------------------------------------------------------
# Teaching the simulator the seven commands it does not model
# --------------------------------------------------------------------------------------


def argument(command: str, name: str) -> str:
    """
    Read a PowerShell parameter value out of a command, in any of the three quotings.

    TAGS: powershell, parsing, test-infrastructure
    """
    match = re.search(_ARGUMENT_RE.format(name=name), command, re.IGNORECASE)
    if match is None:
        return ""
    return next((group for group in match.groups() if group is not None), "")


def teach(transport: Sim) -> Sim:
    """
    Register the commands these steps issue that the simulator does not model natively.

    Each handler answers out of the model rather than from a canned value, so a step that stopped
    issuing its command, or aimed it somewhere else, still fails.

    TAGS: test-infrastructure, transport, enforcement
    """
    server = transport.server

    def commit_window(command: str) -> Sequence[str]:
        del command
        return ()

    def file_hash(command: str) -> Sequence[str]:
        return [hashlib.sha256(server.filesystem.read(argument(command, "Path"))).hexdigest()]

    def add_backup(command: str) -> Sequence[str]:
        match = re.search(r'add\s+backup\s+"?([^"\s]+)"?', command, re.IGNORECASE)
        name = match.group(1) if match else ""
        server.filesystem.mkdir(f"{IIS_BACKUP_ROOT}\\{name}")
        return [f'BACKUP object "{name}" added']

    def recycle(command: str) -> Sequence[str]:
        match = re.search(r'/apppool\.name:"?([^"\s]+)"?', command, re.IGNORECASE)
        pool = server.app_pool(match.group(1) if match else "")
        pool.state = STARTED
        return [f'"{pool.name}" successfully recycled']

    def junction_target(command: str) -> Sequence[str]:
        path = argument(command, "Path")
        if not server.filesystem.exists(path):
            raise ServerRefusal(f"Cannot find path '{path}' because it does not exist.")
        return [server.filesystem.resolve(path)]

    def delete_link(command: str) -> Sequence[str]:
        # Every path operation on the model resolves junctions and it offers no link-only delete,
        # so the entry is dropped from the table directly. That is exactly what the step is buying
        # with the .NET call: on a real server it removes the reparse point without following it,
        # where Remove-Item would walk into the release on the other end.
        match = re.search(r'Delete\(\s*"([^"]*)"\s*\)', command)
        path = normalize_path(match.group(1) if match else "")
        if server.filesystem._entries.pop(path.lower(), None) is None:
            raise ServerRefusal(f"Could not find '{path}'.")
        return ()

    def web_request(command: str) -> Sequence[str]:
        match = _URL_RE.search(argument(command, "Uri"))
        if match is None:
            raise ServerRefusal("The URI could not be parsed.")
        host = match.group("host").lower()
        port = int(match.group("port") or (443 if match.group("scheme").lower() == "https" else 80))
        for site in server.sites.values():
            if site.state != STARTED:
                continue
            if any(b.port == port and b.host_header.lower() == host for b in site.bindings):
                return ["200"]
        raise ServerRefusal(f"Unable to connect to the remote server: {host}:{port}")

    transport.register(r"^(?:Start|Stop)-IISCommitDelay\b", commit_window)
    transport.register(r"\bGet-FileHash\b", file_hash)
    transport.register(r"\bGet-Item\b", junction_target)
    transport.register(r"\[System\.IO\.Directory\]::Delete\b", delete_link)
    transport.register(r"\bInvoke-WebRequest\b", web_request)
    transport.register(r"appcmd(?:\.exe)?\"?\s+add\s+backup\b", add_backup)
    transport.register(r"appcmd(?:\.exe)?\"?\s+recycle\s+apppool\b", recycle)
    return transport


@pytest.fixture()
def ready() -> Sim:
    return teach(Sim.from_scenario("ready"))


@pytest.fixture()
def bare() -> Sim:
    return teach(Sim.from_scenario("empty"))


def make_context(transport: Sim | None, **overrides: object) -> StepContext:
    """
    Build a step context over one transport, with a no-op pause so retries do not sleep.

    TAGS: test-infrastructure, step, fixtures
    """
    fields: dict[str, object] = {
        "spec": SPEC, "ownership": REGISTRY, "release_id": RELEASE, "transport": transport,
        "pause": lambda seconds: None, "lock_backoff_s": 0.0,
    }
    fields.update(overrides)
    return StepContext(**fields)  # type: ignore[arg-type]


def make_tar(directory: Path, name: str, *members: str) -> Path:
    """
    Write a real tar archive so the simulator records the member list off the genuine file.

    TAGS: tar, artifact, test-infrastructure, fixtures
    """
    directory.mkdir(parents=True, exist_ok=True)
    payload = directory / "member"
    payload.write_bytes(b"x")
    archive = directory / name
    with tarfile.open(archive, "w") as handle:
        for member in members:
            handle.add(payload, arcname=member)
    return archive


def artifact_for(archive: Path) -> ReleaseArtifact:
    """
    Describe a local archive the way the packaging stage would, digest included.

    TAGS: artifact, sha256, fixtures
    """
    data = archive.read_bytes()
    return ReleaseArtifact(path=archive, size_bytes=len(data), release_id=RELEASE,
                           sha256=hashlib.sha256(data).hexdigest())


def stage_release(transport: Sim, tmp_path: Path) -> StepContext:
    """
    Run the layout, upload and extract steps so a later step has a release to work with.

    TAGS: test-infrastructure, deployment, ordering, fixtures
    """
    ctx = make_context(transport, artifact=artifact_for(
        make_tar(tmp_path / "release", "release.tar", "server.js", "package.json")))
    PrepareDeployRootStep().execute(ctx)
    UploadReleaseArchiveStep().execute(ctx)
    ExtractReleaseStep().execute(ctx)
    return ctx


def deployment_steps(msi: Path, node_archive: Path) -> tuple[Step, ...]:
    """
    Every step of a first deployment, in the order `steps/README.md` documents.

    TAGS: step, ordering, deployment, fixtures
    """
    return (
        EnsureHttpPlatformHandlerStep(msi),
        EnsureNodeRuntimeStep(NODE_VERSION, node_archive),
        BackupServerConfigStep(),
        PrepareDeployRootStep(),
        UploadReleaseArchiveStep(),
        ExtractReleaseStep(),
        WriteWebConfigStep(WEB_CONFIG),
        SwapCurrentJunctionStep(),
        CreateAppPoolStep(),
        CreateSiteStep(),
        ConfigureBindingsStep(),
        StartSiteStep(),
        RecycleAppPoolStep(),
        WarmUpStep(f"http://{HOST}/"),
        PruneReleasesStep(),
    )


def run_deployment(transport: Sim, tmp_path: Path) -> tuple[tuple[Step, StepStatus], ...]:
    """
    Run every step of a first deployment in order, asserting none failed and all verified.

    Returns each step with the status it reported, so a caller can tell the steps that did work
    from the ones that correctly found their work already done.

    TAGS: test-infrastructure, deployment, ordering, step, verification
    """
    msi = tmp_path / "httpplatformhandler_amd64.msi"
    msi.write_bytes(b"MSI")
    node = make_tar(tmp_path / "node", "node.tar", f"node-v{NODE_VERSION}-win-x64/node.exe")
    release = make_tar(tmp_path / "release", "release.tar", "server.js", "package.json")
    ctx = make_context(transport, artifact=artifact_for(release))

    outcomes: list[tuple[Step, StepStatus]] = []
    for step in deployment_steps(msi, node):
        result = step.execute(ctx)
        assert result.status is not StepStatus.FAILED, f"{step.step_id}: {result.error_message}"
        assert step.verify(ctx).status is StepStatus.SUCCEEDED, f"{step.step_id} did not verify"
        outcomes.append((step, result.status))
    return tuple(outcomes)


def iis_shape(server: VirtualServer) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """
    The set of sites and application pools on a modelled server, for before/after comparison.

    TAGS: test-infrastructure, iis, rollback
    """
    return tuple(sorted(server.sites)), tuple(sorted(server.app_pools))


# --------------------------------------------------------------------------------------
# The contract itself
# --------------------------------------------------------------------------------------


def test_every_step_implements_all_three_verbs(tmp_path: Path) -> None:
    steps = deployment_steps(tmp_path / "a.msi", tmp_path / "b.tar")
    assert len(steps) == 15
    assert len({step.step_id for step in steps}) == len(steps)
    for step in steps:
        assert step.step_id and step.title
        for verb in ("execute", "rollback", "verify"):
            assert getattr(type(step), verb) is not getattr(Step, verb), (
                f"{type(step).__name__}.{verb} is inherited from the abstract base: every step "
                "implements its own, including one whose rollback is nothing to undo"
            )


def test_a_step_missing_a_verb_cannot_be_constructed() -> None:
    class Halfway(Step):
        @property
        def title(self) -> str:
            return "incomplete"

        def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
            return ()

        def execute(self, ctx: StepContext) -> object:
            return None

    with pytest.raises(TypeError):
        Halfway()  # type: ignore[abstract]


def test_risk_and_gates_are_declared_where_they_belong(tmp_path: Path) -> None:
    steps = deployment_steps(tmp_path / "a.msi", tmp_path / "b.tar")
    assert [s.step_id for s in steps if s.risk is RiskLevel.SERVER_GLOBAL] == [
        "prereq.module.httpplatformhandler"
    ]
    assert [s.step_id for s in steps if s.requires_gate is not None] == [
        "prereq.module.httpplatformhandler", f"prereq.node.{NODE_VERSION}"
    ]
    assert RecycleAppPoolStep().risk is RiskLevel.SITE_LOCAL
    assert RecycleAppPoolStep(shared=True).risk is RiskLevel.SERVER_GLOBAL
    assert RecycleAppPoolStep(shared=True).requires_gate is not None


def test_planning_context_refuses_to_reach_a_server() -> None:
    planning = make_context(None)
    with pytest.raises(PlanError):
        assert planning.channel


def test_a_plan_step_carries_the_commands_the_step_will_run(ready: Sim) -> None:
    ctx = make_context(ready)
    described = CreateSiteStep().as_plan_step(ctx)
    assert described.id == "iis.site"
    assert described.command_previews == CreateSiteStep().commands_preview(ctx)
    assert CURRENT_PATH in described.preview_text


def test_safe_argument_refuses_powershell_syntax() -> None:
    assert safe_argument("C:\\Program Files (x86)\\app") == "C:\\Program Files (x86)\\app"
    for hostile in ('site"; iisreset; "', "site;iisreset", "$(iisreset)", "a`nb", "a|b"):
        with pytest.raises(ConfigurationError):
            safe_argument(hostile)


def test_commit_delay_batch_wraps_the_statements_it_is_given() -> None:
    script = commit_delay_batch(["one", "two"]).splitlines()
    assert script[0] == "Import-Module IISAdministration"
    assert script[1] == "Start-IISCommitDelay"
    assert script[2:4] == ["one", "two"]
    assert script[-1] == "Stop-IISCommitDelay"


def test_a_locked_configuration_is_retried_rather_than_failed(ready: Sim) -> None:
    failures = FailureInjector()
    failures.fail_nth("add apppool", 1, message="ERROR ( message:Cannot write configuration "
                                                "file due to a lock violation. )")
    transport = teach(Sim(ready.server, failures=failures))
    transport.connect()

    assert CreateAppPoolStep().execute(make_context(transport)).status is StepStatus.SUCCEEDED
    assert POOL.lower() in transport.server.app_pools
    assert len([c for c in transport.commands if "add apppool" in c]) == 2


# --------------------------------------------------------------------------------------
# Prerequisites
# --------------------------------------------------------------------------------------


def test_module_install_skipped_when_already_registered(ready: Sim, tmp_path: Path) -> None:
    step = EnsureHttpPlatformHandlerStep(tmp_path / "httpplatformhandler_amd64.msi")
    ctx = make_context(ready)
    assert step.execute(ctx).status is StepStatus.SKIPPED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED


def test_module_install_registers_and_is_never_undone(bare: Sim, tmp_path: Path) -> None:
    package = tmp_path / "httpplatformhandler_amd64.msi"
    package.write_bytes(b"MSI")
    step, ctx = EnsureHttpPlatformHandlerStep(package), make_context(bare)

    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert bare.server.has_global_module("httpPlatformHandler")
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    undo = step.rollback(ctx)
    assert undo.status is StepStatus.SKIPPED
    assert "recycle every application pool" in undo.error_message
    assert bare.server.has_global_module("httpPlatformHandler")


def test_node_runtime_unpacked_side_by_side(ready: Sim, tmp_path: Path) -> None:
    archive = make_tar(tmp_path, "node.tar", f"node-v{NODE_VERSION}-win-x64/node.exe",
                       f"node-v{NODE_VERSION}-win-x64/npm.cmd")
    step, ctx = EnsureNodeRuntimeStep(NODE_VERSION, archive), make_context(ready)

    assert step.interpreter_path == NODE_EXE
    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert ready.server.filesystem.exists(step.interpreter_path)
    assert step.verify(ctx).status is StepStatus.SUCCEEDED
    # The staging copy is tidied away; a server we are a guest on keeps no spare archives.
    assert not ready.server.filesystem.exists(step.remote_archive)

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert not ready.server.filesystem.exists(step.install_dir)
    assert step.verify(ctx).status is StepStatus.FAILED


def test_a_runtime_this_run_did_not_install_is_kept(ready: Sim, tmp_path: Path) -> None:
    archive = make_tar(tmp_path, "node.tar", f"node-v{NODE_VERSION}-win-x64/node.exe")
    ctx = make_context(ready)
    EnsureNodeRuntimeStep(NODE_VERSION, archive).execute(ctx)

    second = EnsureNodeRuntimeStep(NODE_VERSION, archive)
    assert second.execute(ctx).status is StepStatus.SKIPPED
    assert second.rollback(ctx).status is StepStatus.SKIPPED
    assert ready.server.filesystem.exists(NODE_EXE)


# --------------------------------------------------------------------------------------
# Getting the release there
# --------------------------------------------------------------------------------------


def test_deploy_root_is_created_and_removed_again(ready: Sim) -> None:
    step, ctx = PrepareDeployRootStep(), make_context(ready)

    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED
    assert ready.server.filesystem.is_directory(f"{ROOT}\\shared")

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert not ready.server.filesystem.exists(ROOT)


def test_a_deploy_root_that_predates_this_run_is_left_alone(ready: Sim) -> None:
    ready.server.filesystem.mkdir(f"{ROOT}\\shared\\uploads")
    step, ctx = PrepareDeployRootStep(), make_context(ready)

    step.execute(ctx)

    assert step.rollback(ctx).status is StepStatus.SKIPPED
    assert ready.server.filesystem.exists(f"{ROOT}\\shared\\uploads")


def test_upload_is_verified_against_the_local_digest(ready: Sim, tmp_path: Path) -> None:
    archive = make_tar(tmp_path, "release.tar", "server.js")
    ctx = make_context(ready, artifact=artifact_for(archive))
    PrepareDeployRootStep().execute(ctx)

    step = UploadReleaseArchiveStep()
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED
    assert ready.server.filesystem.exists(step.remote_archive(ctx))

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert not ready.server.filesystem.exists(step.remote_archive(ctx))


def test_a_truncated_transfer_fails_verification(ready: Sim, tmp_path: Path) -> None:
    archive = make_tar(tmp_path, "release.tar", "server.js")
    lying = ReleaseArtifact(path=archive, size_bytes=archive.stat().st_size,
                            sha256="0" * 64, release_id=RELEASE)
    ctx = make_context(ready, artifact=lying)
    PrepareDeployRootStep().execute(ctx)
    step = UploadReleaseArchiveStep()
    step.execute(ctx)

    result = step.verify(ctx)

    assert result.status is StepStatus.FAILED
    assert "did not arrive intact" in result.error_message


def test_release_is_expanded_into_its_own_directory(ready: Sim, tmp_path: Path) -> None:
    ctx = make_context(ready, artifact=artifact_for(
        make_tar(tmp_path / "release", "release.tar", "server.js", ".next/static/app.js")))
    PrepareDeployRootStep().execute(ctx)
    UploadReleaseArchiveStep().execute(ctx)

    step = ExtractReleaseStep()
    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert ready.server.filesystem.exists(f"{RELEASE_PATH}\\server.js")
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert not ready.server.filesystem.exists(RELEASE_PATH)
    assert step.verify(ctx).status is StepStatus.FAILED


# --------------------------------------------------------------------------------------
# IIS objects
# --------------------------------------------------------------------------------------


def test_the_backup_is_taken_and_then_kept(ready: Sim) -> None:
    step, ctx = BackupServerConfigStep(), make_context(ready)

    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    undo = step.rollback(ctx)
    assert undo.status is StepStatus.SKIPPED
    assert "before-picture" in undo.error_message
    assert ready.server.filesystem.exists(step.backup_path(ctx))


def test_app_pool_is_created_with_no_managed_code(ready: Sim) -> None:
    step, ctx = CreateAppPoolStep(), make_context(ready)

    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert ready.server.app_pool(POOL).managed_runtime_version == ""
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert POOL.lower() not in ready.server.app_pools


def test_an_existing_app_pool_is_neither_changed_nor_deleted(ready: Sim) -> None:
    ready.server.add_app_pool(POOL, runtime="v4.0")
    step, ctx = CreateAppPoolStep(), make_context(ready)

    assert step.execute(ctx).status is StepStatus.SKIPPED
    assert step.rollback(ctx).status is StepStatus.SKIPPED
    assert ready.server.app_pool(POOL).managed_runtime_version == "v4.0"


def test_site_points_at_the_junction_not_at_a_release(ready: Sim) -> None:
    ctx = make_context(ready)
    CreateAppPoolStep().execute(ctx)
    step = CreateSiteStep()

    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    site = ready.server.site(SITE)
    assert site.physical_path == CURRENT_PATH
    assert site.app_pool == POOL
    assert {b.information for b in site.bindings} == {f"*:80:{HOST}", f"*:443:{HOST}"}
    assert next(b for b in site.bindings if b.port == 443).ssl_flags == SslFlags.SNI.value
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert SITE.lower() not in ready.server.sites


def test_only_the_bindings_this_run_added_come_back_off(ready: Sim) -> None:
    ctx = make_context(ready)
    CreateAppPoolStep().execute(ctx)
    CreateSiteStep().execute(ctx)
    step = ConfigureBindingsStep()

    assert step.execute(ctx).status is StepStatus.SKIPPED

    ready.server.remove_binding(SITE, f"*:443:{HOST}")
    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert {b.information for b in ready.server.site(SITE).bindings} == {f"*:80:{HOST}"}


def test_web_config_lands_inside_the_release(ready: Sim, tmp_path: Path) -> None:
    ctx = stage_release(ready, tmp_path)

    step = WriteWebConfigStep(WEB_CONFIG)
    assert step.config_path(ctx) == f"{RELEASE_PATH}\\web.config"
    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert not ready.server.filesystem.exists(step.config_path(ctx))


def test_a_site_this_run_did_not_start_is_never_stopped(ready: Sim) -> None:
    ctx = make_context(ready)
    CreateAppPoolStep().execute(ctx)
    CreateSiteStep().execute(ctx)
    step = StartSiteStep()

    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert ready.server.site(SITE).state == STARTED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert ready.server.site(SITE).state != STARTED

    StartSiteStep().execute(ctx)
    third = StartSiteStep()
    assert third.execute(ctx).status is StepStatus.SKIPPED
    assert third.rollback(ctx).status is StepStatus.SKIPPED
    assert ready.server.site(SITE).state == STARTED


# --------------------------------------------------------------------------------------
# The cutover and what follows it
# --------------------------------------------------------------------------------------


def test_the_cutover_rollback_is_the_swap_back(ready: Sim, tmp_path: Path) -> None:
    ctx = stage_release(ready, tmp_path)
    older = f"{ROOT}\\releases\\{OLDER}"
    ready.server.filesystem.mkdir(older)
    ready.server.filesystem.junction(CURRENT_PATH, older)

    step = SwapCurrentJunctionStep(previous_release_id=OLDER)
    # Before the cutover the junction is meant to be on the previous release, so verify agrees.
    assert step.verify(ctx).status is StepStatus.SUCCEEDED
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert ready.server.filesystem.resolve(CURRENT_PATH) == RELEASE_PATH
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    # A junction that ends up somewhere else is the one failure this step can have, and a check
    # that the junction merely exists would miss it.
    ready.server.filesystem.junction(CURRENT_PATH, older, force=True)
    assert step.verify(ctx).status is StepStatus.FAILED
    ready.server.filesystem.junction(CURRENT_PATH, RELEASE_PATH, force=True)

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert ready.server.filesystem.resolve(CURRENT_PATH) == older
    assert step.verify(ctx).status is StepStatus.SUCCEEDED


def test_a_first_cutover_rolls_back_by_removing_the_junction(ready: Sim, tmp_path: Path) -> None:
    ctx = stage_release(ready, tmp_path)

    step = SwapCurrentJunctionStep()
    step.execute(ctx)

    assert step.rollback(ctx).status is StepStatus.ROLLED_BACK
    assert not ready.server.filesystem.exists(CURRENT_PATH)
    # The release survives: removing a junction must never walk into what it pointed at.
    assert ready.server.filesystem.exists(f"{RELEASE_PATH}\\server.js")


def test_the_cutover_refuses_a_release_that_is_not_there(ready: Sim) -> None:
    ctx = make_context(ready)
    PrepareDeployRootStep().execute(ctx)

    result = SwapCurrentJunctionStep().execute(ctx)

    assert result.status is StepStatus.FAILED
    assert "take the site down" in result.error_message


def test_only_our_own_application_pool_is_ever_recycled(ready: Sim) -> None:
    ctx = make_context(ready)
    CreateAppPoolStep().execute(ctx)
    step = RecycleAppPoolStep()

    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED
    recycles = [command for command in ready.commands if "recycle" in command.lower()]
    assert len(recycles) == 1
    assert POOL in recycles[0]
    assert "DefaultAppPool" not in recycles[0]

    undo = step.rollback(ctx)
    assert undo.status is StepStatus.SKIPPED
    assert "cannot be undone" in undo.error_message


def test_the_warm_up_retries_until_something_answers(ready: Sim) -> None:
    failures = FailureInjector()
    failures.fail_nth("Invoke-WebRequest", 1, message="Unable to connect to the remote server")
    transport = teach(Sim(ready.server, failures=failures))
    transport.connect()
    ctx = make_context(transport)
    CreateAppPoolStep().execute(ctx)
    CreateSiteStep().execute(ctx)
    StartSiteStep().execute(ctx)

    result = WarmUpStep(f"http://{HOST}/", attempts=3, interval_s=0.0).execute(ctx)

    assert result.status is StepStatus.SUCCEEDED
    assert len([c for c in transport.commands if "Invoke-WebRequest" in c]) == 2


def test_a_site_that_never_answers_fails_the_warm_up(ready: Sim) -> None:
    ctx = make_context(ready)
    CreateAppPoolStep().execute(ctx)
    CreateSiteStep().execute(ctx)

    step = WarmUpStep(f"http://{HOST}/", attempts=2, interval_s=0.0)
    result = step.execute(ctx)

    assert result.status is StepStatus.FAILED
    assert "did not answer" in result.error_message
    assert step.verify(ctx).status is StepStatus.FAILED
    assert step.rollback(ctx).status is StepStatus.SKIPPED


def test_retention_never_removes_the_live_or_rollback_release(ready: Sim) -> None:
    ctx = make_context(ready)
    PrepareDeployRootStep().execute(ctx)
    for release in ("20250101-000000", "20250201-000000", "20250301-000000", OLDER, RELEASE):
        ready.server.filesystem.mkdir(f"{ROOT}\\releases\\{release}")
    ready.server.filesystem.mkdir(f"{ROOT}\\releases\\not-ours")

    step = PruneReleasesStep(retain=1, protected=(OLDER,))
    assert step.execute(ctx).status is StepStatus.SUCCEEDED
    assert step.verify(ctx).status is StepStatus.SUCCEEDED

    kept = {p.rpartition("\\")[2] for p in ready.server.filesystem.children(f"{ROOT}\\releases")}
    # The live release, the rollback target, the newest survivor, and a folder that is not ours.
    assert kept == {RELEASE, OLDER, "20250301-000000", "not-ours"}

    undo = step.rollback(ctx)
    assert undo.status is StepStatus.SKIPPED
    assert "cannot be restored" in undo.error_message
    assert PruneReleasesStep().execute(ctx).status is StepStatus.SKIPPED


# --------------------------------------------------------------------------------------
# End to end: a whole deployment, and unwinding it
# --------------------------------------------------------------------------------------


def test_a_whole_deployment_changes_the_server(ready: Sim, tmp_path: Path) -> None:
    run_deployment(ready, tmp_path)
    server = ready.server

    assert server.site(SITE).state == STARTED
    assert server.site(SITE).physical_path == CURRENT_PATH
    assert server.filesystem.resolve(CURRENT_PATH) == RELEASE_PATH
    assert server.filesystem.exists(f"{RELEASE_PATH}\\server.js")
    assert server.app_pool(POOL).state == STARTED
    config = server.filesystem.read(f"{RELEASE_PATH}\\web.config").decode("utf-8")
    assert "httpPlatformHandler" in config and NODE_EXE in config


def test_unwinding_returns_the_iis_estate_to_its_earlier_shape(ready: Sim, tmp_path: Path) -> None:
    before = iis_shape(ready.server)
    outcomes = run_deployment(ready, tmp_path)
    assert iis_shape(ready.server) != before

    ctx = make_context(ready)
    for step, _ in reversed(outcomes):
        result = step.rollback(ctx)
        assert result.status in (StepStatus.ROLLED_BACK, StepStatus.SKIPPED), (
            f"{step.step_id} could not be undone: {result.error_message}"
        )

    assert iis_shape(ready.server) == before
    assert not ready.server.filesystem.exists(ROOT)
    assert not ready.server.filesystem.exists(CURRENT_PATH)
    # Deliberately kept: the configuration backup, and the module registration.
    assert ready.server.filesystem.exists(f"{IIS_BACKUP_ROOT}\\quayside-{RELEASE}")
    assert ready.server.has_global_module("httpPlatformHandler")


def test_every_command_survives_the_banned_lint(ready: Sim, tmp_path: Path) -> None:
    outcomes = run_deployment(ready, tmp_path)
    ctx = make_context(ready)
    for step, _ in reversed(outcomes):
        step.rollback(ctx)

    assert ready.commands, "the deployment issued no commands at all"
    for command in ready.commands:
        lint_command(command, ownership=REGISTRY)

    lowered = " ".join(ready.commands).lower()
    for forbidden in ("iisreset", "restart-service", "stop-service", "nvm use", "netsh http add"):
        assert forbidden not in lowered
    assert "sslflags='0'" not in lowered


def test_the_previews_shown_for_approval_are_what_runs(ready: Sim, tmp_path: Path) -> None:
    outcomes = run_deployment(ready, tmp_path)
    ctx = make_context(ready, artifact=None)
    issued = set(ready.commands)

    for step, status in outcomes:
        previews = [p for p in step.commands_preview(ctx) if not p.startswith(("#", "(upload)"))]
        assert previews, f"{step.step_id} previews nothing"
        if status is not StepStatus.SUCCEEDED:
            continue
        assert any(preview in issued for preview in previews), (
            f"none of {step.step_id}'s previewed commands was actually issued"
        )


def test_a_binding_is_rendered_the_way_appcmd_spells_it() -> None:
    http, https = SPEC.bindings
    assert binding_specification(http) == f"http/*:80:{HOST}"
    assert binding_specification(https) == f"https/*:443:{HOST}"

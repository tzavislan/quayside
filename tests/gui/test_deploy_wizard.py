"""
The deploy wizard against the modelled estate: what it refuses, and what it will not let past.

Every test here rides the simulated transport, so the whole pipeline — detect, describe, check,
plan, apply, unwind — runs with no server, no credentials and no display. The assertions that
matter are the ones about *refusals*: a single failing check closes the way forward and nothing on
the screen reopens it, the planner's refusal is rendered rather than raised, a gate takes the
object's own name and not the word "yes", and a failed step leaves an unwind that says what it
actually reversed.

Two scenarios are used deliberately. `crowded` is the nine-site production capture: it has no
`httpPlatformHandler` module, so preflight fails and the planner refuses until an installer is
supplied — which is what makes it the estate worth testing the safety model against. `ready` is
the same box after preparation, and is the only way to observe the wizard *opening*: without it,
"Next stayed disabled" would prove nothing about the button.

Colours are asserted through `severity_color`, never as literals. A test carrying its own hex would
still pass after the palette drifted apart from the meaning it encodes.

TAGS: gui-tests, pyside6, offscreen, deployment, preflight, plan, gate, rollback, screenshots
LINKS:
- src/quayside/ui/pages/deploy/wizard.py — the page under test
- src/quayside/controllers/deploy_controller.py — the controller these tests drive
- src/quayside/ui/widgets/plan_view.py — the server-global distinction asserted here
- src/quayside/ui/widgets/gate_dialog.py — the typed confirmation asserted here
- src/quayside/core/simulator/scenarios.py — the crowded and ready estates, and failure injection
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from quayside.controllers.app_controller import AppController, AppOptions
from quayside.controllers.deploy_controller import (
    ApplyOutcome,
    BuildOutcome,
    DeployController,
    parse_ports,
    probe_transport,
)
from quayside.core.models import (
    BuildResult,
    NextProject,
    PackageManager,
    ReleaseArtifact,
    Severity,
    StepStatus,
)
from quayside.ui.pages.deploy import DeployPage
from quayside.ui.theme import apply_theme, severity_color
from quayside.ui.widgets.gate_dialog import GateDialog

pytestmark = pytest.mark.gui

# Same reason as tests/gui/test_shell.py: the offscreen platform builds its font database from
# QT_QPA_FONTDIR alone, and with none set every glyph in a screenshot is an empty box.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

TICKET = "deploy-wizard"

SITE = "quayside-demo"
HOST_HEADER = "demo.example.com"
DEPLOY_ROOT = r"C:\quayside\sites\demo"
# Free on both modelled estates, outside the Hyper-V exclusions, and not 80: the crowded capture
# already has nine sites sharing that one.
FREE_PORT = "8081"
CROWDED_HOSTNAME = "WIN-EXAMPLE01"
MODULE_STEP = "prereq.module.httpplatformhandler"
LAYOUT_STEP = "transfer.layout"
BACKUP_STEP = "iis.backup"


# --------------------------------------------------------------------------------------
# Building a project, a release and an estate to deploy onto
# --------------------------------------------------------------------------------------


def _write_project(root: Path, *, standalone: bool = True) -> Path:
    """
    Synthesize the smallest tree `detect_project` recognises as a Next.js project.

    Written rather than fixtured: the two facts under test are a `next` dependency with a build
    script, and whether the config declares `output: "standalone"`, and both are one line each.

    TAGS: gui-tests, fixtures, nextjs, project, test-data
    """
    root.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": "demo-site",
        "version": "1.4.0",
        "dependencies": {"next": "15.0.3", "react": "19.0.0"},
        "scripts": {"build": "next build"},
    }
    (root / "package.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (root / "package-lock.json").write_text("{}", encoding="utf-8")
    body = "{ output: 'standalone' }" if standalone else "{ reactStrictMode: true }"
    (root / "next.config.js").write_text(
        f"const nextConfig = {body};\nmodule.exports = nextConfig;\n", encoding="utf-8"
    )
    return root


def _staged_release(root: Path) -> Path:
    """
    Synthesize an assembled release: the standalone entry point and the static tree beside it.

    These are exactly the two names `verify_standalone` looks for, which is what turns the
    `standalone-build` check from a FAIL into a PASS without running a real Next build.

    TAGS: gui-tests, fixtures, standalone, artifact, test-data
    """
    staging = root / "staging"
    (staging / ".next" / "static").mkdir(parents=True, exist_ok=True)
    (staging / "server.js").write_text("// standalone entry point\n", encoding="utf-8")
    return staging


def _build_outcome(root: Path, release_id: str) -> BuildOutcome:
    """
    A finished build and its archive, without running a package manager.

    `DeployController.adopt_build` exists for exactly this: an archive packaged earlier arrives the
    same way a fresh build does, so a test can supply one rather than shelling out to npm.

    TAGS: gui-tests, fixtures, build, artifact, test-data
    """
    project = NextProject(
        root=_write_project(root / "project"),
        package_manager=PackageManager.NPM,
        has_standalone_output=True,
        name="demo-site",
        next_version="15.0.3",
    )
    staging = _staged_release(root)
    archive = root / f"{release_id}.zip"
    # A real, empty zip: the upload step refuses an archive that is not on this machine.
    archive.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    artifact = ReleaseArtifact(
        path=archive,
        size_bytes=archive.stat().st_size,
        sha256="0" * 64,
        release_id=release_id,
        source_root=staging,
    )
    result = BuildResult(
        succeeded=True,
        duration_seconds=12.0,
        exit_code=0,
        command=("npm", "run", "build"),
        standalone_path=staging,
        server_js_present=True,
    )
    return BuildOutcome(project=project, result=result, artifact=artifact)


def _module_package(root: Path) -> Path:
    """
    A stand-in for the HttpPlatformHandler MSI, which the install step must find on this machine.

    TAGS: gui-tests, fixtures, httpplatform, msi, test-data
    """
    package = root / "httpplatformhandler_amd64_en.msi"
    package.write_bytes(b"MSI" * 32)
    return package


def _teach_backup(transport: object) -> None:
    """
    Teach the simulated server `appcmd add backup`, which it does not model.

    Registered through the transport's own public extension point rather than by patching, and it
    creates the backup directory so the step's `verify` finds what the step claims to have made. A
    handler that reported success without leaving anything behind would let a step pass unverified,
    which is the failure mode the simulator's refusal to guess exists to prevent.

    TAGS: gui-tests, test-infrastructure, backup, iis, appcmd
    """

    def handler(command: str) -> Sequence[str]:
        name = command.rsplit(" ", 1)[-1].strip().strip("\"'")
        path = f"$env:windir\\system32\\inetsrv\\backup\\{name}"
        transport.server.filesystem.mkdir(path)
        return [f'BACKUP object "{name}" added']

    transport.register(r"\bappcmd(?:\.exe)?\b[\"']?\s+add\s+backup\b", handler)


# --------------------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------------------


@pytest.fixture
def crowded(qtbot: object) -> Iterator[AppController]:
    """
    A connected session over the nine-site production capture.

    TAGS: gui-tests, fixtures, scenario
    """
    del qtbot  # requested so a QApplication exists before any QObject is constructed
    built = AppController(AppOptions(simulated=True, scenario="crowded", log_interval_ms=10))
    built.open_transport()
    yield built
    built.shutdown()


@pytest.fixture
def prepared(qtbot: object) -> Iterator[AppController]:
    """
    A connected session over the same box after preparation: module registered, runtime pinned.

    TAGS: gui-tests, fixtures, scenario, httpplatform
    """
    del qtbot
    built = AppController(AppOptions(simulated=True, scenario="ready", log_interval_ms=10))
    built.open_transport()
    yield built
    built.shutdown()


@pytest.fixture
def deploy(crowded: AppController, tmp_path: Path) -> DeployController:
    """
    A deploy controller writing its journals and builds under the test's own directory.

    TAGS: gui-tests, fixtures, journal, artifact
    """
    return DeployController(
        crowded, journal_root=tmp_path / "journals", build_root=tmp_path / "builds"
    )


@pytest.fixture
def page(qtbot: object, crowded: AppController, deploy: DeployController) -> DeployPage:
    """
    The wizard over the crowded estate, registered with qtbot for teardown.

    TAGS: gui-tests, fixtures
    """
    built = DeployPage(crowded, deploy)
    qtbot.addWidget(built)
    return built


@pytest.fixture
def described(page: DeployPage, tmp_path: Path) -> DeployPage:
    """
    The wizard with a release adopted and a validated request, ready to run preflight.

    TAGS: gui-tests, fixtures, deployment-spec, artifact
    """
    page.deploy.adopt_build(_build_outcome(tmp_path, page.deploy.release_id))
    target = page.stage("target")
    target.fill(
        site_name=SITE,
        deploy_root=DEPLOY_ROOT,
        host_header=HOST_HEADER,
        ports=FREE_PORT,
        node_version="22.20.0",
    )
    assert target.compose() is True
    return page


@pytest.fixture
def checked(described: DeployPage, qtbot: object) -> DeployPage:
    """
    The wizard after one preflight pass against the crowded estate.

    TAGS: gui-tests, fixtures, preflight
    """
    with qtbot.waitSignal(described.deploy.preflight_finished, timeout=20000):
        described.stage("preflight").run_checks()
    return described


@pytest.fixture
def planned(checked: DeployPage, tmp_path: Path) -> DeployPage:
    """
    The wizard with a plan built, which on this estate needs the module installer supplied.

    TAGS: gui-tests, fixtures, plan, httpplatform
    """
    stage = checked.stage("plan")
    stage.module_package_field.setText(str(_module_package(tmp_path)))
    stage.build_plan()
    assert checked.deploy.planned is not None
    return checked


@pytest.fixture
def themed(qapp: QApplication) -> Iterator[QApplication]:
    """
    Apply the dark theme to the shared application and put it back afterwards.

    TAGS: gui-tests, fixtures, design
    """
    style = qapp.style().objectName()
    palette = qapp.palette()
    sheet = qapp.styleSheet()
    font = qapp.font()
    apply_theme(qapp)
    yield qapp
    qapp.setStyle(style)
    qapp.setPalette(palette)
    qapp.setStyleSheet(sheet)
    qapp.setFont(font)


# --------------------------------------------------------------------------------------
# The shape of the wizard
# --------------------------------------------------------------------------------------


def test_the_wizard_offers_five_stages_in_pipeline_order(page: DeployPage) -> None:
    """
    Five stages, the first one showing, and every stage widget built.

    TAGS: gui-tests, navigation, deployment
    """
    assert page.stage_keys == ("project", "target", "preflight", "plan", "apply")
    assert page.stack.count() == 5
    assert page.current_stage_key == "project"
    assert all(page.stage(key) is not None for key in page.stage_keys)
    assert page.select_stage("nothing-of-the-sort") is False


def test_next_is_closed_until_the_current_stage_says_otherwise(page: DeployPage) -> None:
    """
    Nothing has been built, so Next is disabled and the footer says what is missing.

    TAGS: gui-tests, navigation, approval, ux
    """
    assert page.next_button.isEnabled() is False
    assert page.back_button.isEnabled() is False
    assert "build" in page.hint.lower()
    assert page.advance() is False
    assert page.current_stage_key == "project"


# --------------------------------------------------------------------------------------
# Stage one — the project
# --------------------------------------------------------------------------------------


def test_a_project_without_standalone_output_cannot_be_built(
    page: DeployPage, tmp_path: Path, qtbot: object
) -> None:
    """
    A Next project that does not declare standalone output is described, then refused.

    Described rather than rejected outright, because the fix is a config change in the operator's
    own repository and they have to be told which one.

    TAGS: gui-tests, build, standalone, nextjs, safety
    """
    stage = page.stage("project")
    stage.set_folder(_write_project(tmp_path / "plain", standalone=False))
    with qtbot.waitSignal(page.deploy.project_detected, timeout=10000):
        stage.detect_button.click()

    assert "not declared" in stage.standalone_text
    assert stage.build_button.isEnabled() is False
    assert stage.can_advance() is False
    assert "output: 'standalone'" in stage.notice


def test_a_standalone_project_is_described_but_still_needs_a_release(
    page: DeployPage, tmp_path: Path, qtbot: object
) -> None:
    """
    Detection enables the build and nothing more: the wizard advances on an artifact, not a folder.

    TAGS: gui-tests, build, standalone, artifact, approval
    """
    stage = page.stage("project")
    stage.set_folder(_write_project(tmp_path / "good"))
    with qtbot.waitSignal(page.deploy.project_detected, timeout=10000):
        stage.detect_button.click()

    assert "declared" in stage.standalone_text
    assert stage.build_button.isEnabled() is True
    assert stage.can_advance() is False

    page.deploy.adopt_build(_build_outcome(tmp_path / "release", page.deploy.release_id))
    stage.refresh()
    assert stage.can_advance() is True
    assert ".zip" in stage.artifact_text


# --------------------------------------------------------------------------------------
# Stage two — the target
# --------------------------------------------------------------------------------------


def test_the_target_form_refuses_what_the_model_refuses(page: DeployPage) -> None:
    """
    An empty site name and a nonsense port list are both rejected, with the model's own words.

    TAGS: gui-tests, deployment-spec, validation, binding
    """
    stage = page.stage("target")
    stage.fill(site_name="", deploy_root=DEPLOY_ROOT, ports=FREE_PORT)
    assert stage.compose() is False
    assert page.deploy.spec is None
    assert "site_name" in stage.notice

    stage.fill(site_name=SITE, deploy_root=DEPLOY_ROOT, ports="eighty")
    assert stage.compose() is False
    assert "port number" in stage.notice
    assert stage.can_advance() is False


def test_an_https_binding_is_always_scoped_to_the_host_name(page: DeployPage) -> None:
    """
    The form produces SNI bindings, and refuses HTTPS with no host header to scope them to.

    A non-SNI binding on 443 seizes the certificate for the whole address and breaks every other
    HTTPS site sharing it, so there is no control here that produces one.

    TAGS: gui-tests, binding, sni, ssl, safety
    """
    stage = page.stage("target")
    stage.fill(
        site_name=SITE,
        deploy_root=DEPLOY_ROOT,
        host_header=HOST_HEADER,
        ports="443",
        https=True,
        certificate_thumbprint="ABCD",
    )
    assert stage.compose() is True
    spec = page.deploy.spec
    assert spec is not None
    assert all(binding.ssl_flags.uses_sni for binding in spec.https_bindings)

    stage.fill(site_name=SITE, deploy_root=DEPLOY_ROOT, host_header="", ports="443", https=True)
    assert stage.compose() is False
    assert "SNI" in stage.notice


def test_editing_the_target_discards_the_request_it_produced(described: DeployPage) -> None:
    """
    A validated request does not survive an edit, so Next cannot carry a stale one forward.

    TAGS: gui-tests, deployment-spec, validation, safety
    """
    stage = described.stage("target")
    assert stage.can_advance() is True
    stage.fill(site_name="something-else", deploy_root=DEPLOY_ROOT, ports=FREE_PORT)
    assert described.deploy.spec is None
    assert stage.can_advance() is False


def test_parse_ports_refuses_rather_than_skipping() -> None:
    """
    A port list is read whole or not at all: a silently dropped token is a port nobody chose.

    TAGS: gui-tests, binding, port-conflict, validation
    """
    assert parse_ports("80, 443 8080") == (80, 443, 8080)
    assert parse_ports("80,80") == (80,)
    with pytest.raises(Exception, match="port number"):
        parse_ports("80, http")
    with pytest.raises(Exception, match="1-65535"):
        parse_ports("70000")


# --------------------------------------------------------------------------------------
# Stage three — preflight, and the failure that has no override
# --------------------------------------------------------------------------------------


def test_a_single_failure_closes_the_way_forward(checked: DeployPage) -> None:
    """
    The crowded estate fails checks, so the preflight stage refuses to advance and says why.

    This is the assertion the whole screen exists for. There is no override control on the page and
    no argument to `can_advance`; the answer comes from `preflight_clears`, which is false while any
    check failed.

    TAGS: gui-tests, preflight, severity, veto, safety, approval
    """
    stage = checked.stage("preflight")
    outcome = checked.deploy.preflight
    assert outcome is not None
    assert outcome.report.blocks_planning is True

    assert stage.can_advance() is False
    assert checked.deploy.preflight_clears is False
    assert checked.select_stage("preflight")
    assert checked.next_button.isEnabled() is False
    assert checked.advance() is False
    assert checked.current_stage_key == "preflight"
    assert "no override" in stage.verdict


def test_acknowledging_every_warning_does_not_launder_a_failure(checked: DeployPage) -> None:
    """
    Ticking all the warnings leaves the failures exactly where they were.

    The two tiers answer different questions — "has somebody read this" and "is this server in a
    state we may deploy onto" — and a page that let the first satisfy the second would be the
    override this design refuses to have.

    TAGS: gui-tests, preflight, severity, approval, veto, safety
    """
    outcome = checked.deploy.preflight
    assert outcome is not None
    assert outcome.report.warnings, "the crowded estate should produce warnings to acknowledge"

    for result in outcome.report.warnings:
        checked.deploy.acknowledge(result.name, True)
    assert checked.deploy.outstanding_warnings == ()
    assert checked.deploy.preflight_clears is False
    assert checked.stage("preflight").can_advance() is False


def test_a_failure_row_carries_its_severity_colour_and_its_remedy(checked: DeployPage) -> None:
    """
    Failures sort to the top, are drawn in the failure colour, and expand to their remediation.

    TAGS: gui-tests, preflight, severity, evidence, remediation, contrast
    """
    checks = checked.stage("preflight").check_list
    outcome = checked.deploy.preflight
    assert outcome is not None
    assert len(checks.rows) == len(outcome.report.results)

    first = checks.rows[0]
    assert first.result.severity is Severity.FAIL
    assert first.badge_color == severity_color("fail")
    assert first.acknowledge_box is None, "a failure must not be acknowledgeable"

    module = checks.row("module-httpplatform")
    assert module is not None
    assert "maintenance-window gate" in module.detail_text
    module.expand(True)
    assert module.is_expanded is True


def test_a_warning_is_acknowledged_one_row_at_a_time(checked: DeployPage) -> None:
    """
    Each warning has its own checkbox, and ticking one records exactly one acknowledgement.

    TAGS: gui-tests, preflight, severity, approval, ux
    """
    checks = checked.stage("preflight").check_list
    warnings = checks.rows_of(Severity.WARN)
    assert warnings, "the crowded estate should produce warnings"

    first = warnings[0]
    assert first.acknowledge_box is not None
    first.acknowledge_box.setChecked(True)
    assert checked.deploy.acknowledged == frozenset({first.name})
    assert first.name not in checked.deploy.outstanding_warnings

    first.acknowledge_box.setChecked(False)
    assert checked.deploy.acknowledged == frozenset()


def test_a_prepared_server_opens_the_way_forward_once_warnings_are_read(
    qtbot: object, prepared: AppController, tmp_path: Path
) -> None:
    """
    On the prepared estate nothing fails, and Next opens the moment each warning is acknowledged.

    Without this the failure tests would prove only that the button is always closed.

    TAGS: gui-tests, preflight, approval, navigation, scenario
    """
    controller = DeployController(
        prepared, journal_root=tmp_path / "journals", build_root=tmp_path / "builds"
    )
    wizard = DeployPage(prepared, controller)
    qtbot.addWidget(wizard)
    controller.adopt_build(_build_outcome(tmp_path, controller.release_id))
    wizard.stage("target").fill(
        site_name=SITE,
        deploy_root=DEPLOY_ROOT,
        host_header=HOST_HEADER,
        ports=FREE_PORT,
        node_version="20.11.1",
    )
    assert wizard.stage("target").compose() is True

    stage = wizard.stage("preflight")
    with qtbot.waitSignal(controller.preflight_finished, timeout=20000):
        stage.run_checks()

    outcome = controller.preflight
    assert outcome is not None
    assert outcome.report.failures == (), outcome.report.summary_line
    assert stage.can_advance() is False, "outstanding warnings must still hold the way closed"

    for name in list(controller.outstanding_warnings):
        controller.acknowledge(name, True)
    stage.refresh()
    assert stage.can_advance() is True
    assert wizard.select_stage("preflight")
    assert wizard.next_button.isEnabled() is True


def test_the_transport_probe_reports_silence_as_silence(crowded: AppController) -> None:
    """
    A channel that cannot run the probe yields no probe, which preflight reads as unverified.

    The distinction is the point: a mismatched echo means something is rewriting the command stream
    and nothing may cross it, while an unanswered probe means nobody has asked yet. Inventing the
    first from the second is exactly the failure the check itself warns about.

    TAGS: gui-tests, transport, preflight, exit-code, safety
    """
    transport = crowded.transport
    assert transport is not None
    assert probe_transport(transport) == {}


# --------------------------------------------------------------------------------------
# Stage four — the plan, its refusals, and the server-global distinction
# --------------------------------------------------------------------------------------


def test_the_planner_refusal_is_rendered_not_raised(checked: DeployPage) -> None:
    """
    Asking for a plan this server cannot host produces the planner's sentence, not a traceback.

    TAGS: gui-tests, plan, planning, error-handling, httpplatform
    """
    stage = checked.stage("plan")
    stage.build_plan()

    assert checked.deploy.planned is None
    assert stage.can_advance() is False
    assert "httpPlatformHandler" in stage.plan_view.refusal_text
    assert "module_package" in stage.plan_view.refusal_text
    assert stage.plan_view.step_ids == ()


def test_supplying_the_installer_produces_a_plan(planned: DeployPage) -> None:
    """
    The refusal names what is missing, and supplying it is all that was needed.

    TAGS: gui-tests, plan, planning, httpplatform, msi
    """
    stage = planned.stage("plan")
    deployment = planned.deploy.planned
    assert deployment is not None
    assert stage.can_advance() is True
    assert stage.plan_view.refusal_text == ""
    assert stage.plan_view.step_ids == deployment.plan.step_ids
    assert deployment.plan.short_hash in stage.summary


def test_a_server_global_step_is_drawn_unlike_every_other_row(planned: DeployPage) -> None:
    """
    The module install is marked SERVER-GLOBAL in the failure colour; site-local steps are not.

    This distinction is the single most important thing on the screen. A row that reaches every
    business on the machine must not look like a row that can only break the site being deployed.

    TAGS: gui-tests, plan, risk, server-global, site-local, contrast, safety
    """
    view = planned.stage("plan").plan_view
    assert view.risk_text(MODULE_STEP) == "SERVER-GLOBAL"
    assert view.risk_color(MODULE_STEP) == severity_color("fail")

    assert view.risk_text(BACKUP_STEP) == "Site-local"
    assert view.risk_color(BACKUP_STEP) != view.risk_color(MODULE_STEP)
    assert "server-global" in view.note_text.lower()


def test_every_step_expands_to_the_command_it_will_run(planned: DeployPage) -> None:
    """
    Approval is of the literal command text, so every row carries it.

    TAGS: gui-tests, plan, command-preview, approval
    """
    view = planned.stage("plan").plan_view
    assert "msiexec" in view.command_text(MODULE_STEP).lower()
    assert "appcmd" in view.command_text(BACKUP_STEP).lower()
    view.expand_all()


# --------------------------------------------------------------------------------------
# Gates
# --------------------------------------------------------------------------------------


def test_the_gate_dialog_rejects_yes_and_accepts_the_exact_phrase(
    qtbot: object, planned: DeployPage
) -> None:
    """
    The field starts empty, "yes" leaves the button dead, and only the host name enables it.

    A confirmation that could be given by reflex is not a confirmation, which is why the phrase is
    the name of the thing being changed and why the field is never pre-filled with it.

    TAGS: gui-tests, gate, confirmation, approval, safety
    """
    deployment = planned.deploy.planned
    assert deployment is not None
    request = deployment.gates[0]

    dialog = GateDialog(request)
    qtbot.addWidget(dialog)
    assert dialog.typed == ""
    assert dialog.field.placeholderText() == ""
    assert dialog.confirm_button.isEnabled() is False

    for refused in ("yes", "y", "OK", "confirm", CROWDED_HOSTNAME[:-1]):
        dialog.field.setText(refused)
        assert dialog.confirm_button.isEnabled() is False, refused

    dialog.field.setText(CROWDED_HOSTNAME)
    assert dialog.confirm_button.isEnabled() is True
    assert CROWDED_HOSTNAME in dialog.prompt_text
    assert "every application pool" in dialog.prompt_text


def test_the_ledger_records_only_the_phrase_the_engine_accepts(planned: DeployPage) -> None:
    """
    A near miss is refused by the controller too; whitespace and case are forgiven.

    TAGS: gui-tests, gate, confirmation, normalization, safety
    """
    deployment = planned.deploy.planned
    assert deployment is not None
    request = deployment.gates[0]

    assert planned.deploy.confirm_gate(request, "yes") is False
    assert planned.deploy.outstanding_gates == (request,)
    assert planned.deploy.confirm_gate(request, f"  {CROWDED_HOSTNAME.lower()}  ") is True
    assert planned.deploy.outstanding_gates == ()


def test_apply_stays_shut_while_a_gate_is_outstanding(planned: DeployPage) -> None:
    """
    The Apply button is disabled until every gate is confirmed, and asking anyway is refused.

    TAGS: gui-tests, gate, execution, approval, enforcement
    """
    stage = planned.stage("apply")
    stage.refresh()
    assert stage.apply_button.isEnabled() is False
    assert "still to confirm" in stage.gate_note

    assert planned.deploy.start_apply() is None
    assert "have not been confirmed" in stage.status

    deployment = planned.deploy.planned
    assert deployment is not None
    assert planned.deploy.confirm_gate(deployment.gates[0], CROWDED_HOSTNAME) is True
    stage.refresh()
    assert stage.apply_button.isEnabled() is True
    assert stage.gate_button("maintenance_window_module_install") is not None


# --------------------------------------------------------------------------------------
# Stage five — applying, failing, and unwinding
# --------------------------------------------------------------------------------------


@pytest.fixture
def failing(planned: DeployPage, crowded: AppController) -> DeployPage:
    """
    The wizard with its gate confirmed and a failure injected into the deploy-root step.

    The layout step is chosen because its rollback genuinely does something — it removes the deploy
    root this run created — so the unwind is observable rather than a column of "nothing to undo".

    TAGS: gui-tests, fixtures, failure-messages, rollback, test-infrastructure
    """
    transport = crowded.transport
    assert transport is not None
    _teach_backup(transport)
    transport.failures.fail_every(
        r"New-Item .*\\logs", message="Injected: the logs directory could not be created."
    )
    deployment = planned.deploy.planned
    assert deployment is not None
    assert planned.deploy.confirm_gate(deployment.gates[0], CROWDED_HOSTNAME) is True
    return planned


def test_the_apply_outcome_is_constructible() -> None:
    """
    `ApplyOutcome` is a value object, not a bare annotated class.

    Asserted on its own because of how this fails otherwise. `run_apply` builds the outcome on the
    last line, after the plan has been walked and the journal closed, and on a worker thread. A
    class carrying only annotations accepts no arguments, so the whole apply runs, the journal is
    written correctly, and the return raises — which reaches the operator as a deployment that
    simply never reports. Every test below would then fail as a thirty-second timeout naming the
    signal that did not arrive rather than the constructor that could not run.

    TAGS: gui-tests, execution, apply, value-object, immutability
    """
    fields = ApplyOutcome.__dataclass_fields__
    assert tuple(fields) == ("result", "executor", "journal_path")

    outcome = ApplyOutcome(result=None, executor=None, journal_path=Path("j.jsonl"))
    assert outcome.journal_path == Path("j.jsonl")
    with pytest.raises((AttributeError, TypeError)):
        outcome.journal_path = Path("other.jsonl")


def test_an_injected_step_failure_stops_the_run_and_offers_the_unwind(
    failing: DeployPage, qtbot: object
) -> None:
    """
    A failing step ends the apply, marks itself in the table, and unwinds nothing on its own.

    Nothing is rolled back automatically. On a box hosting nine other businesses, a failure is a
    moment somebody may want to look at the server before anything else moves.

    TAGS: gui-tests, execution, apply, step-status, rollback, safety
    """
    stage = failing.stage("apply")
    with qtbot.waitSignal(failing.deploy.apply_finished, timeout=30000):
        stage.apply_button.click()

    applied = failing.deploy.applied
    assert applied is not None
    assert applied.result.succeeded is False
    assert [failed.step_id for failed in applied.result.failed_steps] == [LAYOUT_STEP]
    assert applied.journal_path.is_file()

    view = stage.plan_view
    assert view.status_text(MODULE_STEP) == StepStatus.SUCCEEDED.label
    assert view.status_text(BACKUP_STEP) == StepStatus.SUCCEEDED.label
    assert view.status_text(LAYOUT_STEP) == StepStatus.FAILED.label
    assert view.status_text("swap.warm") == "", "steps after the failure never started"

    assert stage.rollback_button.isEnabled() is True
    assert "Roll back" in stage.status


def test_the_rollback_reports_what_it_actually_reversed(
    failing: DeployPage, qtbot: object
) -> None:
    """
    Unwinding reverses the layout step, reports the ones with nothing to undo, and says which.

    "It rolled back" is not the same claim as "these were reversed and these had nothing to undo",
    and only the second tells an operator whether they are finished.

    TAGS: gui-tests, rollback, step-status, ordering, failure-messages
    """
    stage = failing.stage("apply")
    with qtbot.waitSignal(failing.deploy.apply_finished, timeout=30000):
        stage.apply_button.click()
    with qtbot.waitSignal(failing.deploy.rollback_finished, timeout=30000) as blocker:
        stage.rollback_button.click()

    results = blocker.args[0]
    by_step = {result.step_id: result.status for result in results}
    assert by_step[LAYOUT_STEP] is StepStatus.ROLLED_BACK
    # The backup is deliberately kept, and a registered IIS module is never unregistered.
    assert by_step[BACKUP_STEP] is StepStatus.SKIPPED
    assert by_step[MODULE_STEP] is StepStatus.SKIPPED

    assert stage.plan_view.status_text(LAYOUT_STEP) == StepStatus.ROLLED_BACK.label
    assert "Unwound 3 step(s)" in stage.status
    assert "1 reversed" in stage.status


def test_the_journal_is_the_source_of_the_step_status(failing: DeployPage, qtbot: object) -> None:
    """
    Every status on screen came from a record the executor wrote to disk before acting.

    TAGS: gui-tests, journal, write-ahead, audit-trail, step-status
    """
    records: list[object] = []
    failing.deploy.journal_record.connect(records.append)
    with qtbot.waitSignal(failing.deploy.apply_finished, timeout=30000):
        failing.stage("apply").apply_button.click()

    kinds = [record.kind for record in records]
    assert kinds[0] == "plan_started"
    assert "gate_confirmed" in kinds
    assert kinds.count("step_started") == kinds.count("step_finished")
    assert kinds[-1] == "apply_finished"

    applied = failing.deploy.applied
    assert applied is not None
    written = applied.journal_path.read_text(encoding="utf-8").splitlines()
    assert len(written) == len(records)


# --------------------------------------------------------------------------------------
# Screenshots
# --------------------------------------------------------------------------------------


def _capture(qtbot: object, widget: DeployPage, artifacts_dir: Path, state: str) -> Path:
    """
    Render the wizard offscreen and copy the capture to `tests/_artifacts/<ticket>/<state>.png`.

    TAGS: gui-tests, screenshots, artifacts, visual-review
    """
    widget.resize(1180, 720)
    widget.show()
    qtbot.waitExposed(widget)
    captured = qtbot.screenshot(widget)
    destination = artifacts_dir / TICKET / f"{state}.png"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(captured, destination)
    assert destination.stat().st_size > 0
    return destination


def test_every_stage_renders_offscreen(
    failing: DeployPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture all five stages, plus the applied and unwound states of the last one.

    TAGS: gui-tests, screenshots, visual-review, deployment
    """
    del themed
    for key in failing.stage_keys:
        assert failing.select_stage(key)
        _capture(qtbot, failing, artifacts_dir, key)

    stage = failing.stage("apply")
    with qtbot.waitSignal(failing.deploy.apply_finished, timeout=30000):
        stage.apply_button.click()
    _capture(qtbot, failing, artifacts_dir, "apply-failed")

    with qtbot.waitSignal(failing.deploy.rollback_finished, timeout=30000):
        stage.rollback_button.click()
    _capture(qtbot, failing, artifacts_dir, "apply-rolled-back")


def test_the_planner_refusal_renders_offscreen(
    checked: DeployPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture the plan stage refusing to plan, which is what this estate produces by default.

    TAGS: gui-tests, screenshots, visual-review, plan, error-handling
    """
    del themed
    checked.stage("plan").build_plan()
    assert checked.select_stage("plan")
    _capture(qtbot, checked, artifacts_dir, "plan-refused")


def test_the_gate_dialog_renders_offscreen(
    planned: DeployPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture the typed confirmation, which is the last thing between a plan and a live server.

    TAGS: gui-tests, screenshots, visual-review, gate, confirmation
    """
    del themed
    deployment = planned.deploy.planned
    assert deployment is not None
    dialog = GateDialog(deployment.gates[0])
    qtbot.addWidget(dialog)
    dialog.resize(640, 520)
    dialog.show()
    qtbot.waitExposed(dialog)
    captured = qtbot.screenshot(dialog)
    destination = artifacts_dir / TICKET / "gate-dialog.png"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(captured, destination)
    assert destination.stat().st_size > 0

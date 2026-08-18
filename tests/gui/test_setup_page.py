"""
The guided walkthrough: what each step teaches, what it refuses, and what it finally writes.

Every test runs offscreen against temporary stores — a project directory and a server profile file
under `tmp_path` — so neither the developer's saved projects nor their saved targets are touched.
Nothing here reaches a name server or a real machine: DNS is a stand-in resolver, and the server
side is the modelled estate the simulated transport answers from.

Three properties are asserted harder than the rest, because they are what separates this flow from
the deploy wizard next door.

**Every step teaches before it asks.** Each panel carries a heading and a paragraph, and the
paragraph is capped at a length that can still be read rather than skimmed. Prose grows one
sentence at a time, so the cap is asserted rather than left to review.

**A refusal is a sentence a beginner can act on.** Next does not move, the reason is on screen, and
each one is checked for the words that name what to do — the path that was not found, the machine
the deploy root belongs to — rather than the validator that rejected the answer.

**Back never costs an answer.** Walking the whole flow forwards and back leaves every value and
every widget as it was, which is what makes it safe to return to step five and re-read it.

TAGS: gui-tests, pyside6, offscreen, project, deployment, navigation, screenshots
LINKS:
- src/quayside/ui/pages/setup/page.py — SetupPage, the flow under test
- src/quayside/ui/pages/setup/steps.py — the copy and the refusals these tests pin down
- src/quayside/ui/widgets/explainer.py — the panel each step is drawn in
- src/quayside/core/config/deployments.py — the project store the final profile is read back from
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication, QCheckBox, QComboBox, QLineEdit

from quayside.controllers.app_controller import AppController, AppOptions
from quayside.controllers.connection_controller import ConnectionController
from quayside.controllers.dns_controller import DnsController
from quayside.controllers.inventory_controller import InventoryController
from quayside.controllers.project_controller import ProjectController
from quayside.core.config import ProfileStore
from quayside.core.config.deployments import DeploymentProfileStore
from quayside.core.dns import HostResolution
from quayside.ui.pages.setup import (
    SETUP_STEPS,
    STEP_KEYS,
    SetupPage,
    blocking_problem,
    review_rows,
)
from quayside.ui.theme import apply_theme

pytestmark = pytest.mark.gui

# Same reason as tests/gui/test_dns_page.py: the offscreen platform builds its font database from
# QT_QPA_FONTDIR alone, and with none set every glyph in a screenshot is an empty box.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

TICKET = "setup"
WAIT_MS = 15000

HOST = "www.acme.example"
SERVER_ADDRESS = "203.0.113.10"

# A site and a pool the modelled estate already has, for the collision the name check warns about,
# and one of its content folders, for the overlap the review calls out.
TAKEN_SITE = "betaapp"
TAKEN_POOL = "deltaplatform"
FOREIGN_CONTENT = r"C:\AlphaApp"
FOREIGN_SITE = "AlphaApi"

# Roughly a short paragraph at the interface measure. A step needing more than this has stopped
# teaching one concept and become a help page, which is the thing this whole flow exists instead of.
MAX_COPY_CHARS = 700


# --------------------------------------------------------------------------------------
# Building a project, a resolver and a page
# --------------------------------------------------------------------------------------


def write_project(root: Path, *, standalone: bool = True) -> Path:
    """
    Synthesize the smallest tree `detect_project` recognises as a Next.js project.

    Written rather than fixtured: the two facts under test are a `next` dependency with a build
    script, and whether the config declares `output: "standalone"`, and both are one line each.

    TAGS: gui-tests, fixtures, nextjs, project, test-data
    """
    root.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": "acme-www",
        "version": "2.1.0",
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


def resolver(answers: dict[str, list[str]]):
    """
    A `Resolver` answering from a table, so no test in this module reaches a name server.

    TAGS: gui-tests, fixtures, dns, test-infrastructure
    """

    def resolve(host: str, *, expected=(), timeout: float = 5.0) -> HostResolution:
        del timeout
        found = tuple(answers.get(host, ()))
        return HostResolution(
            host=host, addresses=found, expected=tuple(expected), unresolved=not found
        )

    return resolve


@pytest.fixture
def controller(qtbot: object) -> Iterator[AppController]:
    """
    A controller over the modelled estate, with a log interval short enough to keep tests brisk.

    TAGS: gui-tests, fixtures, scenario, controllers
    """
    del qtbot  # requested so a QApplication exists before any QObject is constructed
    built = AppController(AppOptions(simulated=True, log_interval_ms=10))
    yield built
    built.shutdown()


@pytest.fixture
def store(tmp_path: Path) -> DeploymentProfileStore:
    """
    A project directory that exists only for this test.

    TAGS: gui-tests, fixtures, filesystem
    """
    return DeploymentProfileStore(tmp_path / "projects")


@pytest.fixture
def servers(tmp_path: Path) -> ProfileStore:
    """
    A server profile file that exists only for this test.

    TAGS: gui-tests, fixtures, server-profile
    """
    return ProfileStore(tmp_path / "profiles.json")


@pytest.fixture
def project_root(tmp_path: Path) -> Path:
    """
    A deployable Next.js project on this machine, declaring standalone output.

    TAGS: gui-tests, fixtures, nextjs, project
    """
    return write_project(tmp_path / "acme-www")


def build_page(
    qtbot: object,
    controller: AppController,
    store: DeploymentProfileStore,
    servers: ProfileStore,
) -> SetupPage:
    """
    The walkthrough with every stage controller injected, registered with qtbot for teardown.

    The point of the constructor's optional parameters is exactly this: a widget test drives the
    flow against its own files rather than against the operator's saved work.

    TAGS: gui-tests, fixtures, project, deployment
    """
    built = SetupPage(
        controller,
        projects=ProjectController(controller, store=store, servers=servers),
        connections=ConnectionController(controller, store=servers),
        inventory=InventoryController(controller),
        dns=DnsController(controller, resolve=resolver({HOST: [SERVER_ADDRESS]})),
    )
    qtbot.addWidget(built)
    return built


@pytest.fixture
def page(
    qtbot: object,
    controller: AppController,
    store: DeploymentProfileStore,
    servers: ProfileStore,
) -> SetupPage:
    """
    The flow under test, over temporary stores and a stand-in resolver.

    TAGS: gui-tests, fixtures, project, deployment
    """
    return build_page(qtbot, controller, store, servers)


def answer_everything(page: SetupPage, project_root: Path) -> SetupPage:
    """
    Fill every field the flow can refuse on, leaving it ready to finish.

    The server is deliberately not written here. Simulated mode already selects the modelled
    estate, and setting it again would hide a regression in that selection.

    TAGS: gui-tests, project, deployment, fixtures
    """
    page.set_value("project_root", str(project_root))
    page.set_value("site_name", "acme-www")
    page.set_value("app_pool_name", "acme-www")
    page.set_value("deploy_root", r"C:\sites\acme-www")
    page.set_value("host_header", HOST)
    page.set_value("ports", "80")
    page.set_value("display_name", "Acme public site")
    return page


def read_the_server(qtbot: object, controller: AppController, page: SetupPage) -> SetupPage:
    """
    Open the simulated channel and run the name check, so a snapshot exists to reason from.

    TAGS: gui-tests, inventory, scenario, execution
    """
    controller.open_transport()
    page.select_step("names")
    with qtbot.waitSignal(page.checked, timeout=WAIT_MS):
        assert page.check_names() is True
    return page


# --------------------------------------------------------------------------------------
# Every step renders, and every step teaches before it asks
# --------------------------------------------------------------------------------------


def test_the_flow_walks_eight_steps_in_the_documented_order(page: SetupPage) -> None:
    """
    The keys, their order, and the step the flow opens on.

    TAGS: gui-tests, navigation, ordering, workflow
    """
    assert page.step_keys == (
        "premise",
        "server",
        "project",
        "names",
        "root",
        "bindings",
        "dns",
        "review",
    )
    assert page.current_step_key == "premise"
    assert len(SETUP_STEPS) == len(STEP_KEYS)


def test_every_step_renders_offscreen_with_its_own_panel(qtbot: object, page: SetupPage) -> None:
    """
    Each of the eight selects, draws, and shows the heading and paragraph it was written with.

    TAGS: gui-tests, offscreen, layout, presentation, workflow
    """
    page.resize(980, 720)
    page.show()
    qtbot.waitExposed(page)

    for step in SETUP_STEPS:
        assert page.select_step(step.key) is True
        assert page.current_step_key == step.key
        panel = page.panel(step.key)
        assert panel is not None
        assert panel.isVisible() is True
        assert panel.heading == step.heading
        assert panel.explanation == step.explanation
        assert panel.consequence == step.consequence


def test_an_unknown_step_key_is_refused_rather_than_moving_the_stack(page: SetupPage) -> None:
    """
    `select_step` reports a key it does not know instead of leaving the flow somewhere odd.

    TAGS: gui-tests, navigation, defensive
    """
    assert page.select_step("nope") is False
    assert page.current_step_key == "premise"
    assert page.panel("nope") is None


def test_each_step_teaches_one_concept_in_a_paragraph_that_can_be_read() -> None:
    """
    Every step has a heading and an explanation, and neither it nor its callout is a wall of text.

    TAGS: gui-tests, ux, documentation, presentation
    """
    for step in SETUP_STEPS:
        assert step.heading.strip(), f"step {step.key} has no heading"
        assert step.explanation.strip(), f"step {step.key} explains nothing"
        assert len(step.explanation) <= MAX_COPY_CHARS, f"step {step.key} explains too long"
        assert len(step.consequence) <= MAX_COPY_CHARS, f"step {step.key} warns too long"


def test_the_steps_that_matter_most_name_their_consequence() -> None:
    """
    The five concepts a beginner cannot infer are each stated in the step that asks about them.

    Asserted against the copy rather than a rendered label, so a rewrite that dropped one of these
    fails here — where the reason it mattered is written down beside the assertion.

    TAGS: gui-tests, ux, ownership-registry, sni, standalone, dns
    """
    copy = {step.key: f"{step.explanation} {step.consequence}".casefold() for step in SETUP_STEPS}
    assert "inventory" in copy["premise"] and "journal" in copy["premise"]
    assert "standalone" in copy["project"]
    assert "ownership registry" in copy["names"]
    assert "junction" in copy["root"] and "rollback" in copy["root"]
    assert "sni" in copy["bindings"]
    assert "record" in copy["dns"]


def test_the_opening_step_asks_nothing_and_offers_nothing(page: SetupPage) -> None:
    """
    The premise is read, not filled in — so it carries no field and no inline check.

    TAGS: gui-tests, ux, layout, workflow
    """
    premise = SETUP_STEPS[0]
    assert premise.fields == ()
    assert premise.action == ""
    assert page.action_button("premise") is None


def test_the_field_widgets_are_the_kinds_the_copy_asked_for(page: SetupPage) -> None:
    """
    Each declared field kind produced the control it names, which is what `set_value` relies on.

    TAGS: gui-tests, layout, ux
    """
    assert isinstance(page.field("server_profile_id"), QComboBox)
    assert isinstance(page.field("project_root"), QLineEdit)
    assert isinstance(page.field("https"), QCheckBox)
    assert page.field("nothing-like-this") is None


# --------------------------------------------------------------------------------------
# Validation blocks advancing, and says why
# --------------------------------------------------------------------------------------


def test_a_step_with_no_server_will_not_advance_and_says_where_servers_come_from(
    page: SetupPage,
) -> None:
    """
    Next stays put and the hint names the page a server profile is actually saved on.

    TAGS: gui-tests, validation, navigation, ux, server-profile
    """
    page.select_step("server")
    page.set_value("server_profile_id", "")

    assert page.next_button.isEnabled() is False
    assert page.advance() is False
    assert page.current_step_key == "server"
    assert "Connections page" in page.hint


def test_a_project_folder_that_is_not_there_is_refused_with_the_path_in_the_message(
    page: SetupPage, tmp_path: Path
) -> None:
    """
    The refusal names the path that was not found, which is the thing to go and check.

    TAGS: gui-tests, validation, project, failure-messages
    """
    missing = tmp_path / "not-here"
    page.select_step("project")
    page.set_value("project_root", str(missing))

    assert page.advance() is False
    assert page.current_step_key == "project"
    assert str(missing) in page.hint
    assert page.next_button.isEnabled() is False


def test_a_site_name_with_a_separator_in_it_is_refused(page: SetupPage) -> None:
    """
    A name IIS would read as a path cannot advance, and the refusal lists the characters.

    TAGS: gui-tests, validation, site, failure-messages
    """
    page.select_step("names")
    page.set_value("site_name", r"acme\www")
    page.set_value("app_pool_name", "acme-www")

    assert page.advance() is False
    assert page.current_step_key == "names"
    assert "cannot contain" in page.hint


def test_a_deploy_root_written_for_this_machine_is_refused_as_the_wrong_machine(
    page: SetupPage,
) -> None:
    """
    A POSIX-looking root is not a style complaint: the refusal says it names the wrong machine.

    TAGS: gui-tests, validation, path, windows, failure-messages
    """
    page.select_step("root")
    page.set_value("deploy_root", "/var/www/acme")

    assert page.advance() is False
    assert "path on the server, not on this machine" in page.hint


def test_a_binding_with_no_host_header_is_refused_with_the_reason_it_is_dangerous(
    page: SetupPage,
) -> None:
    """
    The refusal explains that a nameless binding answers for everybody else's unclaimed names.

    TAGS: gui-tests, validation, host-header, binding, failure-messages
    """
    page.select_step("bindings")
    page.set_value("host_header", "")

    assert page.advance() is False
    assert "host header" in page.hint
    assert "somebody else" in page.hint


def test_a_port_that_is_not_a_port_is_refused_by_the_same_parser_the_wizard_uses(
    page: SetupPage,
) -> None:
    """
    The port rule is not restated here, so this flow and the deploy wizard cannot disagree.

    TAGS: gui-tests, validation, port-conflict, binding
    """
    page.select_step("bindings")
    page.set_value("host_header", HOST)
    page.set_value("ports", "eighty")

    assert page.advance() is False
    assert page.hint
    assert page.hint == blocking_problem("bindings", page.values)


def test_the_review_step_refuses_a_project_with_no_name(
    page: SetupPage, project_root: Path
) -> None:
    """
    The last answer is checked like every other one, and the save button waits for it.

    TAGS: gui-tests, validation, project, approval
    """
    answer_everything(page, project_root)
    page.set_value("display_name", "  ")
    page.select_step("review")

    save = page.action_button("save")
    assert save is not None
    assert save.isEnabled() is False
    assert page.save_project() is None
    assert "Step 8" in page.result("review")


def test_the_save_button_names_the_earliest_unanswered_step_not_the_last_one(
    page: SetupPage, project_root: Path
) -> None:
    """
    An operator who emptied step four on the way past is sent back to four, not to eight.

    TAGS: gui-tests, validation, ux, failure-messages
    """
    answer_everything(page, project_root)
    page.set_value("site_name", "")
    page.select_step("review")

    assert page.save_project() is None
    assert "Step 4" in page.result("review")


def test_an_answered_step_advances_and_clears_the_hint(
    page: SetupPage, project_root: Path
) -> None:
    """
    The other half of every refusal: a usable answer moves, and the sentence goes away.

    TAGS: gui-tests, navigation, validation, ux
    """
    answer_everything(page, project_root)
    page.select_step("project")

    assert page.hint == ""
    assert page.next_button.isEnabled() is True
    assert page.advance() is True
    assert page.current_step_key == "names"


def test_the_last_step_does_not_advance_because_finishing_is_the_save_button(
    page: SetupPage, project_root: Path
) -> None:
    """
    "Next" on a step that writes a file and opens a project would understate what it does.

    TAGS: gui-tests, navigation, approval, ux
    """
    answer_everything(page, project_root)
    page.select_step("review")

    assert page.advance() is False
    assert page.current_step_key == "review"
    assert page.next_button.isEnabled() is False


# --------------------------------------------------------------------------------------
# Back, and what it costs
# --------------------------------------------------------------------------------------


def test_back_preserves_every_answer_including_the_toggle(
    page: SetupPage, project_root: Path
) -> None:
    """
    Walk to the end and back to the start: every value, and every widget, is as it was.

    Both halves are asserted. A flow that kept the map but reset the widget would show an empty
    field over a stored answer, and the operator would retype something that was already right.

    TAGS: gui-tests, navigation, ux, project
    """
    answer_everything(page, project_root)
    page.set_value("https", "yes")
    before = page.values

    for _ in range(len(STEP_KEYS) - 1):
        assert page.advance() is True
    assert page.current_step_key == "review"

    while page.retreat():
        pass
    assert page.current_step_key == "premise"
    assert page.values == before

    assert page.field("site_name").text() == "acme-www"
    assert page.field("deploy_root").text() == r"C:\sites\acme-www"
    assert page.field("host_header").text() == HOST
    assert page.field("https").isChecked() is True


def test_back_is_never_validated_so_a_half_answered_step_can_still_be_left(
    page: SetupPage,
) -> None:
    """
    An operator who emptied a field to go and check something is not trapped on that step.

    TAGS: gui-tests, navigation, ux, validation
    """
    page.select_step("names")
    page.set_value("site_name", "")

    assert page.advance() is False
    assert page.retreat() is True
    assert page.current_step_key == "project"


def test_back_from_the_first_step_reports_that_there_is_nowhere_to_go(page: SetupPage) -> None:
    """
    The Back button is disabled on the opening step, and the method behind it says so too.

    TAGS: gui-tests, navigation, ux
    """
    assert page.current_step_key == "premise"
    assert page.back_button.isEnabled() is False
    assert page.retreat() is False


def test_returning_to_a_step_and_editing_it_carries_through_to_the_end(
    page: SetupPage, project_root: Path
) -> None:
    """
    A change made on the way back reaches the review and the profile, not just the widget.

    TAGS: gui-tests, navigation, project, summary
    """
    answer_everything(page, project_root)
    page.select_step("review")
    page.retreat()
    page.retreat()
    assert page.current_step_key == "bindings"

    page.set_value("host_header", "shop.acme.example")
    page.select_step("review")

    bindings = next(row for row in review_rows(page.values) if row.label == "Bindings")
    assert "shop.acme.example" in bindings.value


# --------------------------------------------------------------------------------------
# The inline checks, which are offers rather than gates
# --------------------------------------------------------------------------------------


def test_the_server_list_is_filled_and_a_simulated_run_offers_the_modelled_estate(
    page: SetupPage,
) -> None:
    """
    Step two opens with a target already chosen, so a demo needs no saved profile at all.

    TAGS: gui-tests, server-profile, scenario
    """
    chosen = page.selected_server()
    assert chosen is not None
    assert page.value("server_profile_id") == chosen.id
    assert blocking_problem("server", page.values) == ""


def test_inspecting_a_project_reports_what_it_found(
    qtbot: object, page: SetupPage, project_root: Path
) -> None:
    """
    The inspection names the project and confirms it can be deployed.

    TAGS: gui-tests, project, nextjs, standalone, controllers
    """
    page.select_step("project")
    page.set_value("project_root", str(project_root))

    with qtbot.waitSignal(page.checked, timeout=WAIT_MS):
        assert page.inspect_project() is True

    assert page.detected_project is not None
    assert "acme-www" in page.result("project")
    assert "Standalone output is declared" in page.result("project")


def test_a_project_without_standalone_output_is_warned_about_and_never_refused(
    qtbot: object, page: SetupPage, tmp_path: Path
) -> None:
    """
    The one line missing from next.config is a warning, because it is fixed in another repository.

    A flow that refused here would strand an operator who cannot change that file today, and the
    same fact is caught again by preflight — which is the layer whose job it is.

    TAGS: gui-tests, project, nextjs, standalone, ux, validation
    """
    plain = write_project(tmp_path / "plain-www", standalone=False)
    page.select_step("project")
    page.set_value("project_root", str(plain))

    with qtbot.waitSignal(page.checked, timeout=WAIT_MS):
        assert page.inspect_project() is True

    assert "cannot start on the server" in page.result("project")
    assert blocking_problem("project", page.values) == ""
    assert page.advance() is True


def test_inspecting_a_folder_that_is_not_there_says_so_without_starting_work(
    page: SetupPage, tmp_path: Path
) -> None:
    """
    The button on a path that does not exist reports rather than submitting a doomed job.

    TAGS: gui-tests, project, defensive, ux
    """
    page.select_step("project")
    page.set_value("project_root", str(tmp_path / "absent"))

    assert page.inspect_project() is False
    assert "exists on this machine" in page.result("project")


def test_checking_names_with_no_connection_warns_and_says_it_is_not_a_blocker(
    page: SetupPage,
) -> None:
    """
    The name check is an offer. Without a channel it explains itself and leaves the flow alone.

    TAGS: gui-tests, inventory, ux, connectivity
    """
    page.select_step("names")
    page.set_value("site_name", "acme-www")
    page.set_value("app_pool_name", "acme-www")

    assert page.check_names() is False
    assert "not a blocker" in page.result("names")
    assert page.next_button.isEnabled() is True


def test_a_free_name_is_reported_against_the_estate_that_was_read(
    qtbot: object, controller: AppController, page: SetupPage
) -> None:
    """
    A read-only look at the server, and a count of what is already there but is not ours.

    TAGS: gui-tests, inventory, site, app-pool, ownership-registry
    """
    page.set_value("site_name", "acme-www")
    page.set_value("app_pool_name", "acme-www")
    read_the_server(qtbot, controller, page)

    assert "Neither name is in use" in page.result("names")


def test_a_name_already_on_the_server_is_a_warning_about_adoption_not_a_refusal(
    qtbot: object, controller: AppController, page: SetupPage
) -> None:
    """
    A collision names the object, explains the typed confirmation, and still lets the flow move.

    quayside cannot tell a stranger's site from a redeployment of one it created last month, so
    the judgement is the operator's — and adoption is a gated, journaled workflow rather than
    something this screen decides.

    TAGS: gui-tests, inventory, ownership-registry, ux, validation
    """
    page.set_value("site_name", TAKEN_SITE)
    page.set_value("app_pool_name", TAKEN_POOL)
    read_the_server(qtbot, controller, page)

    result = page.result("names")
    assert TAKEN_SITE in result.casefold()
    assert "typed" in result
    assert blocking_problem("names", page.values) == ""
    assert page.next_button.isEnabled() is True


def test_the_dns_lookup_reports_where_the_name_points_and_blocks_nothing(
    qtbot: object, page: SetupPage, project_root: Path
) -> None:
    """
    A name that resolves is reported, and step seven can be left whatever the answer was.

    TAGS: gui-tests, dns, a-record, resolution, ux
    """
    answer_everything(page, project_root)
    page.select_step("dns")

    with qtbot.waitSignal(page.checked, timeout=WAIT_MS):
        assert page.check_dns() is True

    assert page.result("dns")
    assert blocking_problem("dns", page.values) == ""
    assert page.advance() is True


def test_the_dns_lookup_asks_for_a_host_header_before_it_will_run(page: SetupPage) -> None:
    """
    With nothing to look up, the step names the step the host header is typed on.

    TAGS: gui-tests, dns, host-header, ux
    """
    page.select_step("dns")
    page.set_value("host_header", "")

    assert page.check_dns() is False
    assert "step 6" in page.result("dns").casefold()


def test_run_action_dispatches_by_name_and_ignores_one_it_does_not_know(
    page: SetupPage,
) -> None:
    """
    The action names in the copy and the runners in the page are wired through one map.

    TAGS: gui-tests, controllers, navigation, defensive
    """
    assert page.run_action("nothing-like-this") is False
    for step in SETUP_STEPS:
        if step.action:
            assert page.action_button(step.action) is not None


# --------------------------------------------------------------------------------------
# The review, and the overlap it can only see once the server has been read
# --------------------------------------------------------------------------------------


def test_the_review_says_what_each_answer_will_cause_rather_than_echoing_the_form(
    page: SetupPage, project_root: Path
) -> None:
    """
    Every collected answer appears with a note, because a review that only echoes is skimmed.

    TAGS: gui-tests, presentation, summary, project
    """
    answer_everything(page, project_root)
    page.select_step("review")

    rows = review_rows(page.values)
    assert [row.label for row in rows] == [
        "Server",
        "Project folder",
        "Site",
        "Application pool",
        "Deploy root",
        "Bindings",
    ]
    assert all(row.note.strip() for row in rows)
    assert all(row.value != "-" for row in rows)
    assert f"http *:80:{HOST}" in rows[-1].value


def test_ticking_https_adds_an_sni_binding_to_the_review(
    page: SetupPage, project_root: Path
) -> None:
    """
    The summary shows the binding in the shape IIS stores it, including the SNI it will carry.

    TAGS: gui-tests, binding, sni, presentation, summary
    """
    answer_everything(page, project_root)
    page.set_value("https", "yes")

    bindings = next(row for row in review_rows(page.values) if row.label == "Bindings")
    assert f"https *:443:{HOST} (SNI)" in bindings.value


def test_overlap_is_unanswered_rather_than_clear_before_an_inventory_is_read(
    page: SetupPage, project_root: Path
) -> None:
    """
    With no snapshot there is no evidence, so the flow reports nothing rather than an all-clear.

    TAGS: gui-tests, path-overlap, defensive, ux
    """
    answer_everything(page, project_root)
    page.set_value("deploy_root", FOREIGN_CONTENT + r"\releases")
    assert page.overlapping_paths() == ()


def test_a_deploy_root_inside_another_sites_content_is_called_out_on_the_review(
    qtbot: object, controller: AppController, page: SetupPage, project_root: Path
) -> None:
    """
    Once the server has been read, the review names the site whose files pruning would delete.

    Raised to FAIL rather than left as a note. The journal has no record of a stranger's files, so
    this is the one mistake on the review that cannot be undone by the tool that made it.

    TAGS: gui-tests, path-overlap, site, safety, presentation, severity
    """
    answer_everything(page, project_root)
    read_the_server(qtbot, controller, page)

    page.set_value("deploy_root", FOREIGN_CONTENT + r"\releases")
    assert FOREIGN_SITE in page.overlapping_paths()

    page.select_step("review")
    panel = page.panel("review")
    assert panel is not None
    assert FOREIGN_SITE in panel.consequence
    assert panel.severity == "fail"


def test_a_root_of_its_own_leaves_the_reviews_ordinary_callout_in_place(
    qtbot: object, controller: AppController, page: SetupPage, project_root: Path
) -> None:
    """
    No overlap puts the step's own consequence back, so the callout cannot stick from a prior look.

    TAGS: gui-tests, path-overlap, presentation, ux
    """
    answer_everything(page, project_root)
    read_the_server(qtbot, controller, page)

    page.set_value("deploy_root", FOREIGN_CONTENT + r"\releases")
    page.select_step("review")
    page.set_value("deploy_root", r"C:\sites\acme-www")
    page.select_step("names")
    page.select_step("review")

    panel = page.panel("review")
    assert panel is not None
    assert page.overlapping_paths() == ()
    assert panel.consequence == SETUP_STEPS[-1].consequence


# --------------------------------------------------------------------------------------
# Finishing
# --------------------------------------------------------------------------------------


def test_finishing_writes_a_profile_the_store_can_read_back(
    page: SetupPage, project_root: Path, store: DeploymentProfileStore, controller: AppController
) -> None:
    """
    The point of the whole flow: one file on disk, and a project the session has open.

    Read back through the store rather than from the object in hand, because the failure this
    guards against is a profile that validates in memory and cannot be round-tripped.

    TAGS: gui-tests, project, deployment, configuration, workflow
    """
    answer_everything(page, project_root)
    page.select_step("review")

    saved = page.save_project()
    assert saved is not None
    assert page.saved_project is saved
    assert controller.project is not None
    assert controller.project.id == saved.id
    assert "Deploy stage is now open" in page.result("review")

    reloaded = store.get(saved.id)
    assert reloaded is not None
    assert reloaded.display_name == "Acme public site"
    assert reloaded.site_name == "acme-www"
    assert reloaded.app_pool_name == "acme-www"
    assert str(reloaded.deploy_root) == r"C:\sites\acme-www"
    assert str(reloaded.project_root) == str(project_root)
    assert reloaded.host_header == HOST
    assert [binding.port for binding in reloaded.bindings] == [80]
    assert store.path_for(saved.id).is_file()


def test_finishing_announces_the_project_to_anything_watching_the_flow(
    qtbot: object, page: SetupPage, project_root: Path
) -> None:
    """
    `finished` carries the saved profile, which is how a shell learns the walkthrough is over.

    TAGS: gui-tests, project, navigation, workflow
    """
    answer_everything(page, project_root)
    with qtbot.waitSignal(page.finished, timeout=WAIT_MS) as caught:
        assert page.save_project() is not None
    assert caught.args[0].display_name == "Acme public site"


def test_an_https_answer_becomes_an_sni_binding_and_nothing_else(
    page: SetupPage, project_root: Path, store: DeploymentProfileStore
) -> None:
    """
    Ticking HTTPS adds 443 scoped to the host name; there is no path here to an IP-based binding.

    TAGS: gui-tests, binding, sni, ssl, host-header, safety
    """
    answer_everything(page, project_root)
    page.set_value("https", "yes")
    page.set_value("certificate_thumbprint", "A" * 40)

    saved = page.save_project()
    assert saved is not None
    reloaded = store.get(saved.id)
    assert reloaded is not None

    secure = [binding for binding in reloaded.bindings if binding.protocol == "https"]
    assert len(secure) == 1
    assert secure[0].port == 443
    assert secure[0].host_header == HOST
    assert secure[0].ssl_flags.value == 1
    assert secure[0].certificate_thumbprint == "A" * 40


def test_the_saved_profile_carries_no_secret_and_no_environment(
    page: SetupPage, project_root: Path, store: DeploymentProfileStore
) -> None:
    """
    The file is cleartext in the operator's own profile directory, so nothing sensitive reaches it.

    The server is referenced by id; the credential behind that id stays in Credential Manager, and
    environment variables — the other place a secret reliably turns up — are collected per run.

    TAGS: gui-tests, project, security, credential-store, configuration
    """
    answer_everything(page, project_root)
    saved = page.save_project()
    assert saved is not None

    written = store.path_for(saved.id).read_text(encoding="utf-8").casefold()
    for forbidden in ("password", "secret", "environment", "passphrase", "token"):
        assert forbidden not in written
    assert saved.server_profile_id


def test_saving_twice_produces_two_projects_rather_than_overwriting_one(
    page: SetupPage, project_root: Path, store: DeploymentProfileStore
) -> None:
    """
    A second walkthrough under the same name gets an id of its own, so nothing is lost silently.

    TAGS: gui-tests, project, configuration, naming
    """
    answer_everything(page, project_root)
    first = page.save_project()
    assert first is not None

    second = page.save_project()
    assert second is not None
    assert second.id != first.id
    assert {profile.id for profile in store.load()} >= {first.id, second.id}


# --------------------------------------------------------------------------------------
# Screenshots
# --------------------------------------------------------------------------------------


def test_every_step_is_captured_for_review(
    qapp: QApplication,
    qtbot: object,
    controller: AppController,
    store: DeploymentProfileStore,
    servers: ProfileStore,
    project_root: Path,
    artifacts_dir: Path,
) -> None:
    """
    One image per step, so the copy and the layout can be reviewed without running the tool.

    The QApplication is session-scoped, so the theme is put back afterwards; a test that themed it
    and walked away would change the appearance of every widget test that ran after it.

    TAGS: gui-tests, screenshots, artifacts, visual-review, design
    """
    style, palette = qapp.style().objectName(), qapp.palette()
    sheet, font = qapp.styleSheet(), qapp.font()
    apply_theme(qapp)
    try:
        built = build_page(qtbot, controller, store, servers)
        answer_everything(built, project_root)
        built.resize(1000, 760)
        built.show()
        qtbot.waitExposed(built)

        destination = artifacts_dir / TICKET
        destination.mkdir(parents=True, exist_ok=True)
        for step in SETUP_STEPS:
            built.select_step(step.key)
            qtbot.wait(30)
            shot = destination / f"step-{step.number}-{step.key}.png"
            shutil.copyfile(qtbot.screenshot(built), shot)
            assert shot.stat().st_size > 0
    finally:
        qapp.setStyle(style)
        qapp.setPalette(palette)
        qapp.setStyleSheet(sheet)
        qapp.setFont(font)

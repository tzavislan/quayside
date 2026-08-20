"""
Step two of the guided flow: choosing a server, and creating one when there is nothing to choose.

Its own module because this is the only step of the eight that writes anything before the flow
finishes. It saves a server profile, and it puts a password into Windows Credential Manager, so
the questions worth asking here are not the flow's questions — they are what was created, what was
not created when the operator changed their mind, and where the secret went.

Three properties carry the weight.

**The step is not a dead end.** On a genuine first run there are no saved profiles, and the step
used to answer that by naming another screen. It now offers to create one in place, and what it
creates is selected, usable, and testable without a restart.

**Cancel is a real cancel.** A filled-in editor that is backed out of leaves no profile, no
credential, and — the part that is easy to get wrong — no disturbance to the answers the wizard
was already holding underneath it.

**The secret reaches Credential Manager and nothing else.** That constraint is the whole reason
this step used to send people away, and it is the one thing that had to survive the change. It is
asserted against the profile file and the project file both, with a dictionary keyring standing in
for the platform's own.

TAGS: gui-tests, pyside6, offscreen, server-profile, credentials, keyring, security, connectivity
LINKS:
- src/quayside/ui/pages/setup/servers.py — ServerStep, the behaviour under test
- src/quayside/ui/widgets/server_form.py — ServerFormDialog, the editor it opens
- src/quayside/core/transport/detect.py — winrm_probe_port, whose 5985 sentinel the editor's
  WinRM field has to represent honestly
- src/quayside/ui/pages/setup/steps.py — the refusal step two shows when nothing is chosen
- tests/gui/setup_support.py — the project, the resolver, the keyring and the page fixtures
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from PySide6.QtWidgets import QSpinBox

from quayside.controllers.app_controller import AppController, AppOptions
from quayside.core.config import ProfileStore
from quayside.core.config.deployments import DeploymentProfileStore
from quayside.core.credentials import CredentialStore
from quayside.core.models import DEFAULT_WINRM_HTTP_PORT, DEFAULT_WINRM_HTTPS_PORT
from quayside.core.transport.detect import winrm_probe_port
from quayside.ui.pages.setup import SetupPage, blocking_problem
from quayside.ui.widgets.server_form import ServerFormDialog

from .setup_support import (
    WAIT_MS,
    FakeKeyring,
    answer_everything,
    build_page,
    write_project,
)

pytestmark = pytest.mark.gui

# The target created in the flow, and a password that must never appear in a file. The key is the
# fake private key the credential store refuses, so the refusal can be exercised without one.
NEW_SERVER_NAME = "web-09 (staging)"
NEW_SERVER_ID = "web-09-staging"
NEW_SERVER_HOST = "web-09.example.com"
NEW_SERVER_SECRET = "correct horse battery staple"
FAKE_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + ("A" * 64 + "\n") * 4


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
def keyring() -> FakeKeyring:
    """
    The credential backend this module's page writes to, in place of Credential Manager.

    TAGS: gui-tests, fixtures, credentials
    """
    return FakeKeyring()


@pytest.fixture
def project_root(tmp_path: Path) -> Path:
    """
    A deployable Next.js project on this machine, declaring standalone output.

    TAGS: gui-tests, fixtures, nextjs, project
    """
    return write_project(tmp_path / "acme-www")


@pytest.fixture
def page(
    qtbot: object,
    controller: AppController,
    store: DeploymentProfileStore,
    servers: ProfileStore,
    keyring: FakeKeyring,
) -> SetupPage:
    """
    The flow under test, over temporary stores and a dictionary keyring.

    TAGS: gui-tests, fixtures, project, deployment
    """
    return build_page(qtbot, controller, store, servers, keyring)


def open_the_editor(page: SetupPage, secret: str = "") -> ServerFormDialog:
    """
    Press "Add server..." on step two and fill the editor in, stopping short of saving.

    Driven through `run_action` rather than by clicking, for the same reason the other checks are:
    the button is wired to that dispatcher, so calling it exercises the same path a click takes
    without needing the dialog to be exposed on a screen no test has.

    TAGS: gui-tests, server-profile, credentials, fixtures
    """
    page.select_step("server")
    assert page.run_action("add_server") is True

    dialog = page.server_dialog
    assert dialog is not None
    dialog.set_value("displayNameField", NEW_SERVER_NAME)
    dialog.set_value("hostField", NEW_SERVER_HOST)
    dialog.set_value("usernameField", "deploy")
    if secret:
        dialog.set_value("secretField", secret)
    return dialog


# --------------------------------------------------------------------------------------
# What the editor asks for, and what it stores
# --------------------------------------------------------------------------------------


def winrm_field(dialog: ServerFormDialog) -> QSpinBox:
    """
    The WinRM port spin box inside the editor.

    TAGS: gui-tests, server-profile, lookup
    """
    field = dialog.form.findChild(QSpinBox, "winrmPortField")
    assert field is not None
    return field


def test_the_editor_asks_for_no_winrm_port_and_stores_the_sentinel(
    page: SetupPage, servers: ProfileStore
) -> None:
    """
    The dialog opens on "Automatic (HTTPS 5986)" and saves the 5985 that means "not configured".

    This is the field the operator who filed the defect stopped on: it read `5985`, quayside
    never connects on 5985, and nothing said the number meant "decide later". The fix lives in
    `ServerForm`, so what is asserted here is that the dialog inherited it rather than that the
    dialog was patched.

    TAGS: gui-tests, server-profile, winrm, transport, presentation, ux
    """
    dialog = open_the_editor(page)

    field = winrm_field(dialog)
    assert field.value() == 0
    assert field.text() == f"Automatic (HTTPS {DEFAULT_WINRM_HTTPS_PORT})"
    assert str(DEFAULT_WINRM_HTTP_PORT) not in field.text()

    assert dialog.save() is True
    saved = servers.get(NEW_SERVER_ID)
    assert saved is not None
    assert saved.winrm_port == DEFAULT_WINRM_HTTP_PORT
    assert winrm_probe_port(saved) == DEFAULT_WINRM_HTTPS_PORT


def test_a_winrm_port_typed_into_the_editor_is_stored_as_typed(
    page: SetupPage, servers: ProfileStore
) -> None:
    """
    An explicit listener port survives the dialog and is the port that will be probed.

    TAGS: gui-tests, server-profile, winrm, transport, configuration
    """
    dialog = open_the_editor(page)
    winrm_field(dialog).setValue(15986)

    assert dialog.save() is True
    saved = servers.get(NEW_SERVER_ID)
    assert saved is not None
    assert saved.winrm_port == 15986
    assert winrm_probe_port(saved) == 15986


# --------------------------------------------------------------------------------------
# Choosing one, and refusing to move without one
# --------------------------------------------------------------------------------------


def test_a_step_with_no_server_will_not_advance_and_offers_to_create_one(
    page: SetupPage,
) -> None:
    """
    Next stays put, and the reason names the button on this step rather than another screen.

    The old wording sent the operator to the Connections page. On a first run that list is empty
    by definition, so the second step of the primary entry path told every new user to abandon the
    flow they had just started.

    TAGS: gui-tests, validation, navigation, ux, server-profile
    """
    page.select_step("server")
    page.set_value("server_profile_id", "")

    assert page.next_button.isEnabled() is False
    assert page.advance() is False
    assert page.current_step_key == "server"
    assert "Add server" in page.hint
    assert "Connections page" not in page.hint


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


# --------------------------------------------------------------------------------------
# Step two creates the target it needs, without leaving the flow
# --------------------------------------------------------------------------------------


def test_step_two_offers_an_add_server_action_beside_its_connection_test(
    page: SetupPage,
) -> None:
    """
    Both offers are on the step, and neither one has replaced the other.

    TAGS: gui-tests, server-profile, ux, navigation
    """
    add = page.action_button("add_server")
    assert add is not None
    assert add.text() == "Add server..."
    assert page.action_button("connection") is not None


def test_adding_a_server_selects_it_and_leaves_the_operator_on_step_two(
    page: SetupPage, servers: ProfileStore
) -> None:
    """
    Save, and the target is in the store, chosen in the Server field, and the step can be left.

    The flow does not move on its own. An editor that advanced the wizard on save would take the
    operator past the connection test, which is the one thing on this step worth doing next.

    TAGS: gui-tests, server-profile, navigation, configuration, ux
    """
    dialog = open_the_editor(page)
    assert dialog.save() is True

    saved = servers.get(NEW_SERVER_ID)
    assert saved is not None
    assert saved.host == NEW_SERVER_HOST

    assert page.value("server_profile_id") == NEW_SERVER_ID
    chosen = page.selected_server()
    assert chosen is not None and chosen.id == NEW_SERVER_ID
    assert page.current_step_key == "server"
    assert page.server_dialog is None
    assert blocking_problem("server", page.values) == ""
    assert page.advance() is True
    assert page.current_step_key == "project"


def test_cancelling_the_editor_creates_nothing_and_disturbs_no_answer(
    page: SetupPage, project_root: Path, servers: ProfileStore, keyring: FakeKeyring
) -> None:
    """
    A filled-in editor that is cancelled leaves no profile, no credential, and no changed answer.

    Every field is answered first, because the failure this guards against is not "the profile was
    written anyway" but "the wizard was reset by a dialog the operator backed out of".

    TAGS: gui-tests, server-profile, credentials, ux, configuration
    """
    answer_everything(page, project_root)
    before = page.values

    dialog = open_the_editor(page, secret=NEW_SERVER_SECRET)
    dialog.cancel()

    assert servers.load() == ()
    assert servers.get(NEW_SERVER_ID) is None
    assert keyring.entries == {}
    assert page.values == before
    assert page.current_step_key == "server"
    assert page.server_dialog is None


def test_the_password_reaches_credential_manager_and_no_file_at_all(
    page: SetupPage,
    project_root: Path,
    servers: ProfileStore,
    store: DeploymentProfileStore,
    keyring: FakeKeyring,
    tmp_path: Path,
) -> None:
    """
    The secret typed in the editor is in the credential backend and in neither file on disk.

    This is the constraint the detour used to be justified by, and it is the one thing about the
    old arrangement that had to survive: a password belongs in Windows Credential Manager, and a
    profile file or a project file that could be copied off this machine must not carry one.

    TAGS: gui-tests, credentials, keyring, security, secrets, configuration
    """
    dialog = open_the_editor(page, secret=NEW_SERVER_SECRET)
    assert dialog.save() is True

    profile = page.selected_server()
    assert profile is not None
    assert CredentialStore(keyring).password_for(profile) == NEW_SERVER_SECRET
    assert list(keyring.entries.values()) == [NEW_SERVER_SECRET]

    answer_everything(page, project_root)
    saved = page.save_project()
    assert saved is not None

    profile_file = (tmp_path / "profiles.json").read_text(encoding="utf-8")
    project_file = store.path_for(saved.id).read_text(encoding="utf-8")
    assert NEW_SERVER_SECRET not in profile_file
    assert NEW_SERVER_SECRET not in project_file

    # Read rather than grepped: the temporary directory is named after this test, so a substring
    # check for "password" matches the path and not the content it is supposed to be judging.
    entry = next(row for row in json.loads(profile_file)["profiles"] if row["id"] == NEW_SERVER_ID)
    assert not [key for key in entry if "password" in key or "secret" in key]
    assert saved.server_profile_id == NEW_SERVER_ID


def test_a_secret_the_credential_store_refuses_leaves_no_profile_behind(
    page: SetupPage, servers: ProfileStore, keyring: FakeKeyring
) -> None:
    """
    Pasted key material is refused, the editor stays open, and nothing was created.

    Order matters here and is asserted rather than assumed: the secret is checked before the
    profile is written, so a refusal cannot leave a target in the list that the operator never
    knowingly agreed to.

    TAGS: gui-tests, credentials, security, secrets, validation, server-profile
    """
    dialog = open_the_editor(page, secret=FAKE_KEY)
    assert dialog.save() is False

    assert servers.load() == ()
    assert keyring.entries == {}
    assert dialog.profile is None
    assert page.server_dialog is dialog
    assert "1280" in dialog.notice
    assert page.value("server_profile_id") != NEW_SERVER_ID


def test_a_target_created_in_the_flow_can_be_tested_without_a_restart(
    qtbot: object, page: SetupPage
) -> None:
    """
    "Test this connection" answers for a profile that did not exist when the page was built.

    The list is reloaded from the controller on save rather than appended to, which is what makes
    the new target a real `ServerProfile` the probe can be pointed at.

    TAGS: gui-tests, server-profile, connectivity, transport, ux
    """
    dialog = open_the_editor(page)
    assert dialog.save() is True

    with qtbot.waitSignal(page.checked, timeout=WAIT_MS):
        assert page.test_connection() is True

    assert "Connected over simulated" in page.result("server")

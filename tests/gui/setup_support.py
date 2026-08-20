"""
The project, the resolver, the keyring and the page every guided-flow test is driven against.

Two modules exercise the eight-step setup flow: `test_setup_page.py` walks it end to end, and
`test_setup_servers.py` stays on step two, where a server profile is chosen or created. They need
the same scaffolding — a synthetic Next.js project, a resolver that answers from a table, a
credential backend that is a dictionary, and a `SetupPage` wired to all three — so it lives here
rather than being written twice and drifting.

Builders and not fixtures, deliberately. Every module in `tests/gui/` declares its own `page` and
its own `controller`, and a fixture that arrived by import would shadow the parameter of every
test that asked for one. So the scaffolding is plain callables here, and each module wraps the
ones it wants in fixtures of its own — which is also how a reader of either module can see what it
is standing on without opening this file.

Nothing here reaches the network, a real server, or the developer's own saved work. The stores are
under `tmp_path`, the resolver is a dictionary, the credential backend is a dictionary, and the
server side is the modelled estate the simulated transport answers from.

TAGS: gui-tests, fixtures, test-infrastructure, project, deployment, credentials, dns
LINKS:
- tests/gui/test_setup_page.py — the flow end to end, built on these
- tests/gui/test_setup_servers.py — step two and its editor, built on these
- src/quayside/ui/pages/setup/page.py — SetupPage, what `build_page` constructs
- src/quayside/core/credentials/store.py — CredentialStore, given `FakeKeyring` here
- tests/gui/README.md — the conventions this follows
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from quayside.controllers.app_controller import AppController
from quayside.controllers.connection_controller import ConnectionController
from quayside.controllers.dns_controller import DnsController
from quayside.controllers.inventory_controller import InventoryController
from quayside.controllers.project_controller import ProjectController
from quayside.core.config import ProfileStore
from quayside.core.config.deployments import DeploymentProfileStore
from quayside.core.credentials import CredentialStore
from quayside.core.dns import HostResolution
from quayside.ui.pages.setup import SetupPage

# Same reason as tests/gui/test_dns_page.py: the offscreen platform builds its font database from
# QT_QPA_FONTDIR alone, and with none set every glyph in a screenshot is an empty box.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

TICKET = "setup"
WAIT_MS = 15000

HOST = "www.acme.example"
SERVER_ADDRESS = "203.0.113.10"

# --------------------------------------------------------------------------------------
# Building a project, a resolver, a credential backend and a page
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


class FakeKeyring:
    """
    A credential backend that is a dictionary.

    The flow can now write a password, so every page built here is given one of these. Without it
    a test would put an entry in the developer's own Credential Manager and leave it there.

    TAGS: gui-tests, credentials, test-infrastructure
    """

    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], str] = {}

    def get_password(self, service_name: str, username: str) -> str | None:
        """
        Return the stored value, or None.

        TAGS: gui-tests, credentials
        """
        return self.entries.get((service_name, username))

    def set_password(self, service_name: str, username: str, password: str) -> None:
        """
        Store a value.

        TAGS: gui-tests, credentials
        """
        self.entries[(service_name, username)] = password

    def delete_password(self, service_name: str, username: str) -> None:
        """
        Remove a value, raising `KeyError` when there is none.

        TAGS: gui-tests, credentials
        """
        del self.entries[(service_name, username)]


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


def build_page(
    qtbot: object,
    controller: AppController,
    store: DeploymentProfileStore,
    servers: ProfileStore,
    keyring: FakeKeyring | None = None,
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
        connections=ConnectionController(
            controller,
            store=servers,
            credentials=CredentialStore(keyring if keyring is not None else FakeKeyring()),
        ),
        inventory=InventoryController(controller),
        dns=DnsController(controller, resolve=resolver({HOST: [SERVER_ADDRESS]})),
    )
    qtbot.addWidget(built)
    return built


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

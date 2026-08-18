"""
One page per pipeline stage, resolved by name from the shell's `PAGE_SPECS`.

`main_window.py` imports nothing from here at module scope. It resolves a `module:attribute`
string at construction time, so a stage whose page is not written yet costs a placeholder rather
than an `ImportError` at startup — and a page listed here that fails to import degrades the same
way, with the reason shown on screen.

A page added to this package has to be re-exported below to be found. That is the one manual step
in the mechanism, and the shell's placeholder names the attribute it looked for when it is missed.

TAGS: gui, pyside6, package, re-export, navigation
LINKS:
- src/quayside/ui/pages/README.md — the page contract and how a stage is registered
- src/quayside/ui/main_window.py — PAGE_SPECS, which resolves the names exported here
- src/quayside/ui/pages/welcome_page.py — the launch screen, shown before any project is open
- src/quayside/ui/pages/connections_page.py — the connect stage
- src/quayside/ui/pages/inventory_page.py — the inventory stage
- src/quayside/ui/pages/dns_page.py — the DNS stage, which reads something other than the server
- src/quayside/ui/pages/deploy/README.md — the deploy stage, which is a package of five sub-stages
- src/quayside/ui/pages/deployments_page.py — the deployments stage, and rollback review
- src/quayside/ui/pages/settings_page.py — defaults, credentials, and the refusal list
- src/quayside/controllers/README.md — the layer every page reaches the engine through
"""

from quayside.ui.pages.connections_page import ConnectionsPage
from quayside.ui.pages.deploy import DeployPage
from quayside.ui.pages.deployments_page import DeploymentsPage
from quayside.ui.pages.dns_page import DnsPage
from quayside.ui.pages.inventory_page import InventoryPage
from quayside.ui.pages.settings_page import SettingsPage
from quayside.ui.pages.welcome_page import WelcomePage

__all__ = [
    "ConnectionsPage",
    "DeployPage",
    "DeploymentsPage",
    "DnsPage",
    "InventoryPage",
    "SettingsPage",
    "WelcomePage",
]

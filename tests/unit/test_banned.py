"""
The banned-operation lint must refuse the operations that break other people's sites.

These tests are the reason the guarantee is credible. The rule table in `docs/safety-model.md` is
a promise; this file is the evidence, and it is written to fail if someone later adds a plausible
escape hatch.

Two categories matter beyond the obvious. **Obfuscation** — the same command arrives quoted,
cased differently, or chained behind a semicolon, and a lint that recognises one spelling
recognises nothing. And **false positives** — a lint that refuses legitimate work gets disabled,
so the safe operations are asserted to pass just as carefully as the dangerous ones are asserted
to fail.

TAGS: unit-tests, safety, banned-operation, veto, security
LINKS:
- src/quayside/core/safety/banned.py — the module under test
- docs/safety-model.md — section 4, the rule table these assertions encode
- src/quayside/core/errors.py — BannedOperationError and its structured fields
"""

from __future__ import annotations

import pytest

from quayside.core.errors import BannedOperationError
from quayside.core.safety.banned import (
    RULES,
    SUPERVISED_RESTORE_TOKEN,
    explain_rules,
    lint_command,
    lint_script,
    split_statements,
)


class FakeOwnership:
    """
    An ownership view that owns exactly the names it was given.

    TAGS: unit-tests, fixtures, ownership-registry
    """

    def __init__(self, sites: set[str] | None = None, pools: set[str] | None = None) -> None:
        self.sites = {name.lower() for name in (sites or set())}
        self.pools = {name.lower() for name in (pools or set())}

    def owns_site(self, name: str) -> bool:
        """
        TAGS: unit-tests, ownership-registry
        """
        return name.strip().lower() in self.sites

    def owns_app_pool(self, name: str) -> bool:
        """
        TAGS: unit-tests, ownership-registry
        """
        return name.strip().lower() in self.pools


OWNS_OURS = FakeOwnership(sites={"zavventures"}, pools={"zavventures-pool"})
OWNS_NOTHING = FakeOwnership()


def _refusal(command: str, **kwargs) -> BannedOperationError:
    """
    Assert the command is refused and return the error for inspection.

    TAGS: unit-tests, safety, helper
    """
    with pytest.raises(BannedOperationError) as caught:
        lint_command(command, **kwargs)
    return caught.value


# --------------------------------------------------------------------------------------
# Server-wide restarts
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "iisreset",
        "IISRESET /restart",
        "iisreset.exe /noforce",
        r"C:\Windows\System32\iisreset.exe",
        "Write-Host ok; iisreset",
        "mkdir C:\\sites\\x && iisreset",
    ],
)
def test_iisreset_is_refused_however_it_is_spelled(command: str) -> None:
    """
    Casing, extension, full path, and chaining behind another statement all still refuse.

    Chaining is the one that matters most: the dangerous half of `mkdir x; iisreset` is the half a
    naive lint never looks at.

    TAGS: unit-tests, safety, banned-operation, obfuscation
    """
    assert _refusal(command).rule == "server-restart"


@pytest.mark.parametrize(
    "command",
    [
        "Restart-Service W3SVC",
        "restart-service w3svc",
        'Restart-Service "W3SVC" -Force',
        "Stop-Service WAS -Force",
        "Stop-Service -Name WMSVC",
        "net stop w3svc",
        "sc stop W3SVC",
        "sc.exe config w3svc start= disabled",
    ],
)
def test_web_service_control_is_refused(command: str) -> None:
    """
    The machine-wide IIS services cannot be cycled by any spelling, cmdlet or native.

    TAGS: unit-tests, safety, banned-operation, iis
    """
    assert _refusal(command).rule == "web-service-control"


def test_recycling_our_own_pool_is_allowed() -> None:
    """
    The scoped alternative must work, or the ban is unusable and gets removed.

    TAGS: unit-tests, safety, app-pool, false-positive
    """
    lint_command("Restart-WebAppPool zavventures-pool", ownership=OWNS_OURS)


# --------------------------------------------------------------------------------------
# applicationHost.config
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        r"Set-Content C:\Windows\System32\inetsrv\config\applicationHost.config $xml",
        r"$xml | Out-File C:\Windows\System32\inetsrv\config\applicationHost.config",
        r"Copy-Item .\new.config C:\Windows\System32\inetsrv\config\applicationHost.config",
        r"Remove-Item C:\Windows\System32\inetsrv\config\applicationHost.config",
        r"[IO.File]::WriteAllText('...\applicationHost.config', $text)",
    ],
)
def test_direct_apphost_writes_are_refused(command: str) -> None:
    """
    Every write verb aimed at applicationHost.config is refused, including through a pipe.

    TAGS: unit-tests, safety, banned-operation, iis, application-host-config
    """
    assert _refusal(command).rule == "apphost-direct-write"


def test_reading_apphost_config_is_allowed() -> None:
    """
    Reading it is how the inventory works. Only writing is banned.

    TAGS: unit-tests, safety, read-only, false-positive
    """
    lint_command(r"Get-Content C:\Windows\System32\inetsrv\config\applicationHost.config -Raw")


def test_appcmd_is_the_sanctioned_path() -> None:
    """
    appcmd validates and snapshots, so it is permitted where a direct write is not.

    TAGS: unit-tests, safety, appcmd, false-positive
    """
    lint_command(
        "appcmd set config -section:system.applicationHost/sites /commit:apphost",
        ownership=OWNS_OURS,
    )


# --------------------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "netsh http add sslcert ipport=0.0.0.0:443 certhash=abc appid={1}",
        "netsh http update sslcert ipport=0.0.0.0:443 certhash=abc",
        "netsh http delete sslcert ipport=0.0.0.0:443",
        "netsh http add sslcert ipport=[::]:443 certhash=abc",
    ],
)
def test_machine_wide_tls_binding_is_refused(command: str) -> None:
    """
    Touching the 0.0.0.0:443 certificate binding re-certificates every HTTPS site on the box.

    TAGS: unit-tests, safety, banned-operation, ssl, sni
    """
    assert _refusal(command).rule == "machine-wide-tls"


def test_sni_binding_is_allowed() -> None:
    """
    An SNI binding is scoped to one hostname and is the sanctioned way to add HTTPS.

    TAGS: unit-tests, safety, sni, false-positive
    """
    lint_command(
        "netsh http add sslcert hostnameport=zavventures.com:443 certhash=abc "
        "appid={4dc3e181-e14b-4a21-b022-59fc669b0914} certstorename=My"
    )


def test_non_sni_binding_on_443_is_refused() -> None:
    """
    sslFlags=0 on 443 claims the shared endpoint even when netsh is not involved.

    TAGS: unit-tests, safety, banned-operation, sni, binding
    """
    error = _refusal("appcmd set site /site.name:x /bindings.[protocol='https'"
                     ",bindingInformation='*:443:example.com'].sslFlags:0")
    assert error.rule == "non-sni-binding"


# --------------------------------------------------------------------------------------
# Node
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", ["nvm use 22", "NVM USE lts", r"C:\nvm\nvm.exe use 20.11.0"])
def test_nvm_use_is_refused(command: str) -> None:
    """
    `nvm use` re-points the global Node symlink for every service on the machine.

    TAGS: unit-tests, safety, banned-operation, node, nvm
    """
    assert _refusal(command).rule == "global-node-switch"


def test_reading_nvm_state_is_allowed() -> None:
    """
    Inventory needs to know what nvm has; only switching is banned.

    TAGS: unit-tests, safety, node, nvm, false-positive
    """
    lint_command("nvm list")
    lint_command("nvm root")


@pytest.mark.parametrize("command", ["node server.js", "node.exe server.js", "& node server.js"])
def test_bare_node_is_refused(command: str) -> None:
    """
    A bare interpreter resolves through PATH, so the runtime changes when anything else does.

    TAGS: unit-tests, safety, banned-operation, node, path
    """
    assert _refusal(command).rule == "bare-node-interpreter"


@pytest.mark.parametrize(
    "command",
    [
        r'"C:\Program Files\nodejs\node.exe" server.js',
        r"C:\ProgramData\quayside\node\v22.20.0\node.exe .\server.js",
        r"& '%ProgramData%\quayside\node\v22\node.exe' server.js",
    ],
)
def test_absolute_node_paths_are_allowed(command: str) -> None:
    """
    Pinning the interpreter is the required alternative, so it must pass cleanly.

    TAGS: unit-tests, safety, node, false-positive
    """
    lint_command(command)


# --------------------------------------------------------------------------------------
# Ownership
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "Stop-Website GammaWeb",
        "Remove-Website BetaApp",
        "appcmd delete site /site.name:AlphaApi",
        "appcmd stop apppool /apppool.name:DefaultAppPool",
        r"Set-ItemProperty IIS:\Sites\GammaWeb -Name physicalPath -Value C:\x",
        "Restart-WebAppPool DefaultAppPool",
    ],
)
def test_mutating_a_foreign_object_is_refused(command: str) -> None:
    """
    Every recognised mutation aimed at a site or pool we did not create is refused.

    These are real site names from a real server. Any one of them is somebody's business.

    TAGS: unit-tests, safety, ownership-registry, veto
    """
    error = _refusal(command, ownership=OWNS_NOTHING)
    assert error.rule == "foreign-object-mutation"


@pytest.mark.parametrize(
    "command",
    [
        "Stop-Website zavventures",
        "appcmd start site /site.name:zavventures",
        "Restart-WebAppPool zavventures-pool",
        r"Set-ItemProperty IIS:\Sites\zavventures -Name physicalPath -Value C:\sites\zav",
    ],
)
def test_mutating_our_own_object_is_allowed(command: str) -> None:
    """
    The tool must be able to manage what it created, or it cannot deploy at all.

    TAGS: unit-tests, safety, ownership-registry, false-positive
    """
    lint_command(command, ownership=OWNS_OURS)


def test_reading_a_foreign_site_is_allowed() -> None:
    """
    Inventory reads every site on the box. Only mutation is gated on ownership.

    TAGS: unit-tests, safety, ownership-registry, read-only, false-positive
    """
    lint_command("appcmd list sites /xml", ownership=OWNS_NOTHING)
    lint_command("Get-Website -Name GammaWeb", ownership=OWNS_NOTHING)


def test_ownership_rule_cannot_fire_without_a_view() -> None:
    """
    Documents the sharp edge: `lint_command` without an ownership view skips the ownership rule.

    This is why `lint_script` requires one. If this behaviour ever changes, the executor's
    contract should be revisited rather than this test simply updated.

    TAGS: unit-tests, safety, ownership-registry, contract
    """
    lint_command("Stop-Website GammaWeb")


def test_lint_script_requires_ownership() -> None:
    """
    The whole-script entry point cannot be called without the ownership view.

    TAGS: unit-tests, safety, ownership-registry, contract
    """
    with pytest.raises(TypeError):
        lint_script("Stop-Website GammaWeb")  # type: ignore[call-arg]


# --------------------------------------------------------------------------------------
# Supervised restore
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    ["appcmd restore backup quayside_20260815", "Restore-WebConfiguration -Name quayside"],
)
def test_config_restore_is_refused_by_default(command: str) -> None:
    """
    A server-wide restore reverts every site and undoes unrelated administrator changes.

    TAGS: unit-tests, safety, banned-operation, rollback
    """
    assert _refusal(command).rule == "unsupervised-config-restore"


def test_config_restore_is_permitted_with_the_supervised_token() -> None:
    """
    An attended, explicitly chosen restore is allowed — and only that.

    TAGS: unit-tests, safety, rollback, gate
    """
    lint_command(
        "appcmd restore backup quayside_20260815", supervised=SUPERVISED_RESTORE_TOKEN
    )


def test_a_wrong_token_does_not_permit_a_restore() -> None:
    """
    The token is an exact value, not a truthiness check.

    TAGS: unit-tests, safety, rollback, security
    """
    assert _refusal("Restore-WebConfiguration", supervised="yes").rule == (
        "unsupervised-config-restore"
    )


def test_the_token_does_not_unlock_anything_else() -> None:
    """
    Supervision covers the restore alone; it is not a global override.

    This is the test that fails if someone later widens the token into a `force` flag.

    TAGS: unit-tests, safety, veto, contract
    """
    with pytest.raises(BannedOperationError):
        lint_command("iisreset", supervised=SUPERVISED_RESTORE_TOKEN)


# --------------------------------------------------------------------------------------
# Machinery
# --------------------------------------------------------------------------------------


def test_statements_split_on_every_separator() -> None:
    """
    Newlines, semicolons, pipes, and both boolean operators all separate statements.

    TAGS: unit-tests, safety, normalization, powershell
    """
    parts = split_statements("mkdir x; echo y && echo z || echo w | Out-Null\necho done")
    assert "mkdir x" in parts
    assert "echo done" in parts
    assert len(parts) >= 5


def test_the_refusal_names_the_rule_and_explains_the_blast_radius() -> None:
    """
    The message must say what would break, not restate the pattern.

    A refusal that reads as a bug gets worked around; one that explains the consequence is
    respected. The structured fields exist so a UI does not have to parse prose.

    TAGS: unit-tests, safety, failure-messages
    """
    error = _refusal("iisreset")
    assert error.rule == "server-restart"
    assert error.command == "iisreset"
    assert "every site" in error.reason
    assert "iisreset" in str(error) or "every site" in str(error)


def test_every_rule_is_documented() -> None:
    """
    `explain_rules` covers every rule plus the two shape-based checks outside the table.

    The UI and the docs render from this, so a rule missing here is a rule nobody can discover.

    TAGS: unit-tests, safety, documentation
    """
    documented = {rule_id for rule_id, _, _ in explain_rules()}
    assert {rule.rule_id for rule in RULES} <= documented
    assert "foreign-object-mutation" in documented
    assert "bare-node-interpreter" in documented
    for _, summary, reason in explain_rules():
        assert summary and reason


def test_there_is_no_force_parameter() -> None:
    """
    The lint exposes no way to bypass a rule wholesale.

    An escape hatch on any of these converts a guarantee into a default, and defaults get used at
    2am by someone not thinking about whose site is on port 443. If this test is ever failing
    because a bypass was added, the bypass is the bug.

    TAGS: unit-tests, safety, veto, contract
    """
    import inspect

    parameters = set(inspect.signature(lint_command).parameters)
    assert parameters == {"command", "ownership", "supervised"}
    for forbidden in ("force", "allow", "skip", "override", "ignore", "unsafe"):
        assert forbidden not in parameters


def test_a_clean_deployment_command_passes() -> None:
    """
    A realistic sequence from an actual deploy must lint clean end to end.

    TAGS: unit-tests, safety, false-positive, deployment
    """
    lint_command(
        r"New-Item -ItemType Directory -Path C:\sites\zavventures\releases\20260815 -Force; "
        r"tar.exe -xf C:\Windows\Temp\zav.zip -C C:\sites\zavventures\releases\20260815; "
        r"Restart-WebAppPool zavventures-pool",
        ownership=OWNS_OURS,
    )

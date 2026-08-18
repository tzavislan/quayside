"""
The banned-operation lint: the mechanical half of "this will not disturb your other sites".

Every command string passes through here before it reaches a transport. That placement is the
whole point — this is a code path, not a policy document. A step cannot forget to consult it,
because the executor lints what a step produced rather than trusting the step to have behaved.

There is deliberately no `force` parameter, no allowlist argument, and no severity dial. Each rule
below describes an operation that affects sites this tool does not own, on a machine where the
people who own those sites are not in the room. An escape hatch on any of them converts a
guarantee into a default, and defaults get used at 2am by someone who is not thinking about
whose site is on port 443.

The lint reads command *text*, so it can be defeated by an adversary who is trying. It is not
built for that. It is built for the far likelier case: a plausible-looking step, written months
from now by someone who did not read this file, that quietly takes down a stranger's website.

TAGS: safety, banned-operation, veto, enforcement, command, iis, security
LINKS:
- src/quayside/core/errors.py — BannedOperationError, which every rule raises
- src/quayside/core/safety/ownership.py — supplies the ownership view rules 7 and 8 consult
- src/quayside/core/executor/engine.py — lints every command before dispatch; the enforcement point
- docs/safety-model.md — section 4, the rule table and the rationale for each ban
- tests/unit/test_banned.py — including the obfuscation cases that matter
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from quayside.core.errors import BannedOperationError

__all__ = [
    "BannedRule",
    "OwnershipView",
    "RULES",
    "lint_command",
    "lint_script",
    "split_statements",
    "explain_rules",
    "SUPERVISED_RESTORE_TOKEN",
]

# A supervised configuration restore is the one operation that is refused by default but has a
# legitimate, attended use: an operator watching a failed apply who has decided to roll the whole
# server configuration back. It is never automatic, so the caller has to pass this token
# explicitly, which makes the decision greppable in the code that made it.
SUPERVISED_RESTORE_TOKEN = "operator-supervised-restore"


class OwnershipView(Protocol):
    """
    The narrow question the lint asks the ownership registry: did we create this?

    A Protocol rather than an import so this module stays independent of how ownership is stored.
    The lint needs two booleans; it has no business knowing about JSON files or servers.

    TAGS: safety, ownership-registry, protocol
    """

    def owns_site(self, name: str) -> bool:
        """
        Whether the named IIS site was created by this tool.

        TAGS: safety, ownership-registry
        """
        ...

    def owns_app_pool(self, name: str) -> bool:
        """
        Whether the named application pool was created by this tool.

        TAGS: safety, ownership-registry
        """
        ...


@dataclass(frozen=True)
class BannedRule:
    """
    One banned operation: how to recognise it and why it is refused.

    `reason` is written for the person who just hit it, so it says what would break rather than
    restating the pattern. A refusal that reads as a bug gets worked around; one that explains the
    blast radius gets respected.

    TAGS: safety, banned-operation, value-object
    """

    rule_id: str
    summary: str
    reason: str
    pattern: re.Pattern[str]

    def matches(self, statement: str) -> bool:
        """
        Whether this rule fires on one normalized statement.

        TAGS: safety, banned-operation
        """
        return self.pattern.search(statement) is not None


# --------------------------------------------------------------------------------------
# Normalization
#
# Obfuscation here is almost never hostile — it is PowerShell being PowerShell. The same
# command arrives quoted, back-tick-escaped, cased differently, and chained behind a
# semicolon, and a lint that only recognises one spelling recognises nothing.
# --------------------------------------------------------------------------------------

_QUOTE_CHARS = "\"'`"
_STATEMENT_SEPARATORS = re.compile(r"(?:\r?\n|;|&&|\|\||(?<!\|)\|(?!\|)|(?<![\w-])&(?![\w-]))")
_WHITESPACE = re.compile(r"\s+")


def _normalize(statement: str) -> str:
    """
    Reduce a statement to the form the rule patterns are written against.

    Quotes and backticks are removed rather than parsed: `Restart-Service "W3SVC"` and
    `Restart-Service W3`+`SVC` are the same instruction, and a lint that respects quoting
    faithfully is a lint that can be stepped around with a pair of quotes.

    TAGS: safety, normalization, powershell-quirk
    """
    stripped = statement.strip()
    for char in _QUOTE_CHARS:
        stripped = stripped.replace(char, "")
    return _WHITESPACE.sub(" ", stripped).strip().lower()


def split_statements(command: str) -> list[str]:
    """
    Split a command into individually lintable statements.

    Chaining is the obvious way a banned call hides: `mkdir C:\\x; iisreset` is one string and two
    instructions, and only the second one matters. Pipes are treated as separators too, since a
    banned cmdlet is just as dangerous downstream of a `Where-Object`.

    TAGS: safety, normalization, command, powershell
    """
    parts = _STATEMENT_SEPARATORS.split(command)
    return [normalized for normalized in (_normalize(part) for part in parts) if normalized]


# --------------------------------------------------------------------------------------
# The rules
#
# Each pattern is written against the normalized (unquoted, single-spaced, lowercase) form.
# --------------------------------------------------------------------------------------

RULES: tuple[BannedRule, ...] = (
    BannedRule(
        rule_id="server-restart",
        summary="iisreset",
        reason=(
            "iisreset stops and starts the entire web server, taking down every site on the "
            "machine rather than just this deployment. Nothing quayside does requires it: "
            "HttpPlatformHandler settings live in the site's own web.config and are picked up on "
            "the next recycle of our own application pool"
        ),
        pattern=re.compile(r"(?:^|[\\/ ])iisreset(?:\.exe)?\b"),
    ),
    BannedRule(
        rule_id="web-service-control",
        summary="stopping or restarting W3SVC, WAS, or WMSVC",
        reason=(
            "these are the machine-wide IIS services. Cycling one interrupts every site on the "
            "box, including sites whose owners are not in this conversation. Recycle the "
            "deployment's own application pool instead, which is scoped to it alone"
        ),
        pattern=re.compile(
            r"(?:restart|stop|suspend)-service\b[^|]*\b(?:w3svc|was|wmsvc|iisadmin)\b"
            r"|(?:^|\s)(?:sc|net)(?:\.exe)?\s+(?:stop|pause)\s+(?:w3svc|was|wmsvc|iisadmin)\b"
            r"|(?:^|\s)sc(?:\.exe)?\s+config\s+(?:w3svc|was)\b"
        ),
    ),
    BannedRule(
        rule_id="apphost-direct-write",
        summary="writing applicationHost.config directly",
        reason=(
            "a direct write bypasses IIS schema validation and the configuration history IIS "
            "maintains, and this is the one file where a syntax error takes the whole web server "
            "offline rather than breaking one site. Use appcmd or the IIS modules, which validate "
            "and snapshot"
        ),
        pattern=re.compile(
            r"(?:set-content|add-content|out-file|set-itemproperty|copy-item|move-item|"
            r"clear-content|remove-item|\[io\.file\]::write|\[system\.io\.file\]::write|>>?)"
            r"[^|]*applicationhost\.config"
            r"|applicationhost\.config[^|]*(?:\|\s*(?:set-content|out-file))"
        ),
    ),
    BannedRule(
        rule_id="machine-wide-tls",
        summary="claiming the machine-wide TLS endpoint on port 443",
        reason=(
            "an IP-based certificate binding on 0.0.0.0:443 is the whole machine's TLS endpoint. "
            "Replacing it serves this deployment's certificate to every other HTTPS site on the "
            "box, producing name-mismatch errors across sites that were working a minute ago. New "
            "HTTPS bindings must be SNI (hostnameport)"
        ),
        pattern=re.compile(
            r"netsh\s+http\s+(?:add|update|delete|set)\s+sslcert\b[^|]*\bipport\s*=\s*"
            r"(?:0\.0\.0\.0|\[::\]|\*)\s*:\s*443\b"
        ),
    ),
    BannedRule(
        rule_id="non-sni-binding",
        summary="a non-SNI HTTPS binding on port 443",
        reason=(
            "sslFlags=0 on 443 is an IP-based binding, which claims the shared TLS endpoint for "
            "the address rather than scoping the certificate to one hostname. On a server hosting "
            "other people's sites the result is a certificate name mismatch for all of them. Use "
            "sslFlags=1 (SNI)"
        ),
        pattern=re.compile(
            r"(?:sslflags\s*[=: ]\s*0\b[^|]*:443|:443[^|]*\bsslflags\s*[=: ]\s*0\b)"
            r"|new-webbinding\b[^|]*-port\s*443\b(?![^|]*-sslflags\s*[1-9])"
            r"(?=[^|]*-protocol\s*https)"
        ),
    ),
    BannedRule(
        rule_id="global-node-switch",
        summary="nvm use",
        reason=(
            "nvm use swaps the global Node symlink for every service on the machine, including "
            "ones started years ago by someone else. quayside pins an absolute interpreter path "
            "in the site's web.config instead, so our runtime is unaffected by anything anyone "
            "does to PATH — and theirs is unaffected by us"
        ),
        pattern=re.compile(r"(?:^|[\\/ ])nvm(?:\.exe)?\s+use\b"),
    ),
    BannedRule(
        rule_id="unsupervised-config-restore",
        summary="restoring server configuration without an operator watching",
        reason=(
            "appcmd restore backup and Restore-WebConfiguration revert server-wide configuration "
            "for every site, not just this deployment, and they also undo any change an "
            "administrator made in the meantime. Real rollback is per-step reversal from the "
            "journal. If a full restore is genuinely intended, pass the supervised token"
        ),
        pattern=re.compile(
            r"restore-webconfiguration\b|appcmd(?:\.exe)?\s+restore\s+backup\b"
        ),
    ),
)

# Recognising a bare interpreter is a shape question rather than a keyword question, so it sits
# outside RULES and is checked separately.
_BARE_NODE = re.compile(
    r"(?:^|[\s=(])(?:\"|')?node(?:\.exe)?(?:\"|')?(?=\s|$)"
)
_ABSOLUTE_PATH = re.compile(r"(?:[a-z]:[\\/]|\\\\|%\w+%|\$env:)")

_MUTATING_APPCMD = re.compile(
    r"appcmd(?:\.exe)?\s+(?P<verb>set|delete|start|stop|recycle|add)\s+"
    r"(?P<kind>site|apppool|app|vdir)\b[^|]*?"
    r"(?:/(?:site|apppool)\.name\s*:\s*(?P<named>[^\s/]+)|\s(?P<positional>[^\s/][^\s]*))"
)
_MUTATING_CMDLET = re.compile(
    r"(?P<cmdlet>(?:stop|start|restart|remove|set|new)-(?:website|webapppool|iissite|iisapppool))"
    r"\b[^|]*?(?:-name\s+)?(?P<target>[^\s\-][^\s]*)"
)
_IIS_DRIVE = re.compile(r"iis:\\(?:sites|apppools)\\(?P<target>[^\\\s]+)")


def _iter_ownership_targets(statement: str) -> Iterable[tuple[str, str]]:
    """
    Yield `(kind, name)` for every IIS object a statement appears to mutate.

    Recognition is intentionally broad. A false positive costs one explicit adoption; a miss lets
    a step reconfigure a stranger's site, which is the failure this whole module exists to prevent.

    TAGS: safety, ownership-registry, iis, detection
    """
    for match in _MUTATING_APPCMD.finditer(statement):
        name = match.group("named") or match.group("positional") or ""
        kind = "app pool" if match.group("kind") == "apppool" else "site"
        if name and not name.startswith("/"):
            yield kind, name

    for match in _MUTATING_CMDLET.finditer(statement):
        target = match.group("target")
        if not target or target.startswith("-") or target.startswith("$"):
            continue
        kind = "app pool" if "apppool" in match.group("cmdlet") else "site"
        yield kind, target

    for match in _IIS_DRIVE.finditer(statement):
        kind = "app pool" if "apppools" in match.group(0) else "site"
        yield kind, match.group("target")


def _check_ownership(statement: str, original: str, ownership: OwnershipView) -> None:
    """
    Refuse a mutation aimed at an IIS object this tool did not create.

    TAGS: safety, ownership-registry, veto
    """
    for kind, raw_name in _iter_ownership_targets(statement):
        name = raw_name.strip().rstrip(",")
        if not name:
            continue
        owned = ownership.owns_app_pool(name) if kind == "app pool" else ownership.owns_site(name)
        if owned:
            continue
        raise BannedOperationError(
            command=original,
            rule="foreign-object-mutation",
            reason=(
                f"this would modify the {kind} {name!r}, which quayside did not create. We cannot "
                "know what depends on someone else's site, and the person who set it up is not "
                "here to ask. Adoption exists and is explicit, through the EXISTING_SITE_ADOPTION "
                "gate — accidental adoption does not"
            ),
        )


def _check_bare_interpreter(statement: str, original: str) -> None:
    """
    Refuse an invocation of `node` that is not an absolute path.

    A bare interpreter resolves through PATH, so the deployed app's runtime version changes
    whenever anything else on the machine changes PATH. The failure is silent, delayed, and
    attributed to the wrong change.

    TAGS: safety, node, path, veto
    """
    if not _BARE_NODE.search(statement):
        return
    if _ABSOLUTE_PATH.search(statement):
        return
    raise BannedOperationError(
        command=original,
        rule="bare-node-interpreter",
        reason=(
            "node is invoked without an absolute path, so it resolves through PATH. The site's "
            "runtime would then change whenever anything else on the machine changes PATH — "
            "silently, and long after whoever changed it has moved on. Pin the full path to the "
            "interpreter this deployment owns"
        ),
    )


def lint_command(
    command: str,
    *,
    ownership: OwnershipView | None = None,
    supervised: str | None = None,
) -> None:
    """
    Raise `BannedOperationError` if `command` contains a banned operation.

    Returns None on success, so a caller cannot accidentally treat the result as a verdict — this
    either permits the command or stops it, and there is no third outcome to mishandle.

    `ownership` is optional only so the lint can be exercised on its keyword rules in isolation.
    The executor always supplies it; without it the foreign-object rule cannot fire, which is why
    `lint_script` requires it.

    `supervised` carries `SUPERVISED_RESTORE_TOKEN` when an operator has explicitly chosen a
    server-wide configuration restore and is watching it happen.

    TAGS: safety, banned-operation, veto, enforcement, command
    """
    for statement in split_statements(command):
        for rule in RULES:
            if not rule.matches(statement):
                continue
            if (
                rule.rule_id == "unsupervised-config-restore"
                and supervised == SUPERVISED_RESTORE_TOKEN
            ):
                continue
            raise BannedOperationError(
                command=command, rule=rule.rule_id, reason=rule.reason
            )

        _check_bare_interpreter(statement, command)

        if ownership is not None:
            _check_ownership(statement, command, ownership)


def lint_script(
    script: str,
    *,
    ownership: OwnershipView,
    supervised: str | None = None,
) -> None:
    """
    Lint a whole PowerShell script, one line at a time.

    Ownership is required here rather than optional. A script is what actually reaches a server,
    so linting one without the ownership view would check the keyword rules and silently skip the
    rule that protects other people's sites — the most consequential of the set.

    TAGS: safety, banned-operation, powershell, enforcement
    """
    lint_command(script, ownership=ownership, supervised=supervised)


def explain_rules() -> Sequence[tuple[str, str, str]]:
    """
    Return `(rule_id, summary, reason)` for every rule, for documentation and the UI.

    The safety model is only persuasive if an operator can read it without reading the code, and a
    hand-maintained copy of this list in the docs would drift within a release.

    TAGS: safety, documentation, presentation
    """
    return tuple((rule.rule_id, rule.summary, rule.reason) for rule in RULES) + (
        (
            "foreign-object-mutation",
            "mutating an IIS site or app pool quayside did not create",
            "we cannot know what depends on someone else's site; adoption is explicit",
        ),
        (
            "bare-node-interpreter",
            "invoking node without an absolute path",
            "PATH resolution makes the site's runtime change silently when anything else does",
        ),
    )

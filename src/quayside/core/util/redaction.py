"""
Scrubbing credentials out of text that a server said, on its way to a screen or a file.

The server-side collector already redacts at capture time — `Protect-EnvironmentEntry` and
`Protect-SensitiveText` in `scripts/collect/10-helpers.ps1` exist because an early elevated run
against a live host printed a database password, a JWT signing secret and an OAuth client secret
to the console. That fix covers the inventory JSON and nothing else. Three other surfaces carry
raw server output and none of them was guarded: the log pane, the JSONL apply journal, and any
screenshot taken of either.

This module is the Python half of that same defence, and it deliberately mirrors the PowerShell
half rather than inventing a second policy:

- **An allowlist where the input has name/value structure.** `redact_environment_entry` keeps a
  variable's value only when the name is one of a short list the planner genuinely needs.
  Denylists lose — they fail on the first `CONNECTION_STRING` nobody thought of — whereas an
  allowlist fails closed, and the cost of a false positive is one field a human reads off the
  server themselves.
- **A denylist only where there is no structure to allowlist against.** A command line, a stack
  trace or a line of stdout is free text; the only thing available is a set of shapes that look
  like credentials. `redact` carries the collector's exact `$secretish` vocabulary, plus the
  standalone token shapes a command line can carry without any `key=` in front of them: JWTs, PEM
  private key blocks, AWS access key ids and GitHub tokens.

The two halves must not drift, so `SECRET_NAME_STEMS` and `SAFE_ENVIRONMENT_NAMES` are written to
be compared against the PowerShell source directly, and `tests/meta/test_no_secrets_in_output.py`
does exactly that. The marker is the collector's `[redacted]`, character for character, so one
operator reading an inventory file and a log pane side by side sees one convention.

**The value is replaced and the key is kept.** `DATABASE_PASSWORD=[redacted]` still tells a
reader that the variable was set, which is usually the fact they needed; blanking the whole line
would hide the configuration along with the secret.

Two behaviours worth knowing before relying on this. It over-redacts by design — `PasswordPolicy=
Strict` loses its value — because the alternative failure is unrecoverable and this one costs a
lookup. And it is text-shaped, not omniscient: a password with no name beside it and no
recognisable shape survives, which is why `redact_environment_entry` and the collector's
capture-time allowlist remain the primary defence and this is the second layer.

TAGS: security, secrets, redaction, sanitization, allowlist, defense-in-depth, command-line
LINKS:
- scripts/collect/10-helpers.ps1 — Protect-EnvironmentEntry and Protect-SensitiveText, mirrored here
- src/quayside/controllers/logbus.py — buffers server output; every line passes through LineRedactor
- src/quayside/core/executor/journal.py — Journal.append redacts a record before it reaches disk
- src/quayside/core/credentials/store.py — scrub() erases one *known* secret; this erases the shape
- tests/meta/test_no_secrets_in_output.py — fails the build if either surface stops routing here
- tests/unit/test_redaction.py — the pattern cases, including the four that leaked in the real run
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

__all__ = [
    "REDACTED",
    "SAFE_ENVIRONMENT_NAMES",
    "SECRET_NAME_STEMS",
    "LineRedactor",
    "looks_like_secret_name",
    "redact",
    "redact_environment_entry",
    "redact_lines",
    "redact_structure",
]

# The collector writes exactly this, so an inventory file and a log pane read the same way. Any
# change here is a change to scripts/collect/10-helpers.ps1 as well.
REDACTED = "[redacted]"

# The credential vocabulary, character for character from $secretish in the collector. Separators
# are `[-_]?` so api-key, api_key and apikey are one pattern — the hyphenated spelling is the
# common one on a command line and was missed on the collector's first pass.
SECRET_NAME_STEMS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api[-_]?key",
    "access[-_]?key",
    "auth[-_]?token",
    "client[-_]?secret",
    "credential",
    "connection[-_]?string",
)

# Environment variable names whose values survive. Mirrors $safe in Protect-EnvironmentEntry, and
# note what is absent: anything ending in _URL, because DATABASE_URL carries a password in its
# query string — the exact case that made the collector's redaction necessary.
SAFE_ENVIRONMENT_NAMES = frozenset(
    {
        "PORT",
        "HOSTNAME",
        "HOST",
        "NODE_ENV",
        "ASPNETCORE_ENVIRONMENT",
        "ASPNETCORE_URLS",
        "ASPNETCORE_FORWARDEDHEADERS_ENABLED",
        "RUST_LOG",
        "DOTNET_ENVIRONMENT",
        "HTTP_PLATFORM_PORT",
    }
)

# The stems, case-folded inside a scoped flag rather than by compiling the whole pattern with
# re.IGNORECASE. The qualifier below distinguishes upper from lower case, and a module-wide
# IGNORECASE would silently turn [A-Z] into [A-Za-z] and match every trailing word.
_STEM = "(?i:" + "|".join(SECRET_NAME_STEMS) + ")"

# Trailing words that keep a name credential-shaped: SECRET_KEY, clientSecretValue,
# aws-access-key-id. Bounded at three so a match cannot run away down a long identifier.
_QUALIFIER = r"(?:[-_][A-Za-z0-9]{1,24}|[A-Z][A-Za-z0-9]{0,23}){0,3}"

_SECRET_NAME = _STEM + _QUALIFIER

# A quoted value keeps its quotes so JSON-shaped and PowerShell-shaped text stays readable after
# redaction. Unquoted values stop at a semicolon exactly as the collector's pattern does, which is
# what lets `Server=x;Password=y;Database=z` lose only the password.
_QUOTED_VALUE = r'"[^"\n]*"|\'[^\'\n]*\''
_ASSIGNMENT_VALUE = rf"{_QUOTED_VALUE}|[^;\s\"']+"
_SWITCH_VALUE = rf"{_QUOTED_VALUE}|[^\s\"']+"

# key=value and key: value. The optional quote before the separator catches the JSON spelling,
# `"password": "hunter2"`, where the name and the colon are not adjacent.
_ASSIGNMENT_RE = re.compile(
    rf"(?P<key>{_SECRET_NAME})(?P<sep>[\"']?\s*[:=]\s*)(?P<value>{_ASSIGNMENT_VALUE})"
)

# --password x, --password=x, -Token x. Written separately from the assignment rule because a
# switch takes its value across whitespace, which the assignment rule must not allow.
_SWITCH_RE = re.compile(
    rf"(?P<key>--?{_SECRET_NAME})(?P<sep>\s*[:=]\s*|\s+)(?P<value>{_SWITCH_VALUE})"
)

# An XML element carrying a name and a value in separate attributes:
# `<environmentVariable name="DB_PASSWORD" value="hunter2" />` is the shape quayside itself writes
# into a site's web.config, and `<add key="ApiKey" value="..." />` is the shape an existing site's
# appSettings uses. The assignment rule cannot see it — the name and the value are not adjacent —
# so this is the one place free text still has name/value structure worth allowlisting against.
# `[^>]*?` keeps a match inside one element.
_ATTR_PAIR_RE = re.compile(
    r'(?P<lead><\s*(?P<element>[A-Za-z_][\w.:-]*)\b[^>]*?'
    r'\b(?:name|key)\s*=\s*"(?P<name>[^"]*)"[^>]*?'
    r'\bvalue\s*=\s*")(?P<value>[^"]*)(?P<close>")',
    re.IGNORECASE,
)

# scheme://user:secret@host — the shape a DATABASE_URL, an AMQP url or a mongodb+srv url takes.
# The user and the host are kept: knowing which account failed to connect is the diagnostic, and
# the password between them is the part that must not be.
_URI_CREDENTIAL_RE = re.compile(
    r"(?P<prefix>[A-Za-z][A-Za-z0-9+.\-]{1,31}://[^\s:/@]{1,128}:)(?P<secret>[^\s/@]{1,256})@"
)

# A JWT is three base64url segments joined by dots and begins with the base64 of `{"` — every
# token minted with a JSON header therefore starts `eyJ`. Signed or not, the payload is readable
# by anyone who copies it out of a screenshot.
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")

# Private key markers, matched separately from the block rules so a line-at-a-time reader can
# recognise one without having seen the rest of the block.
_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?P<label>[A-Z0-9 ]*PRIVATE KEY)-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")

# One rule for both a complete block and an opening marker with no close, which is what a
# truncated log or a stream cut mid-transfer leaves behind. The alternation ends the match at the
# matching end marker or, failing that, at the end of the text: there is no way to know where the
# key would have finished, so everything after an unclosed marker goes.
#
# Written as one pattern rather than two passes on purpose. Two passes would have the second one
# re-match the marker the first had already left behind and eat the rest of the string with it.
_PEM_ANY_RE = re.compile(
    r"-----BEGIN (?P<label>[A-Z0-9 ]*PRIVATE KEY)-----"
    r"(?P<body>.*?)(?P<end>-----END (?P=label)-----|\Z)",
    re.DOTALL,
)

# Tokens that are recognisable on their own, with no name beside them. Case-sensitive and fenced
# by non-alphanumerics: an AWS key id is uppercase, and a lowercase 64-character content hash must
# not be mistaken for one.
_STANDALONE_TOKEN_RES: tuple[re.Pattern[str], ...] = (
    # AWS key identifiers: a four-character type prefix (or A3T plus one) and sixteen more.
    re.compile(
        r"(?<![A-Za-z0-9])(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)"
        r"[A-Z0-9]{16}(?![A-Za-z0-9])"
    ),
    # GitHub fine-grained personal access tokens.
    re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,255}"),
    # GitHub classic tokens: ghp_ personal, gho_ OAuth, ghu_/ghs_ app, ghr_ refresh.
    re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{16,255}(?![A-Za-z0-9])"),
)

# Name matching for structured data. Journal payload keys are camelCase and environment names are
# SCREAMING_SNAKE, so both are normalised to snake_case before the stems are looked for.
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_NORMALISED_STEMS = tuple(stem.replace("[-_]?", "_") for stem in SECRET_NAME_STEMS)
_SECRET_SEGMENT_RE = re.compile(
    r"(?:^|_)(?:" + "|".join(_NORMALISED_STEMS) + r")s?(?:_|$)"
)


def _quote_preserving(value: str) -> str:
    """
    Replace a matched value with the marker, keeping any quotes that wrapped it.

    `"password": "hunter2"` becomes `"password": "[redacted]"` rather than losing the quotes and
    with them the JSON shape of a line somebody may still want to parse by eye.

    TAGS: redaction, sanitization, presentation
    """
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return f"{value[0]}{REDACTED}{value[0]}"
    return REDACTED


def _redact_assignment(match: re.Match[str]) -> str:
    """
    Rewrite one `key=value` or `"key": value` match, keeping the key and the separator.

    TAGS: redaction, sanitization
    """
    return match.group("key") + match.group("sep") + _quote_preserving(match.group("value"))


def _redact_switch(match: re.Match[str]) -> str:
    """
    Rewrite one `--key value` match, keeping the switch and the whitespace that followed it.

    The separator is preserved verbatim so a command line stays readable as a command line — a
    reader checking which arguments a step passed still sees the argument boundaries.

    TAGS: redaction, sanitization, command-line
    """
    return match.group("key") + match.group("sep") + _quote_preserving(match.group("value"))


def _redact_attribute_pair(match: re.Match[str]) -> str:
    """
    Rewrite one `name="X" … value="Y"` element, deciding from the name whether Y may stay.

    Two policies, because the element says which one applies. An `<environmentVariable>` is an
    environment variable by another spelling, so it gets the collector's allowlist: the value
    survives only for a name the planner genuinely needs, and everything else — `DATABASE_URL`
    above all — goes. Any other element gets the weaker key test, because blanking every
    `<add name="…" value="…"/>` in a site's own configuration would destroy the diagnostic while
    protecting nothing.

    TAGS: redaction, secrets, security, allowlist, web-config
    """
    name = match.group("name")
    if match.group("element").lower() == "environmentvariable":
        keep = name.strip().upper() in SAFE_ENVIRONMENT_NAMES
    else:
        keep = not looks_like_secret_name(name)
    if keep:
        return match.group(0)
    return match.group("lead") + REDACTED + match.group("close")


def _redact_private_key_block(match: re.Match[str]) -> str:
    """
    Rewrite one PEM private key block, keeping the markers and dropping everything between them.

    The markers stay because they carry nothing secret and they tell whoever reads the log
    afterwards precisely what was removed, which a bare run of `[redacted]` would not. A marker
    with nothing after it yet — the first line of a key still arriving — is left exactly as it is,
    so the output does not claim to have removed something that had not appeared.

    TAGS: redaction, secrets, security, defensive
    """
    label = match.group("label")
    parts = [f"-----BEGIN {label}-----"]
    if match.group("body").strip():
        parts.append(REDACTED)
    if match.group("end"):
        parts.append(match.group("end"))
    return " ".join(parts)


def redact(text: str) -> str:
    """
    Remove credential-shaped material from free text, keeping everything else intact.

    The denylist half of the policy, for input with no name/value structure to allowlist against:
    a command line, a line of stdout, an exception message. Seven families are covered, in the
    order that keeps each one's replacement out of the next one's way — private keys, standalone
    token shapes, XML `name`/`value` attribute pairs, URI credentials, JWTs, `key=value`, then
    `--key value`.

    Idempotent: `[redacted]` is itself matched by the value patterns and replaced with itself, so
    text that has already been through here is unchanged by a second pass. That matters because
    the log pane and the journal both redact, and the same line can reach both.

    TAGS: redaction, secrets, security, sanitization, command-line, defense-in-depth
    """
    if not text or not text.strip():
        return text

    result = _PEM_ANY_RE.sub(_redact_private_key_block, text)
    for pattern in _STANDALONE_TOKEN_RES:
        result = pattern.sub(REDACTED, result)
    result = _ATTR_PAIR_RE.sub(_redact_attribute_pair, result)
    result = _URI_CREDENTIAL_RE.sub(lambda m: m.group("prefix") + REDACTED + "@", result)
    result = _JWT_RE.sub(REDACTED, result)
    result = _ASSIGNMENT_RE.sub(_redact_assignment, result)
    return _SWITCH_RE.sub(_redact_switch, result)


def redact_lines(lines: Iterable[str]) -> list[str]:
    """
    Redact a sequence of lines that arrived together, tracking multi-line private key blocks.

    A convenience over `LineRedactor` for callers holding the whole run at once. A caller that
    receives output in instalments — the log bus does — needs the class, because the block state
    has to survive between calls.

    TAGS: redaction, secrets, sanitization, iteration
    """
    return LineRedactor().feed_many(lines)


def looks_like_secret_name(name: str) -> bool:
    """
    Report whether a field or variable name reads as a credential.

    Used where the input *does* have name/value structure and the whole value can therefore be
    dropped rather than pattern-matched: a journal payload key, a mapping entry. The name is
    normalised first, so `clientSecret`, `CLIENT_SECRET` and `client-secret` are one answer, and
    the stem has to occupy a whole segment — `tokenizer` is not a token.

    TAGS: redaction, secrets, security, normalization
    """
    if not name:
        return False
    spaced = _CAMEL_BOUNDARY_RE.sub("_", name)
    normalised = _NON_ALNUM_RE.sub("_", spaced.lower()).strip("_")
    return bool(normalised) and _SECRET_SEGMENT_RE.search(normalised) is not None


def redact_environment_entry(entry: str) -> str:
    """
    Keep an environment variable's name, redact its value unless the name is known-harmless.

    The allowlist half of the policy, and the direct counterpart of the collector's
    `Protect-EnvironmentEntry`. An unrecognised name is redacted, because guessing which names
    look secret fails on the first `CONNECTION_STRING` nobody thought of, while failing closed
    costs one field a human reads off the server themselves.

    An entry with no `=`, or with one in the first position, is returned untouched: it is not a
    name/value pair and there is no value to redact without destroying the line.

    TAGS: redaction, secrets, security, allowlist, environment
    """
    if not entry or not entry.strip():
        return entry
    split = entry.find("=")
    if split < 1:
        return entry
    name = entry[:split]
    if name.strip().upper() in SAFE_ENVIRONMENT_NAMES:
        return entry
    return f"{name}={REDACTED}"


def redact_structure(value: Any) -> Any:
    """
    Redact a nested structure of mappings, sequences and strings, preserving its shape.

    Two rules, applied where each is strongest. A mapping entry whose *key* reads as a credential
    loses its value outright, whatever type that value has — the name is better evidence than any
    pattern, and a structured secret hides from a text scan. Everything else that is a string is
    treated as free text and run through `redact`.

    Numbers, booleans and `None` are returned as they are: they carry no text to scan, and a
    `None` rewritten to a string would change the shape a reader parses the record with.

    TAGS: redaction, secrets, security, serialization, json
    """
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, Mapping):
        return {key: _redact_member(str(key), item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [redact_structure(item) for item in value]
    return value


def _redact_member(name: str, value: Any) -> Any:
    """
    Redact one mapping entry, dropping the value entirely when the key names a credential.

    `None` survives a credential-shaped key, because "this field was not set" is itself the
    answer and replacing it with a marker would report a secret that never existed.

    TAGS: redaction, secrets, security
    """
    if value is None:
        return None
    if looks_like_secret_name(name):
        return REDACTED
    return redact_structure(value)


class LineRedactor:
    """
    Redacts output one line at a time, remembering when it is inside a private key block.

    A stream arrives in instalments, and the one thing a per-line scan cannot see is a PEM block:
    its body is unremarkable base64, recognisable only from a `-----BEGIN ... PRIVATE KEY-----`
    that may have arrived in an earlier batch. So the marker sets a flag and every line until the
    matching end marker is replaced wholesale.

    The markers themselves are kept. They contain nothing secret and they tell whoever reads the
    log afterwards exactly what was removed and why, which a bare run of `[redacted]` would not.

    Not thread-safe on its own — the flag is ordinary mutable state. Callers that feed from more
    than one thread hold their own lock, which is what the log bus already does for its buffer.

    TAGS: redaction, secrets, security, sanitization, defense-in-depth
    LINKS:
    - src/quayside/controllers/logbus.py — the caller that feeds it under its buffer lock
    """

    def __init__(self) -> None:
        self._in_private_key = False

    @property
    def in_private_key(self) -> bool:
        """
        True while the lines being fed are the body of a private key block.

        TAGS: redaction, secrets
        """
        return self._in_private_key

    def reset(self) -> None:
        """
        Forget any half-seen private key block, for the start of a new run.

        TAGS: redaction, secrets
        """
        self._in_private_key = False

    def feed(self, line: str) -> str:
        """
        Redact one line, updating the private key state from what it contained.

        A begin marker with no end marker on the same line opens the block; `redact` has already
        taken everything after the marker on that line, so nothing of the key's first line
        survives either.

        TAGS: redaction, secrets, security, sanitization
        """
        if self._in_private_key:
            if _PEM_END_RE.search(line):
                self._in_private_key = False
                return redact(line)
            return REDACTED

        cleaned = redact(line)
        if _PEM_BEGIN_RE.search(cleaned) and not _PEM_END_RE.search(cleaned):
            self._in_private_key = True
        return cleaned

    def feed_many(self, lines: Iterable[str]) -> list[str]:
        """
        Redact several lines in order, carrying the block state between them.

        TAGS: redaction, secrets, sanitization, iteration
        """
        return [self.feed(line) for line in lines]

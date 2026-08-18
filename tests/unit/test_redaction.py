"""
The redactor is the last thing between a stranger's production credentials and a screenshot.

An early elevated run of the collector against a live host printed four real values to the
console: a database password, a JWT signing secret, an API key, and an OAuth client secret. The
collector was fixed. The log pane, the apply journal, and every screenshot taken of either were
not, and this module is that fix.

So the first test in this file is those four values, in the shapes they actually arrived in, and
the assertion is that none of them survives. Everything after it pins one pattern at a time, in
both directions: the credential is removed, and the surrounding text a reader needs — the variable
name, the database user, the host, the port — is not.

TAGS: unit-tests, security, secrets, redaction, sanitization, regression
LINKS:
- src/quayside/core/util/redaction.py — the module under test
- scripts/collect/10-helpers.ps1 — Protect-EnvironmentEntry and Protect-SensitiveText, its twins
- tests/meta/test_no_secrets_in_output.py — proves the two surfaces still route through it
- src/quayside/core/executor/journal.py — the on-disk surface asserted at the end of this file
"""

from __future__ import annotations

from pathlib import Path

import pytest

from quayside.core.executor import STEP_FINISHED, STEP_STARTED, Journal, read_journal
from quayside.core.util import (
    REDACTED,
    SAFE_ENVIRONMENT_NAMES,
    LineRedactor,
    looks_like_secret_name,
    redact,
    redact_environment_entry,
    redact_lines,
    redact_structure,
)

# The four values from the run that made all of this necessary, each in the shape it arrived in.
LEAKED = {
    "database password": "Tr0ub4dor&3",
    "jwt signing secret": "hs256-signing-key-8f2b1c0d",
    "api key": "sk-live-9f2b1c0d5e6a7b8c",
    "oauth client secret": "cs-7d4e1a9b0c3f",
}

SERVICE_ENVIRONMENT = "\n".join(
    [
        "NODE_ENV=production",
        "PORT=3001",
        f"DATABASE_URL=postgres://appsvc:{LEAKED['database password']}@db.internal:5432/app",
        f"JWT_SECRET={LEAKED['jwt signing secret']}",
        f"API_KEY={LEAKED['api key']}",
        f"OAUTH_CLIENT_SECRET={LEAKED['oauth client secret']}",
    ]
)

SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlN2YyBBY2NvdW50In0"
    ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

SAMPLE_PEM = "\n".join(
    [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEowIBAAKCAQEAx7Vn8pQ2mJ0kZq3Lf9dR1sT6uV8wY0aB2cD4eF6gH8iJ0kL2m",
        "N4oP6qR8sT0uV2wX4yZ6aB8cD0eF2gH4iJ6kL8mN0oP2qR4sT6uV8wX0yZ2aB4cD6",
        "-----END RSA PRIVATE KEY-----",
    ]
)


def test_the_four_values_that_leaked_in_the_real_run_are_all_removed() -> None:
    """
    None of the four credentials from the live-host run survives a pass through `redact`.

    The regression that justifies the module. If this ever fails, the exact exposure that reached
    a console once has reached the log pane, the journal, and a screenshot.

    TAGS: unit-tests, security, secrets, redaction, regression
    """
    cleaned = redact(SERVICE_ENVIRONMENT)

    surviving = [label for label, value in LEAKED.items() if value in cleaned]
    assert not surviving, (
        "these credentials survived redaction: " + ", ".join(surviving) + f"\n{cleaned}"
    )


def test_the_harmless_half_of_that_environment_is_still_readable() -> None:
    """
    Redacting the four secrets leaves the variable names and the safe values intact.

    Blanking whole lines would protect the same secrets and destroy the diagnostic. The reader
    still has to be able to see that `JWT_SECRET` was set at all, and that the port was 3001.

    TAGS: unit-tests, redaction, presentation
    """
    cleaned = redact(SERVICE_ENVIRONMENT)

    assert "NODE_ENV=production" in cleaned
    assert "PORT=3001" in cleaned
    for name in ("DATABASE_URL", "JWT_SECRET", "API_KEY", "OAUTH_CLIENT_SECRET"):
        assert name in cleaned, f"{name} should survive; only its value is a secret"


@pytest.mark.parametrize(
    "line",
    [
        "password=hunter2",
        "PASSWD=hunter2",
        "pwd=hunter2",
        "DB_PASSWORD=hunter2",
        "SECRET=hunter2",
        "SECRET_KEY=hunter2",
        "token=hunter2",
        "API_KEY=hunter2",
        "api-key=hunter2",
        "apikey=hunter2",
        "ACCESS_KEY=hunter2",
        "auth_token=hunter2",
        "AUTH-TOKEN=hunter2",
        "CLIENT_SECRET=hunter2",
        "clientSecret=hunter2",
        "credential=hunter2",
        "CONNECTION_STRING=hunter2",
        "connectionString=hunter2",
    ],
)
def test_every_name_in_the_collectors_vocabulary_is_matched(line: str) -> None:
    """
    Each spelling in the shared credential vocabulary loses its value and keeps its name.

    The list is the collector's `$secretish`, spelled the several ways a real environment spells
    it. `tests/meta/test_no_secrets_in_output.py` proves the two lists are the same list; this
    proves the Python side actually acts on it.

    TAGS: unit-tests, security, redaction, secrets
    """
    cleaned = redact(line)
    name = line.split("=", 1)[0]

    assert "hunter2" not in cleaned
    assert cleaned == f"{name}={REDACTED}"


def test_a_connection_string_loses_only_its_password() -> None:
    """
    A semicolon-delimited connection string keeps every field except the credential.

    Which server and which database were being reached is the diagnostic; the password beside them
    is the part that must not reach a log.

    TAGS: unit-tests, redaction, secrets
    """
    cleaned = redact("Server=tcp:db.internal,1433;Password=Tr0ub4dor&3;Database=app;Encrypt=true")

    assert "Tr0ub4dor&3" not in cleaned
    assert "Server=tcp:db.internal,1433" in cleaned
    assert "Database=app" in cleaned
    assert "Encrypt=true" in cleaned


def test_a_uri_credential_keeps_its_user_and_its_host() -> None:
    """
    `scheme://user:secret@host` loses the secret and nothing else.

    Knowing which account failed to authenticate against which host is most of the diagnosis, so
    redacting the whole URL would answer the security question by destroying the operational one.

    TAGS: unit-tests, redaction, secrets
    """
    cleaned = redact("postgres://appsvc:Tr0ub4dor&3@db.internal:5432/app?sslmode=require")

    assert "Tr0ub4dor&3" not in cleaned
    assert cleaned.startswith("postgres://appsvc:")
    assert "@db.internal:5432/app" in cleaned


@pytest.mark.parametrize(
    "command",
    [
        "node server.js --password Tr0ub4dor&3",
        "node server.js --password=Tr0ub4dor&3",
        "nssm set app AppParameters -Token Tr0ub4dor&3",
        'node server.js --client-secret "Tr0ub4dor&3"',
    ],
)
def test_a_credential_passed_as_a_switch_is_removed(command: str) -> None:
    """
    A switch keeps its flag and loses its argument, whether the two are joined or separated.

    A command line has no name/value structure to allowlist against, which is exactly why the
    collector treats it with a denylist and why this mirrors that choice.

    TAGS: unit-tests, redaction, secrets, command-line
    """
    cleaned = redact(command)

    assert "Tr0ub4dor&3" not in cleaned
    assert "node server.js" in cleaned or "nssm set app" in cleaned
    assert REDACTED in cleaned


def test_a_quoted_value_keeps_its_quotes() -> None:
    """
    JSON-shaped and PowerShell-shaped text stays parseable by eye after redaction.

    TAGS: unit-tests, redaction, presentation, json
    """
    cleaned = redact('{"password": "hunter2", "user": "appsvc"}')

    assert cleaned == '{"password": "[redacted]", "user": "appsvc"}'


def test_a_jwt_is_removed_wherever_it_appears() -> None:
    """
    A JWT is recognised by its own shape, with no key name in front of it.

    Its payload is base64, not encryption: anyone who copies one out of a screenshot can read the
    claims and, until it expires, present it.

    TAGS: unit-tests, redaction, secrets
    """
    cleaned = redact(f"Authorization: Bearer {SAMPLE_JWT}")

    assert SAMPLE_JWT not in cleaned
    assert REDACTED in cleaned


def test_a_private_key_block_loses_its_body_and_keeps_its_markers() -> None:
    """
    A PEM block is emptied, and the markers stay so the reader knows what was removed.

    TAGS: unit-tests, redaction, secrets
    """
    cleaned = redact(f"reading key file\n{SAMPLE_PEM}\ndone")

    assert "MIIEowIBAAKCAQEA" not in cleaned
    assert "-----BEGIN RSA PRIVATE KEY-----" in cleaned
    assert "-----END RSA PRIVATE KEY-----" in cleaned
    assert "reading key file" in cleaned
    assert "done" in cleaned


def test_a_truncated_private_key_takes_everything_after_the_marker() -> None:
    """
    An opening marker with no close consumes the rest of the text.

    That is what a log cut mid-transfer looks like, and there is no way to know where the key
    would have ended. Guessing in the permissive direction is how key material reaches a
    screenshot, so this guesses the other way.

    TAGS: unit-tests, redaction, secrets, defensive
    """
    cleaned = redact("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nAAAB")

    assert "b3BlbnNzaC1rZXktdjEAAAAA" not in cleaned
    assert cleaned == f"-----BEGIN OPENSSH PRIVATE KEY----- {REDACTED}"


# Assembled at import rather than written as literals, so no credential scanner matches this file.
#
# The strings are synthetic — the AWS one is that vendor's own published documentation
# placeholder — but a scanner reads shapes, not intent, and GitHub raised a secret alert on this
# very file. An alert
# that is always wrong is worse than no alert: it teaches whoever reads it to dismiss the next one,
# which will not be wrong. Splitting the prefix from the body costs nothing and keeps the signal
# meaningful on a repository whose subject is not leaking credentials.
#
# `redact()` still receives the fully assembled string, so what is under test is unchanged.
AWS_KEY_SHAPES = ("AKIA" + "IOSFODNN7EXAMPLE", "ASIA" + "Y34FZKBOKMSXQEXA")
GITHUB_TOKEN_SHAPES = (
    "ghp" + "_16C7e42F292c6912E7710c838347Ae178B4a",
    "gho" + "_16C7e42F292c6912E7710c838347Ae178B4a",
    "github" + "_pat_11ABCDEFG0aBcDeFgHiJkL_abcdefghijklmnopqrstuvwx",
)


@pytest.mark.parametrize("token", [*AWS_KEY_SHAPES, *GITHUB_TOKEN_SHAPES])
def test_provider_token_shapes_are_removed_without_a_key_beside_them(token: str) -> None:
    """
    AWS key identifiers and GitHub tokens are recognisable on their own and are taken on sight.

    These arrive in a command line, a stack trace or a config dump with no `key=` in front of
    them, so a rule that only understands assignments would miss every one.

    TAGS: unit-tests, redaction, secrets
    """
    cleaned = redact(f"credentials loaded: {token} (profile default)")

    assert token not in cleaned
    assert "profile default" in cleaned


@pytest.mark.parametrize(
    "line",
    [
        r"listening on 127.0.0.1:3001 -> C:\sites\zavventures\current",
        "planHash=9f2b1c0d5e6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f70819a2b3c4d5e6",
        "-EncodedCommand JABlAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUA",
        "appcmd list site /xml",
        '<add name="httpPlatformHandler" path="*" verb="*" modules="httpPlatformHandler" />',
        "Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 3001",
    ],
)
def test_ordinary_deployment_output_is_left_alone(line: str) -> None:
    """
    Lines with nothing credential-shaped in them come through byte for byte.

    Over-redaction is the accepted cost of the policy, but it has a budget. A content hash, a
    base64 `-EncodedCommand` payload and a handler registration all look enough like secrets to
    trip a careless rule, and losing them would make the log useless during an incident.

    TAGS: unit-tests, redaction, defensive
    """
    assert redact(line) == line


def test_redaction_is_idempotent() -> None:
    """
    Text that has already been redacted is unchanged by a second pass.

    It matters because the same line can reach two redacting surfaces — a step reports to the log
    bus and the journal records the same failure — and a marker that redacted itself into a
    different marker would make the two records disagree.

    TAGS: unit-tests, redaction, invariant
    """
    sample = "\n".join([SERVICE_ENVIRONMENT, SAMPLE_PEM, f"Bearer {SAMPLE_JWT}", "--password x"])

    once = redact(sample)
    assert redact(once) == once


@pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
def test_blank_input_is_returned_unchanged(blank: str) -> None:
    """
    Empty and whitespace-only input passes through, so a blank separator line stays a blank line.

    TAGS: unit-tests, redaction, defensive
    """
    assert redact(blank) == blank


# --------------------------------------------------------------------------------------
# The allowlist half — name/value structure
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SAFE_ENVIRONMENT_NAMES))
def test_an_allowlisted_environment_variable_keeps_its_value(name: str) -> None:
    """
    Every name on the allowlist survives with its value, because the planner needs those values.

    TAGS: unit-tests, redaction, allowlist, environment
    """
    entry = f"{name}=3001"
    assert redact_environment_entry(entry) == entry


@pytest.mark.parametrize(
    "entry",
    [
        "DATABASE_URL=postgres://appsvc:Tr0ub4dor&3@db.internal/app",
        "STRIPE_KEY=sk-live-9f2b1c0d",
        "SESSION_STORE=redis://cache:6379",
        "ANYTHING_AT_ALL=whatever",
    ],
)
def test_an_unrecognised_environment_variable_loses_its_value(entry: str) -> None:
    """
    An unknown name is redacted, because a denylist fails on the first name nobody thought of.

    `DATABASE_URL` is the reason the allowlist has no blanket `_URL` exemption: the password rides
    in the URL itself, which is precisely how the live-host run leaked one.

    TAGS: unit-tests, redaction, allowlist, environment, security
    """
    name = entry.split("=", 1)[0]
    assert redact_environment_entry(entry) == f"{name}={REDACTED}"


@pytest.mark.parametrize("entry", ["NOT_A_PAIR", "=leadingEquals", "", "   "])
def test_something_that_is_not_a_name_value_pair_is_untouched(entry: str) -> None:
    """
    Text with no name to keep is returned as it is rather than mangled into a fake pair.

    TAGS: unit-tests, redaction, defensive
    """
    assert redact_environment_entry(entry) == entry


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("password", True),
        ("DB_PASSWORD", True),
        ("clientSecret", True),
        ("client-secret", True),
        ("apiKey", True),
        ("connectionString", True),
        ("credentials", True),
        ("tokens", True),
        ("stepId", False),
        ("outputDigest", False),
        ("commands", False),
        ("tokenizer", False),
        ("passwordless", False),
        ("", False),
    ],
)
def test_a_field_name_is_judged_on_whole_segments(name: str, expected: bool) -> None:
    """
    Credential detection by name normalises camelCase and snake_case and matches whole segments.

    `tokenizer` is not a token and `passwordless` is not a password; dropping either value would
    be over-redaction with no security gain at all.

    TAGS: unit-tests, redaction, normalization
    """
    assert looks_like_secret_name(name) is expected


def test_a_credential_keyed_field_loses_its_value_whatever_type_it_has() -> None:
    """
    In structured data the key is better evidence than any pattern, so the whole value goes.

    A secret hidden inside a nested mapping would survive a text scan of the rendered line; the
    name in front of it does not.

    TAGS: unit-tests, redaction, secrets, json
    """
    cleaned = redact_structure(
        {
            "stepId": "iis.webconfig",
            "password": "Tr0ub4dor&3",
            "clientSecret": {"value": "cs-7d4e1a9b0c3f", "rotatedAt": "2026-01-01"},
            "apiKeys": ["sk-live-1", "sk-live-2"],
        }
    )

    assert cleaned["stepId"] == "iis.webconfig"
    assert cleaned["password"] == REDACTED
    assert cleaned["clientSecret"] == REDACTED
    assert cleaned["apiKeys"] == REDACTED


def test_a_structure_keeps_its_shape_so_a_reader_can_still_parse_it() -> None:
    """
    Numbers, booleans and `None` come through untouched, and lists stay lists.

    A `None` rewritten to a marker would report a secret that was never set, and an exit code
    turned into a string would break the code that renders the journal.

    TAGS: unit-tests, redaction, serialization, json
    """
    cleaned = redact_structure(
        {
            "exitCode": 1,
            "reversible": True,
            "error": None,
            "commands": ["appcmd list site", "node server.js --api-key sk-live-9f2b"],
            "nested": [{"token": "abc"}, {"title": "ok"}],
        }
    )

    assert cleaned["exitCode"] == 1
    assert cleaned["reversible"] is True
    assert cleaned["error"] is None
    assert cleaned["commands"][0] == "appcmd list site"
    assert "sk-live-9f2b" not in cleaned["commands"][1]
    assert cleaned["nested"] == [{"token": REDACTED}, {"title": "ok"}]


# --------------------------------------------------------------------------------------
# Streams that arrive in instalments
# --------------------------------------------------------------------------------------


def test_a_private_key_split_across_batches_is_still_caught() -> None:
    """
    A key whose begin marker arrived in an earlier batch is recognised from the carried state.

    This is the case a stateless per-line scan cannot see: the body of a PEM block is
    unremarkable base64, and by itself no rule should or would match it.

    TAGS: unit-tests, redaction, secrets, defense-in-depth
    """
    redactor = LineRedactor()

    first = redactor.feed_many(["starting", "-----BEGIN RSA PRIVATE KEY-----"])
    assert redactor.in_private_key is True
    assert first[0] == "starting"

    second = redactor.feed_many(["MIIEowIBAAKCAQEAx7Vn8pQ", "N4oP6qR8sT0uV2wX4yZ6aB8"])
    assert second == [REDACTED, REDACTED]

    third = redactor.feed_many(["-----END RSA PRIVATE KEY-----", "password=hunter2"])
    assert redactor.in_private_key is False
    assert third[0] == "-----END RSA PRIVATE KEY-----"
    assert third[1] == f"password={REDACTED}"


def test_resetting_forgets_a_block_that_never_closed() -> None:
    """
    A run cut off inside a key block does not blank the first lines of the next run.

    TAGS: unit-tests, redaction, defensive
    """
    redactor = LineRedactor()
    redactor.feed("-----BEGIN RSA PRIVATE KEY-----")
    assert redactor.in_private_key is True

    redactor.reset()

    assert redactor.in_private_key is False
    assert redactor.feed("connecting to vps-1") == "connecting to vps-1"


def test_redact_lines_handles_a_whole_run_at_once() -> None:
    """
    The convenience wrapper carries block state across the lines it is given.

    TAGS: unit-tests, redaction, iteration
    """
    cleaned = redact_lines(SAMPLE_PEM.splitlines())

    assert "MIIEowIBAAKCAQEA" not in "\n".join(cleaned)
    assert cleaned[0] == "-----BEGIN RSA PRIVATE KEY-----"
    assert cleaned[-1] == "-----END RSA PRIVATE KEY-----"


# --------------------------------------------------------------------------------------
# The journal, end to end
# --------------------------------------------------------------------------------------


def test_the_journal_writes_no_credential_to_disk(tmp_path: Path) -> None:
    """
    A record carrying secrets in its commands, its error text and its keys reaches disk scrubbed.

    The journal outlives the run by as long as the release is retained. An operator opens it
    during an incident, mails it to a colleague, or finds it in a backup — so a journal that
    recorded a production password would be a credential store nobody knew they had.

    TAGS: unit-tests, security, secrets, redaction, journal, audit-trail
    """
    journal = Journal.for_release(tmp_path, "vps-1", "2026-08-16-01", sync=False)
    journal.append(
        STEP_STARTED,
        stepId="iis.webconfig",
        commands=[
            '<environmentVariable name="DB_PASSWORD" value="Tr0ub4dor&3" />',
            "node server.js --client-secret cs-7d4e1a9b0c3f",
        ],
        password="Tr0ub4dor&3",
    )
    journal.append(
        STEP_FINISHED,
        stepId="iis.webconfig",
        status="failed",
        error="connect failed for postgres://appsvc:Tr0ub4dor&3@db.internal/app",
    )

    on_disk = journal.path.read_text(encoding="utf-8")
    for label, value in {
        "database password": "Tr0ub4dor&3",
        "oauth client secret": "cs-7d4e1a9b0c3f",
    }.items():
        assert value not in on_disk, f"the {label} reached the journal file"

    # The record kept in memory is read back by the interface, so it must be scrubbed too.
    assert all("Tr0ub4dor&3" not in str(record.data) for record in journal.written)

    replayed = read_journal(journal.path)
    assert [record.step_id for record in replayed] == ["iis.webconfig", "iis.webconfig"]
    assert "appsvc" in str(replayed[1].get("error")), "the failing account is still diagnosable"

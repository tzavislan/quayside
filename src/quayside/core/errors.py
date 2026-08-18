"""
The exception hierarchy the engine raises, and the boundary rule that governs it.

Core raises these; controllers catch them and decide what the operator sees. Nothing here knows
about Qt, dialogs, or exit codes, because the same engine has to serve a GUI, a future CLI, and a
test suite that asserts on types rather than on message text.

The distinction that matters most in this file is between an *error* and a *verdict*. A preflight
check that finds a port conflict has not failed — it has succeeded at its job and returned FAIL,
and it does that through `CheckResult`, never by raising. Exceptions here mean the tool could not
determine an answer: the server was unreachable, the payload was malformed, the operation was
forbidden. Conflating the two is how a safety check ends up silently skipped inside an
`except` block.

Every exception carries enough structure for a controller to build a useful message without
parsing prose. A remote failure knows its exit code and its captured output; a banned operation
knows which rule it broke and why that rule exists.

TAGS: errors, exceptions, core, boundary, error-handling
LINKS:
- src/quayside/core/models/checks.py — CheckResult, the verdict type these are NOT a substitute for
- src/quayside/core/transport/base.py — raises the transport family
- src/quayside/core/safety/banned.py — raises BannedOperationError
- docs/architecture.md — the layering rule that keeps these free of Qt
- CODING_RULES.md — rule 4, the dependency direction this file honours
"""

from __future__ import annotations

__all__ = [
    "QuaysideError",
    "ConfigurationError",
    "CredentialError",
    "TransportError",
    "TransportUnavailableError",
    "AuthenticationError",
    "RemoteExecutionError",
    "TransferError",
    "InventoryError",
    "InventoryRefusedError",
    "SchemaVersionError",
    "SnapshotStaleError",
    "BuildError",
    "PlanError",
    "GateNotConfirmedError",
    "BannedOperationError",
    "OwnershipError",
    "ExecutionError",
    "StepFailedError",
    "RollbackError",
    "HealthCheckError",
]


class QuaysideError(Exception):
    """
    Base class for every error the engine raises.

    Controllers catch this to guarantee a stray engine failure cannot escape as an unhandled
    exception, so nothing in core should raise a bare `Exception`.

    TAGS: errors, base-class
    """


# --------------------------------------------------------------------------------------
# Configuration and credentials
# --------------------------------------------------------------------------------------


class ConfigurationError(QuaysideError):
    """
    A profile, setting, or deployment request is malformed or internally inconsistent.

    Raised before anything is attempted, so it never leaves partial state behind.

    TAGS: errors, configuration, validation
    """


class CredentialError(QuaysideError):
    """
    A secret could not be stored or retrieved.

    Never carries the secret itself — only what was being looked for. An exception message ends
    up in a log, and a log ends up in a bug report.

    TAGS: errors, credentials, keyring, security
    """


# --------------------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------------------


class TransportError(QuaysideError):
    """
    Base for every failure to reach or command a server.

    TAGS: errors, transport
    """


class TransportUnavailableError(TransportError):
    """
    No usable transport could be established.

    Carries what was tried so the operator sees "SSH refused on 22, WinRM refused on 5986"
    rather than a single unhelpful failure.

    TAGS: errors, transport, connectivity
    """

    def __init__(self, message: str, attempts: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.attempts = dict(attempts or {})


class AuthenticationError(TransportError):
    """
    The server was reachable but rejected the credentials.

    Kept distinct from `TransportUnavailableError` because the remedies are unrelated, and
    because on Windows OpenSSH a key rejected for ACL reasons looks exactly like a wrong key —
    a case worth naming explicitly in the operator's message.

    TAGS: errors, transport, authentication, ssh
    """


class RemoteExecutionError(TransportError):
    """
    A remote command ran and reported failure.

    Captures the exit code and both streams, because a PowerShell failure is usually explained
    on stderr while the useful partial output sits on stdout.

    TAGS: errors, transport, powershell, exit-code
    """

    def __init__(
        self,
        message: str,
        *,
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr

    def __str__(self) -> str:
        base = super().__str__()
        if self.exit_code is None:
            return base
        return f"{base} (exit code {self.exit_code})"


class TransferError(TransportError):
    """
    A file could not be pushed to or pulled from the server.

    TAGS: errors, transport, file-transfer
    """


# --------------------------------------------------------------------------------------
# Inventory
# --------------------------------------------------------------------------------------


class InventoryError(QuaysideError):
    """
    Base for failures to obtain or interpret a server inventory.

    TAGS: errors, inventory
    """


class InventoryRefusedError(InventoryError):
    """
    The collector declined to report, so there is no inventory to reason about.

    This is the elevation refusal, and it is an error rather than an empty snapshot on purpose.
    An unelevated collector cannot read applicationHost.config, the HTTP.sys tables, or the
    certificate store, so its output describes a server with no sites, no bindings and no ports
    in use — indistinguishable from a genuinely empty machine, and every conflict check would
    pass. Treating the refusal as data is the worst available failure mode, so the parser raises
    here instead.

    TAGS: errors, inventory, elevation, safety, false-negative
    """


class SchemaVersionError(InventoryError):
    """
    The collector output declares a schema version the parser was not written against.

    Guessing at an unfamiliar shape produces a snapshot that is subtly wrong rather than
    obviously broken, so the mismatch is reported at the boundary with both versions named.

    TAGS: errors, inventory, json-contract, versioning
    """

    def __init__(self, found: str, supported: str) -> None:
        super().__init__(
            f"Inventory schema version {found!r} is not supported by this build "
            f"(expected {supported!r}). The collector and the parser ship together, so this "
            "usually means the script on the server is from a different version of the tool."
        )
        self.found = found
        self.supported = supported


class SnapshotStaleError(InventoryError):
    """
    The cached snapshot is too old to plan against and no refresh was permitted.

    TAGS: errors, inventory, staleness, cache
    """


# --------------------------------------------------------------------------------------
# Build and planning
# --------------------------------------------------------------------------------------


class BuildError(QuaysideError):
    """
    The local Next.js build failed or produced an unusable artifact.

    TAGS: errors, build, nextjs, standalone
    """


class PlanError(QuaysideError):
    """
    A deployment plan could not be built from the request and the snapshot.

    Note what this is not: a plan that *can* be built but contains risky steps is a normal plan,
    and a request that conflicts with the estate is reported by preflight as FAIL. This is for
    the case where no coherent plan exists at all.

    TAGS: errors, planning
    """


class GateNotConfirmedError(PlanError):
    """
    Execution reached a gated step whose typed confirmation was never given.

    Raised by the executor rather than the planner: the plan is legitimate, but a step that
    changes server-global state may not run on an unattended assumption.

    TAGS: errors, planning, gate, confirmation, safety
    """

    def __init__(self, gate_id: str, step_id: str) -> None:
        super().__init__(
            f"Step {step_id!r} requires confirmation of gate {gate_id!r}, which was not given."
        )
        self.gate_id = gate_id
        self.step_id = step_id


# --------------------------------------------------------------------------------------
# Safety
# --------------------------------------------------------------------------------------


class BannedOperationError(QuaysideError):
    """
    A command was refused because it matched the banned-operation lint.

    There is deliberately no way to override this. Every banned pattern is an operation that
    affects sites the tool does not own — an `iisreset`, a W3SVC restart, a non-SNI binding on
    the shared 443 certificate — and a `force` flag on any of them converts a guarantee into a
    default. The reason is carried so the refusal explains itself rather than reading as a bug.

    TAGS: errors, safety, banned-operation, veto
    """

    def __init__(self, command: str, rule: str, reason: str) -> None:
        super().__init__(f"Refused: {reason} (rule: {rule})")
        self.command = command
        self.rule = rule
        self.reason = reason


class OwnershipError(QuaysideError):
    """
    An operation targeted an object the tool does not own.

    Adoption of a pre-existing object is possible, but only through an explicit typed
    confirmation that is journaled. There is no implicit path, because the alternative is a tool
    that quietly takes over a stranger's site.

    TAGS: errors, safety, ownership-registry
    """

    def __init__(self, target: str, kind: str = "object") -> None:
        super().__init__(
            f"The {kind} {target!r} is not owned by quayside. Adopt it explicitly if it should be."
        )
        self.target = target
        self.kind = kind


# --------------------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------------------


class ExecutionError(QuaysideError):
    """
    Base for failures while applying a plan.

    TAGS: errors, execution
    """


class StepFailedError(ExecutionError):
    """
    One plan step failed. Carries the step id so the journal and the UI agree on which.

    TAGS: errors, execution, step, journal
    """

    def __init__(self, step_id: str, message: str, *, cause: Exception | None = None) -> None:
        super().__init__(f"Step {step_id!r} failed: {message}")
        self.step_id = step_id
        self.cause = cause


class RollbackError(ExecutionError):
    """
    Unwinding failed, leaving the server in a partially changed state.

    The most serious error the engine can raise, and the one whose message an operator will read
    at the worst possible moment. It carries both the step that could not be undone and the list
    of steps that were, so the remaining manual work is explicit rather than guessed at.

    TAGS: errors, execution, rollback, journal, incident
    """

    def __init__(self, step_id: str, message: str, *, unwound: list[str] | None = None) -> None:
        super().__init__(
            f"Rollback failed at step {step_id!r}: {message}. "
            "The server is in a partially changed state; see the journal for what was undone."
        )
        self.step_id = step_id
        self.unwound = list(unwound or [])


class HealthCheckError(ExecutionError):
    """
    The deployed site did not become healthy within its timeout.

    TAGS: errors, execution, health-check
    """

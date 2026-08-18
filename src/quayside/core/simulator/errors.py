"""
The three things that can go wrong around a modelled server, and why they are three and not one.

The distinction this file draws is the one that decides whether a green test means anything. A
`ServerRefusal` is the modelled server answering "no" the way a real one would, and it becomes a
non-zero `ExecResult` — data the engine is expected to handle. `SimulatorError` and its subclasses
mean the *harness* is wrong: it was asked something it does not model, or it was handed an
operation that must never reach a wire. Those escape everything.

`SimulatorError` deliberately does not inherit from `QuaysideError`. Controllers and the executor
both catch that hierarchy so an engine failure cannot reach the operator as a crash, and a gap in
the simulator swallowed by one of those handlers would be reported as a server problem and then
pass as a green run. Nothing in the engine catches `Exception` bare, so descending from it here is
what keeps a harness defect loud.

TAGS: test-infrastructure, errors, enforcement, veto, safety, result
LINKS:
- src/quayside/core/simulator/virtual_server.py — raises these while modelling a command
- src/quayside/core/simulator/fake_transport.py — turns a refusal into a failed ExecResult
- src/quayside/core/errors.py — the engine hierarchy these are deliberately outside of
- CODING_RULES.md — rule 6, the banned operations ForbiddenCommandError backstops
"""

from __future__ import annotations

__all__ = [
    "ForbiddenCommandError",
    "ServerRefusal",
    "SimulatorError",
    "UnknownCommandError",
]


class SimulatorError(Exception):
    """
    The simulator was asked for something it does not model.

    Deliberately *not* a `QuaysideError`. Controllers and the executor both catch that hierarchy
    to keep an engine failure from escaping as a crash, and a gap in the simulator caught by one
    of those handlers would be reported to the reader as a server problem and then pass as a
    green test. This escapes all of them.

    TAGS: test-infrastructure, errors, enforcement
    """


class UnknownCommandError(SimulatorError):
    """
    A command reached the simulator that no handler recognises.

    Answering `exit 0` here is the one change that would make every test in the suite
    meaningless: a step could stop issuing its command entirely, or issue a malformed one, and
    the run would still be green. Extending the vocabulary — or registering a handler on the
    transport — is the sanctioned response to seeing this.

    TAGS: test-infrastructure, errors, enforcement, veto
    """


class ForbiddenCommandError(SimulatorError):
    """
    A server-global operation reached the wire and the simulator refused to model it.

    `iisreset`, a W3SVC restart, `nvm use`, and a rewrite of the `0.0.0.0:443` certificate binding
    all *work* on a real server — that is precisely why they are banned. Executing them here
    would leave a test green while the modelled estate took an outage nobody asserted on, so the
    harness stops instead. This is a second net behind `core/safety/banned.py`, never a
    replacement for it: the lint refuses the command before it is sent, and this catches anything
    that got past.

    TAGS: safety, server-global, veto, test-infrastructure
    """


# The name has no `Error` suffix on purpose, so the lint that enforces one is waived here rather
# than obeyed. This type is the server's answer, not a fault in the tool, and calling it
# `ServerRefusalError` would put it in the same visual class as the harness defects above — which
# is exactly the distinction the whole module exists to keep visible.
class ServerRefusal(Exception):  # noqa: N818
    """
    The modelled server declined a command, the way a real one would.

    Not a simulator defect and not an engine error: it is the answer. The transport catches this
    and returns it as a non-zero `ExecResult` with the message on stderr, because a real channel
    returns a failed command rather than raising one.

    TAGS: test-infrastructure, failure-messages, result
    """

    def __init__(self, message: str, *, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code

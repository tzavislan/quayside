"""
Resolves `TransportKind.AUTO` into an open channel, and says what it tried when nothing answers.

A profile can name its channel, in which case there is nothing to decide and this module only
opens it. When it says AUTO, SSH is tried first — it streams output natively and moves a payload
over SFTP rather than base64 through a SOAP envelope — and WinRM second.

Two things about the order are deliberate.

**A cheap TCP probe comes before any authentication.** Opening a real session against a port with
nothing behind it means waiting out a connect timeout on every candidate before the operator
learns anything, and the answer to "is there an SSH listener" costs one `connect(2)`.

**A rejected credential stops the search; it does not fall through.** A host that answered and
refused us is a credential problem, and the remedy is to fix the credential, not to try the other
channel. Falling through would either produce a second, more confusing error, or — worse —
succeed as a different identity than the operator configured, on a server that belongs to someone
else. Only a channel that could not be reached at all is passed over.

TAGS: transport, detection, ssh, winrm, remoting, connectivity
LINKS:
- src/quayside/core/models/server.py — ServerProfile and TransportKind, the input to every choice
- src/quayside/core/transport/ssh_paramiko.py — the channel tried first
- src/quayside/core/transport/winrm_pypsrp.py — the channel tried second
- src/quayside/core/errors.py — TransportUnavailableError, which carries the per-channel attempts
- src/quayside/core/transport/base.py — the contract the returned object satisfies
"""

from __future__ import annotations

import socket
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from quayside.core.errors import AuthenticationError, TransportError, TransportUnavailableError
from quayside.core.models import (
    DEFAULT_WINRM_HTTP_PORT,
    DEFAULT_WINRM_HTTPS_PORT,
    ServerProfile,
    TransportKind,
)
from quayside.core.transport.base import Transport
from quayside.core.transport.ssh_paramiko import ParamikoSshTransport
from quayside.core.transport.winrm_pypsrp import PsrpWinRmTransport

__all__ = [
    "PortProbe",
    "TransportCredentials",
    "TransportFactory",
    "build_ssh_transport",
    "build_winrm_transport",
    "detect_transport",
    "tcp_probe",
    "winrm_probe_port",
]

# Answers "is anything listening", returning None when something is and a short human phrase
# such as "refused" or "timed out" when nothing is. Injectable so the detection order can be
# exercised without a network, and so a simulated server can stand in for a real one.
PortProbe = Callable[[str, int, float], "str | None"]

# Builds an unopened transport for one channel from a profile and its secrets.
TransportFactory = Callable[[ServerProfile, "TransportCredentials"], Transport]


@dataclass(frozen=True, slots=True)
class TransportCredentials:
    """
    The secrets and trust decisions needed to open one connection, held only for its duration.

    Deliberately separate from `ServerProfile`, which is written to disk as cleartext JSON and
    included in exported diagnostics. A profile holds a *reference* to a secret — a Credential
    Manager key, a path to a key file — and this holds the secret itself, in memory, for as long
    as one connection takes.

    `trust_on_first_use` lives here rather than on the profile for the same reason. It is a
    decision an operator makes about one connection, at the moment they are looking at a
    fingerprint; persisted on a profile it would silently apply to every future connection,
    including the one where the host key changed because something else answered.

    TAGS: transport, credentials, security, value-object
    """

    password: str | None = field(default=None, repr=False)
    ssh_key_passphrase: str | None = field(default=None, repr=False)
    known_hosts_path: Path | None = None
    trust_on_first_use: bool = False


def tcp_probe(host: str, port: int, timeout: float) -> str | None:
    """
    Report whether anything accepts a TCP connection on `host:port`.

    Returns None when the connection succeeded, and otherwise a short phrase that reads naturally
    after a channel name — "refused", "timed out" — because it ends up in a sentence the operator
    reads, not in a log nobody opens.

    Nothing is sent and no credential is offered, so this is safe to run against a production
    server: it is the same thing a connection attempt does before any protocol begins.

    TAGS: transport, detection, connectivity, side-effect-free
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return None
    except TimeoutError:
        return "timed out"
    except ConnectionRefusedError:
        return "refused"
    except socket.gaierror:
        return "could not be resolved"
    except OSError as exc:
        return (exc.strerror or str(exc)).lower()


def winrm_probe_port(profile: ServerProfile) -> int:
    """
    The WinRM port to probe for a profile, which is not always the one it records.

    `ServerProfile.winrm_port` defaults to 5985, the cleartext listener, because that is WinRM's
    own default. This tool speaks WinRM over HTTPS only, so a profile still carrying that default
    is treated as not yet configured and is probed on 5986 instead. A profile that names any
    other port is taken at its word.

    TAGS: transport, winrm, detection, defaults
    """
    if profile.winrm_port == DEFAULT_WINRM_HTTP_PORT:
        return DEFAULT_WINRM_HTTPS_PORT
    return profile.winrm_port


def probe_port_for(profile: ServerProfile, kind: TransportKind) -> int:
    """
    The port a given channel is probed on for this profile.

    TAGS: transport, detection, server-profile
    """
    if kind is TransportKind.WINRM:
        return winrm_probe_port(profile)
    return profile.port_for(kind)


def build_ssh_transport(
    profile: ServerProfile, credentials: TransportCredentials
) -> ParamikoSshTransport:
    """
    Assemble the paramiko SSH channel for a profile.

    The private key is passed by path and never by value: the profile's own constructor rejects
    key material in that field, and the credential store could not hold a key anyway.

    TAGS: transport, ssh, credentials, factory
    """
    return ParamikoSshTransport(
        host=profile.host,
        username=profile.username,
        port=profile.ssh_port,
        password=credentials.password,
        key_path=profile.ssh_key_path,
        key_passphrase=credentials.ssh_key_passphrase,
        known_hosts_path=credentials.known_hosts_path,
        trust_on_first_use=credentials.trust_on_first_use,
        connect_timeout=profile.connection.connect_timeout_seconds,
    )


def build_winrm_transport(
    profile: ServerProfile, credentials: TransportCredentials
) -> PsrpWinRmTransport:
    """
    Assemble the PSRP WinRM channel for a profile.

    Certificate validation is left on. There is no argument here that can turn it off, so a
    caller who needs that has to construct the transport itself and name the risk while doing it.

    TAGS: transport, winrm, credentials, factory
    """
    return PsrpWinRmTransport(
        host=profile.host,
        username=profile.username,
        password=credentials.password,
        port=winrm_probe_port(profile),
        connect_timeout=profile.connection.connect_timeout_seconds,
    )


DEFAULT_FACTORIES: Mapping[TransportKind, TransportFactory] = {
    TransportKind.SSH: build_ssh_transport,
    TransportKind.WINRM: build_winrm_transport,
}


def detect_transport(
    profile: ServerProfile,
    credentials: TransportCredentials | None = None,
    *,
    probe: PortProbe = tcp_probe,
    factories: Mapping[TransportKind, TransportFactory] | None = None,
) -> Transport:
    """
    Open the first channel this profile can actually use, and return it connected.

    A profile that names its channel gets exactly that one tried; AUTO expands to SSH then WinRM.
    Each candidate is TCP-probed first, and only a port that answers is worth authenticating
    against.

    `AuthenticationError` propagates immediately rather than moving to the next channel: a host
    that answered and refused the credentials has told the operator what to fix, and quietly
    connecting as some other identity to a server the tool is a guest on is not a fallback, it is
    a different action than the one that was asked for.

    Raises `TransportUnavailableError` when nothing could be opened, carrying one entry per
    channel so the message reads "SSH refused on 22, WinRM timed out on 5986" rather than naming
    only whichever failure happened to be last.

    TAGS: transport, detection, ssh, winrm, connectivity, error-handling
    LINKS:
    - src/quayside/core/models/server.py — candidate_transports defines the order expanded here
    """
    resolved = credentials or TransportCredentials()
    table = factories if factories is not None else DEFAULT_FACTORIES
    timeout = profile.connection.connect_timeout_seconds
    attempts: list[tuple[TransportKind, str]] = []

    for kind in profile.candidate_transports:
        port = probe_port_for(profile, kind)
        refusal = probe(profile.host, port, timeout)
        if refusal is not None:
            attempts.append((kind, f"{refusal} on {port}"))
            continue
        factory = table.get(kind)
        if factory is None:
            attempts.append((kind, f"no implementation is registered for {kind.value}"))
            continue
        opened = _open(factory, profile, resolved, attempts, kind)
        if opened is not None:
            return opened

    raise TransportUnavailableError(_summary(profile, attempts), _attempt_map(attempts))


def _open(
    factory: TransportFactory,
    profile: ServerProfile,
    credentials: TransportCredentials,
    attempts: list[tuple[TransportKind, str]],
    kind: TransportKind,
) -> Transport | None:
    """
    Build one channel and connect it, recording the reason and returning None if it fails.

    An `AuthenticationError` is not recorded and not swallowed — it is the answer, and it leaves
    here as itself.

    TAGS: transport, detection, error-handling
    """
    transport = factory(profile, credentials)
    try:
        transport.connect()
    except AuthenticationError:
        transport.close()
        raise
    except TransportError as exc:
        transport.close()
        attempts.append((kind, str(exc)))
        return None
    return transport


def _summary(profile: ServerProfile, attempts: list[tuple[TransportKind, str]]) -> str:
    """
    Compose the one sentence an operator reads when no channel opened.

    TAGS: transport, detection, failure-messages
    """
    if not attempts:
        return (
            f"No transport was tried for {profile.host}: the profile lists no candidate channels."
        )
    detail = ", ".join(f"{kind.label} {reason}" for kind, reason in attempts)
    return f"No usable transport for {profile.host}: {detail}."


def _attempt_map(attempts: list[tuple[TransportKind, str]]) -> dict[str, str]:
    """
    Index the attempts by channel name for programmatic use on the exception.

    TAGS: transport, detection, error-handling
    """
    return {kind.value: reason for kind, reason in attempts}

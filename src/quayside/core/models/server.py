"""
How to reach one Windows Server target: address, ports, transport preference, and timeouts.

A ServerProfile is persisted as plain JSON in the user's config directory, so it holds only
*references* to secrets — a Windows Credential Manager key and a filesystem path to a private
key — never the secret bytes themselves. Everything that needs an actual password or key reads
it at connect time through the credential store.

TAGS: server-profile, connection-settings, transport, credentials, value-object
LINKS:
- src/quayside/core/models/inventory.py — InventorySnapshot.server_profile_id points back here
- src/quayside/core/models/deployment.py — DeploymentSpec targets a profile by id
- CODING_RULES.md — rule 4: this module stays free of Qt, transport, and controller imports
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

DEFAULT_SSH_PORT = 22
DEFAULT_WINRM_HTTP_PORT = 5985
DEFAULT_WINRM_HTTPS_PORT = 5986

CREDENTIAL_KEY_PREFIX = "quayside"

# Fragments that appear in PEM/OpenSSH private keys. A path field containing any of these means
# a caller pasted key material where a filename belongs, which would write the key to disk in
# cleartext config. See ServerProfile's invariant.
_PRIVATE_KEY_MARKERS = ("BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY", "BEGIN PRIVATE KEY")


class TransportKind(Enum):
    """
    Which remoting channel to use for a server.

    AUTO means "decide at connect time": the transport layer probes SSH first because it
    streams output natively, then falls back to WinRM.

    TAGS: transport, ssh, winrm, enum
    """

    AUTO = "auto"
    SSH = "ssh"
    WINRM = "winrm"

    @property
    def is_resolved(self) -> bool:
        """
        True when this value names a concrete channel rather than deferring the choice.

        TAGS: transport, enum
        """
        return self is not TransportKind.AUTO

    @property
    def label(self) -> str:
        """
        Human-readable name for menus and status lines.

        TAGS: transport, presentation
        """
        return {
            TransportKind.AUTO: "Automatic",
            TransportKind.SSH: "SSH",
            TransportKind.WINRM: "WinRM",
        }[self]


@dataclass(frozen=True, slots=True)
class ConnectionSettings:
    """
    Timeout and retry policy applied to every remote call against one server.

    Timeouts are split because the two phases fail differently: a connect timeout means the
    host or firewall is wrong, while a command timeout means the remote script is stuck. The
    inventory script routinely runs for a minute on a busy box, so the command budget is
    generous by default.

    TAGS: connection-settings, remoting, value-object
    """

    connect_timeout_seconds: float = 15.0
    command_timeout_seconds: float = 600.0
    retry_attempts: int = 2
    retry_backoff_seconds: float = 2.0
    backoff_multiplier: float = 2.0
    keepalive_seconds: float = 30.0

    def __post_init__(self) -> None:
        if self.connect_timeout_seconds <= 0 or self.command_timeout_seconds <= 0:
            raise ValueError("timeouts must be positive")
        if self.retry_attempts < 0:
            raise ValueError("retry_attempts cannot be negative")
        if self.retry_backoff_seconds < 0 or self.backoff_multiplier < 1:
            raise ValueError("backoff must be non-negative and the multiplier at least 1")

    @property
    def total_attempts(self) -> int:
        """
        Number of tries in total: the first call plus every configured retry.

        TAGS: connection-settings, remoting
        """
        return self.retry_attempts + 1

    def backoff_before(self, attempt: int) -> float:
        """
        Seconds to wait before the given retry, counting the first retry as attempt 1.

        Exponential backoff keeps a flapping WinRM listener from being hammered while a slow
        service restarts behind it.

        TAGS: connection-settings, remoting
        """
        if attempt < 1:
            return 0.0
        return self.retry_backoff_seconds * (self.backoff_multiplier ** (attempt - 1))


@dataclass(frozen=True, slots=True)
class ServerProfile:
    """
    A saved deployment target: where the server is, who connects, and how.

    **Invariant: a profile never holds a secret.** `ssh_key_path` is a path to a key file and
    must never contain key material; `credential_key` is a lookup key into the Windows
    Credential Manager, not a password. Profiles are written to disk in cleartext JSON and are
    included in exported diagnostics, so anything stored here should be safe to read aloud.
    The constructor rejects a `ssh_key_path` that looks like an inlined private key.

    TAGS: server-profile, transport, credentials, invariant, value-object
    LINKS:
    - src/quayside/core/models/deployment.py — DeploymentRecord.server_profile_id joins on `id`
    """

    id: str
    display_name: str
    host: str
    username: str
    ssh_port: int = DEFAULT_SSH_PORT
    winrm_port: int = DEFAULT_WINRM_HTTP_PORT
    transport: TransportKind = TransportKind.AUTO
    ssh_key_path: Path | None = None
    use_stored_credential: bool = True
    credential_key: str | None = None
    connection: ConnectionSettings = field(default_factory=ConnectionSettings)

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("ServerProfile.id must be a non-empty stable identifier")
        if not self.host.strip():
            raise ValueError("ServerProfile.host must be a non-empty hostname or address")
        for label, port in (("ssh_port", self.ssh_port), ("winrm_port", self.winrm_port)):
            if not 1 <= port <= 65535:
                raise ValueError(f"{label} must be between 1 and 65535, got {port}")
        if self.ssh_key_path is not None:
            text = str(self.ssh_key_path)
            if any(marker in text for marker in _PRIVATE_KEY_MARKERS):
                raise ValueError("ssh_key_path must be a path to a key file, never key material")

    @property
    def credential_lookup_key(self) -> str:
        """
        The Credential Manager key this profile authenticates with.

        Falls back to a key derived from the profile id so a profile saved before the field
        existed still resolves to its own entry rather than another server's.

        TAGS: credentials, keyring, server-profile
        """
        if self.credential_key and self.credential_key.strip():
            return self.credential_key.strip()
        return f"{CREDENTIAL_KEY_PREFIX}:{self.id}"

    @property
    def uses_key_authentication(self) -> bool:
        """
        True when SSH should offer a private key file instead of a stored password.

        TAGS: ssh, credentials, server-profile
        """
        return self.ssh_key_path is not None

    @property
    def candidate_transports(self) -> tuple[TransportKind, ...]:
        """
        Concrete transports to try, in preference order.

        AUTO expands to SSH then WinRM: SSH streams stdout as it arrives, which keeps the
        progress log live, whereas the WinRM path only reports between commands.

        TAGS: transport, ssh, winrm, server-profile
        """
        if self.transport is TransportKind.AUTO:
            return (TransportKind.SSH, TransportKind.WINRM)
        return (self.transport,)

    def port_for(self, transport: TransportKind) -> int:
        """
        The TCP port this profile uses for a concrete transport.

        TAGS: transport, server-profile
        """
        if transport is TransportKind.SSH:
            return self.ssh_port
        if transport is TransportKind.WINRM:
            return self.winrm_port
        raise ValueError("AUTO has no port; resolve it through candidate_transports first")

    def endpoint_for(self, transport: TransportKind) -> str:
        """
        A `host:port` string for logs and error messages.

        TAGS: transport, presentation, server-profile
        """
        return f"{self.host}:{self.port_for(transport)}"

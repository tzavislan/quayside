"""
Choosing a target, opening a channel to it, and saying in five lines what came back.

The page above this controller collects field values and renders results. Everything between —
reading and writing the profile file, resolving a secret out of Windows Credential Manager,
opening a channel on a pool thread, and turning what the server answered into verdicts — happens
here.

**Testing a connection leaves it open.** There is one action, not a "test" and a separate
"connect", because the alternative is worse in both directions: a probe that opened its own
channel would either authenticate a second time as possibly a different identity, or duplicate
the seam in `AppController.open_transport` that decides between a real channel and the modelled
estate. One action, one channel, and a report describing the channel the session is now holding.

**The five results are verdicts, not exceptions.** That is the same distinction core draws between
`CheckResult` and a raise: a probe that cannot obtain an answer has *found something out*, and
saying "could not be determined, because X" is more use than a traceback. So a capability script
that fails carries its reason onto the screen in warning colour rather than aborting the report
that already established the server is reachable and the credentials work.

**A rejected key names the ACL.** On Windows OpenSSH, a key for a member of Administrators is read
from `administrators_authorized_keys`, and sshd ignores that file entirely when its ACL grants
anyone besides Administrators and SYSTEM. From the client the result is byte-for-byte a wrong-key
rejection, and the real reason appears only in the server's own sshd log. People lose afternoons
to this, so the failure result says it outright.

TAGS: controllers, gui, transport, credentials, connectivity, server-profile, safety-check
LINKS:
- src/quayside/controllers/app_controller.py — the pool, the log, and the transport seam used here
- src/quayside/core/config/profiles.py — the profile file this loads and saves
- src/quayside/core/credentials/store.py — where a password is read from and written to
- src/quayside/core/transport/detect.py — detect_transport and TransportCredentials
- src/quayside/core/models/checks.py — CheckResult and Severity, the shape of every result
- src/quayside/ui/pages/connections_page.py — the view that renders all of this
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QObject, Signal

from quayside.controllers.app_controller import AppController
from quayside.controllers.workers import WorkerSignals, describe_failure
from quayside.core.config import ProfileStore, unique_profile_id
from quayside.core.credentials import CredentialStore
from quayside.core.errors import (
    AuthenticationError,
    ConfigurationError,
    TransportError,
    TransportUnavailableError,
)
from quayside.core.models import (
    DEFAULT_SSH_PORT,
    CheckResult,
    Evidence,
    ServerProfile,
    Severity,
    TransportKind,
    evidence_from,
)
from quayside.core.transport import Transport

if TYPE_CHECKING:
    # Annotation only. Importing this at runtime pulls in paramiko and pypsrp, which a simulated
    # session — every widget test and every screenshot — has no use for.
    from quayside.core.transport.detect import TransportCredentials

__all__ = [
    "CAPABILITY_CHECKS",
    "CHECK_AUTHENTICATED",
    "CHECK_ELEVATED",
    "CHECK_POWERSHELL",
    "CHECK_REACHABLE",
    "CHECK_TAR",
    "PROBE_PREFIX",
    "PROBE_SCRIPT",
    "ConnectionController",
    "ProbeReport",
    "capability_results",
    "console_command",
    "parse_probe_output",
    "undetermined_results",
]

CHECK_REACHABLE = "Reachable"
CHECK_AUTHENTICATED = "Authenticated"
CHECK_ELEVATED = "Administrator rights"
CHECK_POWERSHELL = "Windows PowerShell 5.1"
CHECK_TAR = "tar.exe present"

# The three the capability script answers together. Named as a group because they share one
# outcome when the script cannot be run at all.
CAPABILITY_CHECKS = (CHECK_ELEVATED, CHECK_POWERSHELL, CHECK_TAR)

# Every line the probe emits is prefixed, so output the interpreter produced on its own account —
# a profile banner, a module load warning — cannot be mistaken for an answer.
PROBE_PREFIX = "quayside."

# One round trip for all three capability facts. Written as separate one-line statements with no
# block constructs: the reply is parsed as `key=value` lines, and a script that needed a parser to
# read would be a second place for this to go wrong.
PROBE_SCRIPT = "\n".join(
    (
        "$id = [Security.Principal.WindowsIdentity]::GetCurrent()",
        "$who = New-Object Security.Principal.WindowsPrincipal($id)",
        "$admin = [Security.Principal.WindowsBuiltInRole]::Administrator",
        '"quayside.psVersion=$($PSVersionTable.PSVersion)"',
        '"quayside.psEdition=$($PSVersionTable.PSEdition)"',
        '"quayside.elevated=$($who.IsInRole($admin))"',
        '"quayside.identity=$($id.Name)"',
        '"quayside.tar=$((Get-Command tar.exe -ErrorAction SilentlyContinue).Source)"',
    )
)

# Long enough for a slow WinRM round trip, short enough that a wedged probe does not look like a
# hung interface. The connection itself is already established by the time this runs.
PROBE_TIMEOUT_SECONDS = 60.0

_ADMIN_KEYS_PATH = r"%ProgramData%\ssh\administrators_authorized_keys"

_ACL_REMEDIATION = (
    "If the profile authenticates with a key, check the ACL on "
    f"{_ADMIN_KEYS_PATH} before assuming the key is wrong. sshd ignores that file when anyone "
    "besides Administrators and SYSTEM has rights to it, and the rejection looks identical to a "
    "bad key. Fix it with: icacls "
    r'C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r '
    '/grant "Administrators:F" /grant "SYSTEM:F"'
)


@dataclass(frozen=True)
class ProbeReport:
    """
    What one connection attempt established, as an ordered list of verdicts.

    `transport_name` is empty when no channel opened, which is the difference between a report
    describing a live connection and one describing why there is not one.

    TAGS: controllers, connectivity, report, result, value-object
    """

    profile_id: str
    transport_name: str
    results: tuple[CheckResult, ...]

    @property
    def connected(self) -> bool:
        """
        True when a channel was opened and is now held by the session.

        TAGS: controllers, connectivity, transport
        """
        return bool(self.transport_name)

    @property
    def severity(self) -> Severity:
        """
        The worst verdict in the report, which is the one the status line should say.

        TAGS: controllers, severity, aggregation
        """
        return max((result.severity for result in self.results), default=Severity.PASS)

    @property
    def summary(self) -> str:
        """
        One line naming the outcome and how many results are behind it.

        TAGS: controllers, presentation, summary
        """
        failures = sum(1 for result in self.results if result.severity is Severity.FAIL)
        warnings = sum(1 for result in self.results if result.severity is Severity.WARN)
        if not self.connected:
            return f"Not connected - {failures} check(s) failed."
        head = f"Connected over {self.transport_name}"
        if failures:
            return f"{head} - {failures} check(s) failed."
        if warnings:
            return f"{head} - {warnings} check(s) need attention."
        return f"{head} - all {len(self.results)} checks passed."


# --------------------------------------------------------------------------------------
# Turning what the server said into verdicts
# --------------------------------------------------------------------------------------


def parse_probe_output(stdout: str) -> dict[str, str]:
    """
    Read the probe's `quayside.key=value` lines out of whatever else the interpreter printed.

    Unprefixed lines are dropped rather than parsed. A PowerShell profile that printed a banner,
    or a module that emitted a warning, would otherwise contribute keys that look like answers.

    TAGS: controllers, parsing, powershell, defensive
    """
    facts: dict[str, str] = {}
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped.startswith(PROBE_PREFIX) or "=" not in stripped:
            continue
        key, _, value = stripped[len(PROBE_PREFIX) :].partition("=")
        facts[key.strip()] = value.strip()
    return facts


def _elevation_result(facts: dict[str, str]) -> CheckResult:
    """
    Verdict on whether the session holds an administrator token.

    A FAIL rather than a warning: without elevation the collector cannot read
    `applicationHost.config`, the HTTP.sys tables or the certificate store, and its output
    describes a server with no sites and no ports in use — indistinguishable from an empty
    machine, with every conflict check passing.

    TAGS: controllers, elevation, safety-check, severity
    """
    elevated = facts.get("elevated", "").strip().lower() == "true"
    identity = facts.get("identity", "")
    evidence = evidence_from({"Identity": identity} if identity else {})
    if elevated:
        return CheckResult.passed(
            CHECK_ELEVATED, f"The session is elevated{f' as {identity}' if identity else ''}.",
            evidence,
        )
    return CheckResult.failed(
        CHECK_ELEVATED,
        "The session does not hold an administrator token.",
        remediation=(
            "The inventory collector reads applicationHost.config, the HTTP.sys tables and the "
            "certificate store, none of which an unelevated session can see. Without elevation it "
            "reports a server with no sites and no ports in use, and every conflict check passes. "
            "Connect as a member of Administrators."
        ),
        evidence=evidence,
    )


def _powershell_result(facts: dict[str, str]) -> CheckResult:
    """
    Verdict on the remote interpreter being Windows PowerShell 5.1 rather than PowerShell 7.

    Under PowerShell 7 the `WebAdministration` and `IISAdministration` modules load through the
    `WinPSCompatSession` shim and hand back deserialized objects with a broken `IIS:` drive. There
    is no error: properties are present, methods are missing, and the site data is quietly wrong.

    TAGS: controllers, powershell, powershell-quirk, safety-check, version
    """
    version = facts.get("psVersion", "")
    edition = facts.get("psEdition", "")
    evidence = evidence_from({"PSVersion": version or "unknown", "PSEdition": edition or "unknown"})
    major, minor = _version_parts(version)

    if edition.strip().lower() == "core" or (major is not None and major >= 6):
        return CheckResult.failed(
            CHECK_POWERSHELL,
            f"The remote interpreter is PowerShell {version or edition}, not Windows PowerShell.",
            remediation=(
                "Under PowerShell 7 the IIS modules load through the WinPSCompatSession shim and "
                "return deserialized objects with a broken IIS: drive — no error, just quietly "
                "wrong site data. Point the SSH or WinRM subsystem at powershell.exe."
            ),
            evidence=evidence,
        )
    if major == 5 and minor == 1:
        return CheckResult.passed(CHECK_POWERSHELL, f"Windows PowerShell {version}.", evidence)
    if major is None:
        return CheckResult.warned(
            CHECK_POWERSHELL,
            "The remote PowerShell version could not be read.",
            remediation="Run $PSVersionTable on the server and confirm it reports 5.1.",
            evidence=evidence,
        )
    return CheckResult.warned(
        CHECK_POWERSHELL,
        f"Windows PowerShell {version}, not 5.1.",
        remediation=(
            "This tool is written against Windows PowerShell 5.1. Anything older predates the "
            "IISAdministration module the collector depends on."
        ),
        evidence=evidence,
    )


def _tar_result(facts: dict[str, str]) -> CheckResult:
    """
    Verdict on `tar.exe` being available for release extraction.

    TAGS: controllers, tar, safety-check, deployment
    """
    source = facts.get("tar", "").strip()
    if source:
        return CheckResult.passed(
            CHECK_TAR, f"tar.exe is available at {source}.", evidence_from({"Path": source})
        )
    return CheckResult.failed(
        CHECK_TAR,
        "tar.exe was not found on the server.",
        remediation=(
            "Releases are extracted with tar.exe, which ships with Windows Server 2019 and later. "
            "On an older server, install a bsdtar build and put it on the machine PATH."
        ),
    )


def _version_parts(version: str) -> tuple[int | None, int | None]:
    """
    Split a PowerShell version string into its major and minor numbers.

    TAGS: controllers, version, parsing, defensive
    """
    pieces = version.strip().split(".")
    try:
        major = int(pieces[0])
    except (IndexError, ValueError):
        return None, None
    try:
        minor = int(pieces[1])
    except (IndexError, ValueError):
        return major, None
    return major, minor


def capability_results(facts: dict[str, str]) -> tuple[CheckResult, ...]:
    """
    The three verdicts the capability script answers, in the order they are shown.

    TAGS: controllers, safety-check, aggregation
    """
    return (_elevation_result(facts), _powershell_result(facts), _tar_result(facts))


def undetermined_results(reason: str) -> tuple[CheckResult, ...]:
    """
    Stand-in verdicts for the case where the capability script could not be run at all.

    Warnings carrying the reason verbatim, rather than a raise. The connection itself has already
    been established at this point, and discarding that finding because a follow-up question went
    unanswered would tell the operator less than they already knew. The reason is displayed, so a
    gap on the far end is visible on screen rather than swallowed.

    TAGS: controllers, safety-check, error-handling, defensive
    """
    headline = reason.strip().splitlines()[0] if reason.strip() else "no reason was reported"
    evidence = (Evidence(label="Reason", detail=reason.strip() or headline),)
    return tuple(
        CheckResult.warned(
            name,
            f"Could not be determined: {headline}",
            remediation=(
                "The channel is open, so this is a question the far end did not answer rather "
                "than a connection problem. Run the capability probe by hand if it matters "
                "before deploying."
            ),
            evidence=evidence,
        )
        for name in CAPABILITY_CHECKS
    )


def _reachable_result(profile: ServerProfile, transport_name: str) -> CheckResult:
    """
    Verdict recording that something answered on the target's port.

    TAGS: controllers, connectivity, safety-check
    """
    return CheckResult.passed(
        CHECK_REACHABLE,
        f"{profile.display_name or profile.host} answered over {transport_name}.",
        evidence_from({"Host": profile.host, "Channel": transport_name}),
    )


def _unreachable_results(profile: ServerProfile, exc: TransportError) -> tuple[CheckResult, ...]:
    """
    Verdicts for a target that could not be reached on any candidate channel.

    Every attempt is carried as evidence, so the report reads "SSH refused on 22, WinRM timed out
    on 5986" rather than naming only whichever failure happened to be last.

    TAGS: controllers, connectivity, safety-check, error-handling
    """
    attempts = getattr(exc, "attempts", {}) or {}
    evidence = evidence_from({name: reason for name, reason in attempts.items()})
    reachable = CheckResult.failed(
        CHECK_REACHABLE,
        str(exc),
        remediation=(
            f"Confirm {profile.host} resolves, that the port is open through every firewall "
            "between here and it, and that the SSH or WinRM listener is running."
        ),
        evidence=evidence,
    )
    skipped = CheckResult.warned(
        CHECK_AUTHENTICATED,
        "Not attempted: nothing answered on any candidate channel.",
        remediation="Clear the reachability failure first.",
    )
    return (reachable, skipped, *undetermined_results("the channel never opened"))


def _rejected_results(
    profile: ServerProfile, exc: AuthenticationError
) -> tuple[CheckResult, ...]:
    """
    Verdicts for a target that answered and refused the credentials.

    Reachability passed here — the host answered, which is precisely what makes this different
    from an unreachable one — and the remedy is the credential rather than the network.

    TAGS: controllers, credentials, ssh, openssh, safety-check
    """
    remediation = (
        "Check the username and the stored password for this profile."
        if not profile.uses_key_authentication
        else _ACL_REMEDIATION
    )
    evidence = {"Host": profile.host, "Username": profile.username}
    if profile.ssh_key_path is not None:
        evidence["Key file"] = str(profile.ssh_key_path)
    return (
        CheckResult.passed(
            CHECK_REACHABLE, f"{profile.host} answered and then rejected the credentials."
        ),
        CheckResult.failed(
            CHECK_AUTHENTICATED,
            str(exc),
            remediation=remediation,
            evidence=evidence_from(evidence),
        ),
        *undetermined_results("the credentials were rejected"),
    )


# --------------------------------------------------------------------------------------
# The interactive console
# --------------------------------------------------------------------------------------


def console_command(profile: ServerProfile, windows_terminal: str = "") -> list[str]:
    """
    The argument list that opens a real interactive PowerShell session on the target.

    Two things here look like violations of rules stated elsewhere and are not.

    `ssh -t` allocates a PTY, which the transport layer bans outright. That ban exists because
    Windows OpenSSH plus paramiko reports exit status 0 for every command under a PTY, so a failed
    mutation reads as a success. Nothing reads an exit code here: this is a human at a prompt, and
    without a PTY they get no prompt at all.

    The WinRM form ends in `(Get-Credential)`, which prompts inside the new console. A password on
    a command line would be readable in the process table by every other tenant on the machine
    that launched it.

    TAGS: controllers, ssh, winrm, command-line, process, security
    """
    kind = profile.transport
    if kind is TransportKind.AUTO:
        kind = profile.candidate_transports[0]

    inner = _winrm_console(profile) if kind is TransportKind.WINRM else _ssh_console(profile)
    if not windows_terminal:
        return inner

    # `--` stops Windows Terminal from claiming the target's own switches: without it, `ssh -i`
    # is parsed as a wt option and the tab opens on an error message instead of a server.
    title = f"quayside - {profile.display_name or profile.host}"
    return [windows_terminal, "new-tab", "--title", title, "--", *inner]


def _ssh_console(profile: ServerProfile) -> list[str]:
    """
    The `ssh` invocation for an interactive PowerShell prompt on the target.

    TAGS: controllers, ssh, command-line, openssh
    """
    args = ["ssh"]
    if profile.ssh_key_path is not None:
        args += ["-i", str(profile.ssh_key_path)]
    if profile.ssh_port != DEFAULT_SSH_PORT:
        args += ["-p", str(profile.ssh_port)]
    args += ["-t", f"{profile.username}@{profile.host}", "powershell.exe", "-NoLogo"]
    return args


def _winrm_console(profile: ServerProfile) -> list[str]:
    """
    The local `Enter-PSSession` invocation for a WinRM target, over HTTPS.

    TAGS: controllers, winrm, command-line, powershell
    """
    from quayside.core.transport.detect import winrm_probe_port

    session = (
        f"Enter-PSSession -ComputerName '{profile.host}' -UseSSL "
        f"-Port {winrm_probe_port(profile)} -Credential (Get-Credential '{profile.username}')"
    )
    return ["powershell.exe", "-NoLogo", "-NoExit", "-Command", session]


def _spawn_console(command: Sequence[str]) -> Any:
    """
    Launch a console command in a window of its own.

    `CREATE_NEW_CONSOLE` is read off `subprocess` rather than named directly, because the constant
    does not exist on a non-Windows developer machine and importing this module must not depend on
    the platform.

    TAGS: controllers, process, windows, command-line
    """
    flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    return subprocess.Popen(list(command), creationflags=flags)


# --------------------------------------------------------------------------------------
# The controller
# --------------------------------------------------------------------------------------


class ConnectionController(QObject):
    """
    Owns the profile list, the credential store, and the one connection attempt in flight.

    Construct it with the session's `AppController`. The profile store and credential store are
    injectable so a widget test drives a temporary file and a fake backend, never the developer's
    own saved targets or their real Credential Manager.

    TAGS: controllers, gui, transport, credentials, server-profile
    LINKS:
    - src/quayside/ui/pages/connections_page.py — the only view bound to these signals
    """

    profiles_changed = Signal(object)
    probe_started = Signal(str)
    probe_finished = Signal(object)
    busy_changed = Signal(bool)
    credential_changed = Signal(str, bool)
    failed = Signal(str, object)

    def __init__(
        self,
        app: AppController,
        store: ProfileStore | None = None,
        credentials: CredentialStore | None = None,
        launcher: Callable[[Sequence[str]], Any] | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._app = app
        self._store = store if store is not None else ProfileStore()
        self._credentials = credentials if credentials is not None else CredentialStore()
        self._launcher = launcher if launcher is not None else _spawn_console
        self._profiles: tuple[ServerProfile, ...] = ()
        self._busy = False
        self._trust_on_first_use = False

    # ----------------------------------------------------------------------------------
    # Services and state
    # ----------------------------------------------------------------------------------

    @property
    def app(self) -> AppController:
        """
        The session services this controller submits work through.

        TAGS: controllers
        """
        return self._app

    @property
    def store(self) -> ProfileStore:
        """
        The profile file backing the saved-target list.

        TAGS: controllers, server-profile
        """
        return self._store

    @property
    def credentials(self) -> CredentialStore:
        """
        The credential store passwords are read from and written to.

        TAGS: controllers, credentials, keyring
        """
        return self._credentials

    @property
    def profiles(self) -> tuple[ServerProfile, ...]:
        """
        The saved targets as last loaded.

        TAGS: controllers, server-profile
        """
        return self._profiles

    @property
    def busy(self) -> bool:
        """
        True while a connection attempt is in flight.

        TAGS: controllers, execution
        """
        return self._busy

    @property
    def trust_on_first_use(self) -> bool:
        """
        Whether the next attempt may accept an unknown SSH host key.

        TAGS: controllers, ssh, security
        """
        return self._trust_on_first_use

    def set_trust_on_first_use(self, trust: bool) -> None:
        """
        Allow or refuse an unknown host key for the next attempt only.

        Per attempt, never persisted onto the profile. Stored, it would silently apply to every
        future connection — including the one where the host key changed because something else
        answered on that address.

        TAGS: controllers, ssh, security
        """
        self._trust_on_first_use = bool(trust)

    # ----------------------------------------------------------------------------------
    # Profiles
    # ----------------------------------------------------------------------------------

    def load_profiles(self) -> tuple[ServerProfile, ...]:
        """
        Read the saved targets from disk and publish them.

        A malformed file is reported through `failed` and leaves the list empty rather than
        propagating: the page still has to open, and the message says which entry to look at.

        TAGS: controllers, server-profile, configuration, error-handling
        """
        try:
            self._profiles = self._store.load()
        except ConfigurationError as exc:
            self._profiles = ()
            self._report(exc)
        self.profiles_changed.emit(self._profiles)
        return self._profiles

    def save_profile(self, profile: ServerProfile) -> tuple[ServerProfile, ...]:
        """
        Write one profile to the file and publish the updated list.

        TAGS: controllers, server-profile, configuration
        """
        self._profiles = self._store.upsert(profile)
        self.profiles_changed.emit(self._profiles)
        self._app.set_status(f"Saved the profile '{profile.display_name or profile.id}'.")
        return self._profiles

    def delete_profile(self, profile_id: str) -> tuple[ServerProfile, ...]:
        """
        Remove a saved target and publish what is left.

        The stored password is deliberately left in Credential Manager. Deleting a secret is not
        recoverable, and a profile removed by a mis-click should not take the credential with it;
        the page offers "Forget password" as its own action.

        TAGS: controllers, server-profile, credentials, configuration
        """
        self._profiles = self._store.delete(profile_id)
        self.profiles_changed.emit(self._profiles)
        return self._profiles

    def next_profile_id(self, display_name: str = "New server") -> str:
        """
        An id for a target that does not exist yet, which no saved target already uses.

        An id rather than a whole `ServerProfile`, because a half-filled profile is not a legal
        one: the model refuses an empty host, and rightly — a value object that can exist in an
        invalid state is one every consumer has to re-check. A draft is a form with an id
        reserved for it, and it becomes a profile at the moment it is saved.

        TAGS: controllers, server-profile, naming, factory
        """
        return unique_profile_id(display_name, (p.id for p in self._profiles))

    # ----------------------------------------------------------------------------------
    # Secrets
    # ----------------------------------------------------------------------------------

    def has_password(self, profile: ServerProfile) -> bool:
        """
        True when a secret is on file for this profile.

        TAGS: controllers, credentials, keyring
        """
        try:
            return self._credentials.has_password_for(profile)
        except ConfigurationError:
            raise
        except Exception as exc:
            self._report(exc)
            return False

    def store_password(self, profile: ServerProfile, secret: str) -> None:
        """
        Write a secret for this profile into Windows Credential Manager.

        Done on the calling thread rather than through a worker, deliberately. The write is local
        and takes milliseconds, and queueing it would keep the plaintext alive inside a runnable's
        argument tuple for as long as the pool took to get to it.

        TAGS: controllers, credentials, keyring, security, secrets
        """
        self._credentials.store_for(profile, secret)
        self.credential_changed.emit(profile.id, True)
        self._app.set_status(f"Stored a credential for '{profile.display_name or profile.id}'.")

    def forget_password(self, profile: ServerProfile) -> bool:
        """
        Remove this profile's stored secret, reporting whether there was one.

        TAGS: controllers, credentials, keyring
        """
        removed = self._credentials.forget_for(profile)
        self.credential_changed.emit(profile.id, False)
        return removed

    def transport_credentials(self, profile: ServerProfile) -> TransportCredentials | None:
        """
        Assemble the secrets one attempt needs, resolved from the credential store.

        A profile that names a key file gets its stored secret as the **key passphrase**; one that
        does not gets it as the password. A profile authenticates one way, needs one secret, and
        asking the operator to keep track of two entries per server invites the entry that is
        filled in but unused.

        A simulated session gets `None`: there is nothing to authenticate against, and assembling
        a credential anyway would import paramiko and pypsrp into every widget test and every
        screenshot for no purpose.

        TAGS: controllers, credentials, transport, ssh, keyring, scenario
        """
        if self._app.options.simulated:
            return None

        from quayside.core.transport.detect import TransportCredentials

        secret = self._credentials.password_for(profile)
        if profile.uses_key_authentication:
            return TransportCredentials(
                ssh_key_passphrase=secret, trust_on_first_use=self._trust_on_first_use
            )
        return TransportCredentials(password=secret, trust_on_first_use=self._trust_on_first_use)

    # ----------------------------------------------------------------------------------
    # Connecting
    # ----------------------------------------------------------------------------------

    def test_connection(self, profile: ServerProfile) -> WorkerSignals:
        """
        Open a channel to this target on a pool thread and report five verdicts about it.

        The credential is resolved here, on the calling thread, so a Credential Manager failure is
        reported as itself rather than surfacing later as a connection failure with a misleading
        cause.

        TAGS: controllers, transport, connectivity, execution, gui
        """
        credentials = self.transport_credentials(profile)
        self._set_busy(True)
        self.probe_started.emit(profile.id)
        self._app.set_status(f"Connecting to {profile.display_name or profile.host}...")

        signals = self._app.submit(self._probe, profile, credentials)
        signals.finished.connect(self._on_probe_finished)
        signals.failed.connect(self._on_probe_failed)
        signals.completed.connect(self._clear_busy)
        return signals

    def disconnect(self) -> None:
        """
        Close the session's channel, if there is one.

        TAGS: controllers, transport
        """
        self._app.close_transport()
        self._app.set_status("Disconnected.")

    def _probe(
        self,
        profile: ServerProfile,
        credentials: TransportCredentials | None,
        on_progress: Callable[[str], None] | None = None,
    ) -> ProbeReport:
        """
        Open the channel and interrogate it. Runs on a pool thread; touches no widget.

        Only the transport family is caught. A `ConfigurationError` — no host, no profile — is a
        mistake in the request rather than a finding about the server, and it belongs on the
        failure path where it will be reported as itself.

        TAGS: controllers, transport, connectivity, execution, error-handling
        """
        report = on_progress if on_progress is not None else _ignore_line
        report(f"Opening a channel to {profile.host}...")
        try:
            transport = self._app.open_transport(profile, credentials)
        except AuthenticationError as exc:
            report(f"{profile.host} rejected the credentials.")
            return ProbeReport(profile.id, "", _rejected_results(profile, exc))
        except TransportUnavailableError as exc:
            report(str(exc))
            return ProbeReport(profile.id, "", _unreachable_results(profile, exc))
        except TransportError as exc:
            report(str(exc))
            return ProbeReport(profile.id, "", _unreachable_results(profile, exc))

        results = [
            _reachable_result(profile, transport.name),
            CheckResult.passed(
                CHECK_AUTHENTICATED,
                f"Authenticated as {profile.username or 'the configured user'}.",
            ),
            *self._capabilities(transport, report),
        ]
        return ProbeReport(profile.id, transport.name, tuple(results))

    def _capabilities(
        self, transport: Transport, report: Callable[[str], None]
    ) -> tuple[CheckResult, ...]:
        """
        Ask the open channel the three capability questions, or say why it could not answer.

        The catch is broad on purpose and is the point of this method. Everything before it has
        already been established — the host answered, the credentials work — and a follow-up
        question that went unanswered must not delete those findings. The reason travels into the
        verdicts, so a gap on the far end is shown rather than swallowed.

        TAGS: controllers, safety-check, execution, error-handling, defensive
        """
        report("Checking elevation, PowerShell version and tar.exe...")
        try:
            result = transport.run_ps(PROBE_SCRIPT, timeout=PROBE_TIMEOUT_SECONDS)
        except Exception as exc:
            return undetermined_results(describe_failure(exc))
        if result.failed:
            return undetermined_results(result.stderr.strip() or f"exit code {result.exit_code}")
        return capability_results(parse_probe_output(result.stdout))

    # ----------------------------------------------------------------------------------
    # The interactive console
    # ----------------------------------------------------------------------------------

    def console_command(self, profile: ServerProfile) -> list[str]:
        """
        The command that would open an interactive console on this target.

        Exposed separately from `open_console` so a test can assert on the argument list without
        launching a window, and so the page can show it in a tooltip.

        TAGS: controllers, command-line, ssh, winrm
        """
        return console_command(profile, shutil.which("wt.exe") or "")

    def open_console(self, profile: ServerProfile) -> Any:
        """
        Launch a real PowerShell console against this target in a window of its own.

        Refused in simulated mode: the modelled estate has no address, and an `ssh` to the literal
        host `simulated` would hang until it timed out with a message about DNS.

        TAGS: controllers, process, ssh, winrm, windows
        """
        if self._app.options.simulated:
            raise ConfigurationError(
                "There is no console to open: this session is running against the modelled "
                "estate, which has no address. Start the application without --simulated."
            )
        if not profile.host.strip():
            raise ConfigurationError("This profile has no host to open a console against.")

        command = self.console_command(profile)
        self._app.set_status(f"Opening a console on {profile.host}...")
        return self._launcher(command)

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_probe_finished(self, report: object) -> None:
        """
        Publish a finished report and mirror its outcome into the session status.

        TAGS: controllers, connectivity, presentation
        """
        if not isinstance(report, ProbeReport):
            return
        self._app.set_status(report.summary)
        self.probe_finished.emit(report)

    def _on_probe_failed(self, message: str, exc: object) -> None:
        """
        Republish a probe that failed outright, so the page can stop waiting.

        TAGS: controllers, error-handling
        """
        self.failed.emit(message, exc)

    def _clear_busy(self) -> None:
        """
        Drop the busy flag when the worker reports completion, however it ended.

        TAGS: controllers, execution
        """
        self._set_busy(False)

    def _set_busy(self, busy: bool) -> None:
        """
        Update the busy flag and announce a change, so buttons enable and disable in one place.

        TAGS: controllers, execution, gui
        """
        if busy == self._busy:
            return
        self._busy = busy
        self.busy_changed.emit(busy)

    def _report(self, exc: BaseException) -> None:
        """
        Publish a failure this controller handled rather than propagated.

        TAGS: controllers, error-handling, reporting
        """
        message = describe_failure(exc)
        self._app.log.append(message)
        self._app.set_status(message)
        self.failed.emit(message, exc)


def _ignore_line(line: str) -> None:
    """
    Discard a progress line, for a probe called with no progress callback.

    TAGS: controllers, execution
    """
    del line

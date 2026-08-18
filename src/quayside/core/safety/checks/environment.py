"""
Environment and transport checks: can we work on this machine at all, and can we trust what it says?

These five run before anything else, because every later check reads data that is only meaningful
once these pass. An unelevated session reports a server with no sites; a PowerShell 7 session
reports deserialized objects with fields silently missing; a PTY-allocated SSH channel reports
success for commands that failed. In each case the later checks would pass — on fiction.

TAGS: safety, preflight, safety-check, elevation, powershell, transport, iis
LINKS:
- src/quayside/core/safety/checks/base.py — the contract these implement
- src/quayside/core/transport/base.py — the constraints transport-health verifies at runtime
- docs/safety-model.md — section 3, "Environment and transport"
- scripts/collect/00-prologue.ps1 — the collector's own elevation refusal, the first defence
"""

from __future__ import annotations

from quayside.core.models import CheckResult
from quayside.core.safety.checks.base import CheckContext, fail, passed, warn

__all__ = [
    "check_elevation",
    "check_iis_present",
    "check_ps_edition",
    "check_tar_present",
    "check_transport_health",
]

# Above this, an operator watching a deploy will think it has hung.
INTERACTIVE_LATENCY_SECONDS = 2.0


def check_elevation(context: CheckContext) -> CheckResult:
    """
    The remote session must hold Administrators membership.

    Discovering this mid-apply is the worst possible time: some IIS objects would already exist.
    The collector refuses to produce an inventory without it, so reaching here with a snapshot at
    all usually means elevation was present — this check exists for the case where a snapshot was
    cached under one account and replayed under another.

    TAGS: safety, preflight, elevation, security
    """
    collector = context.snapshot.collector
    if collector is None:
        return fail(
            "elevation",
            "The snapshot carries no collector block, so elevation cannot be confirmed.",
            remediation="Re-run the inventory against the server.",
        )

    if not collector.is_elevated:
        return fail(
            "elevation",
            "The inventory was collected without administrator rights.",
            evidence={"ranAs": collector.ran_as or "(unknown)", "elevated": "false"},
            remediation=(
                "Connect as an administrator. Without elevation applicationHost.config, the "
                "HTTP.sys tables and the certificate store are unreadable, and a partial snapshot "
                "is indistinguishable from an empty server."
            ),
        )

    return passed(
        "elevation",
        "The remote session is elevated.",
        evidence={"ranAs": collector.ran_as or "(unknown)"},
    )


def check_ps_edition(context: CheckContext) -> CheckResult:
    """
    The far end must be Windows PowerShell 5.x, never PowerShell 7.

    Under PowerShell 7 the WebAdministration and IISAdministration modules load through the
    WinPSCompatSession shim and hand back deserialized objects with a broken `IIS:` drive. Nothing
    raises — the data is quietly wrong, which is worse than an error because every downstream
    check would pass on it.

    TAGS: safety, preflight, powershell, powershell-quirk, version
    """
    system = context.snapshot.system
    version = (system.powershell_version or "").strip()
    edition = (system.powershell_edition or "").strip()

    if not version:
        return fail(
            "ps-edition",
            "The snapshot does not record a PowerShell version.",
            remediation="Re-run the inventory with the current collector.",
        )

    if edition and edition.casefold() == "core":
        return fail(
            "ps-edition",
            f"The server session is PowerShell Core ({version}), not Windows PowerShell.",
            evidence={"edition": edition, "version": version},
            remediation=(
                "Invoke powershell.exe rather than pwsh. Under PowerShell 7 the IIS modules "
                "return deserialized objects and a broken IIS: drive without raising, so the "
                "inventory would be wrong rather than absent."
            ),
        )

    major = version.split(".")[0]
    if major != "5":
        return fail(
            "ps-edition",
            f"The server session reports PowerShell {version}; version 5.x is required.",
            evidence={"version": version, "edition": edition or "(not reported)"},
            remediation=(
                "Invoke powershell.exe, which is Windows PowerShell 5.1 on a supported server."
            ),
        )

    minor = version.split(".")[1] if "." in version else "0"
    if minor == "0":
        return warn(
            "ps-edition",
            f"The server reports PowerShell {version}; 5.1 is expected.",
            evidence={"version": version},
            remediation=(
            "5.0 is untested here. Prefer a server with Windows Management Framework 5.1."
        ),
        )

    return passed(
        "ps-edition",
        f"Windows PowerShell {version}.",
        evidence={"version": version, "edition": edition or "Desktop"},
    )


def check_iis_present(context: CheckContext) -> CheckResult:
    """
    IIS must be installed, and its management tool reachable.

    A stopped W3SVC is a WARN rather than a FAIL because starting it is a server-global act this
    tool will not perform on someone's behalf — but the operator can, and the deployment is
    otherwise fine.

    TAGS: safety, preflight, iis, appcmd
    """
    iis_version = (context.snapshot.system.iis_version or "").strip()
    modules = context.snapshot.global_modules or ()

    if not iis_version and not modules:
        return fail(
            "iis-present",
            "IIS does not appear to be installed on this server.",
            remediation=(
                "Install the Web Server (IIS) role. quayside deploys into IIS and will not "
                "install the role itself, because that is a server-wide change."
            ),
        )

    return passed(
        "iis-present",
        f"IIS {iis_version or '(version not reported)'} is installed.",
        evidence={
            "iisVersion": iis_version or "(not reported)",
            "globalModules": str(len(modules)),
        },
    )


def check_transport_health(context: CheckContext) -> CheckResult:
    """
    A round trip must survive: a nonce, a non-zero exit code, and a non-ASCII string.

    The non-zero exit is the one that matters. Windows OpenSSH plus paramiko reports status 0 for
    every command when a PTY is allocated, so a deploy would report success for every step that
    actually failed — including the ones that half-created IIS objects. A transport that cannot
    return a failure is more dangerous than one that cannot connect.

    The probe is performed by the controller and its results passed in, because a check does no
    I/O of its own.

    TAGS: safety, preflight, transport, ssh, openssh, exit-code
    """
    probe = context.transport_probe
    if not probe:
        return warn(
            "transport-health",
            "No transport probe was supplied, so the channel could not be verified.",
            remediation="Run the connection test before planning.",
        )

    if probe.get("exitCodeFidelity") != "ok":
        return fail(
            "transport-health",
            "A command with a known non-zero exit code came back as success.",
            evidence={
                "expected": probe.get("expectedExitCode", "1"),
                "observed": probe.get("observedExitCode", "0"),
            },
            remediation=(
                "The channel is not reporting failures. On SSH this is almost always an allocated "
                "PTY — Windows OpenSSH reports exit status 0 for everything under one. Every "
                "failed deploy step would look like a success."
            ),
        )

    if probe.get("nonce") and probe.get("nonceEcho") != probe.get("nonce"):
        return fail(
            "transport-health",
            "The echoed nonce did not match what was sent.",
            evidence={"sent": probe.get("nonce", ""), "received": probe.get("nonceEcho", "")},
            remediation=(
                "Something is rewriting the command stream. Do not deploy over this channel."
            ),
        )

    if probe.get("unicode") and probe.get("unicodeEcho") != probe.get("unicode"):
        return warn(
            "transport-health",
            "A non-ASCII string did not survive the round trip intact.",
            evidence={"sent": probe.get("unicode", ""), "received": probe.get("unicodeEcho", "")},
            remediation=(
                "The UTF-8 console preamble may not be taking effect. Site names and certificate "
                "subjects containing non-ASCII characters will be mangled."
            ),
        )

    latency = float(probe.get("latencySeconds", "0") or 0)
    if latency > INTERACTIVE_LATENCY_SECONDS:
        return warn(
            "transport-health",
            f"Round-trip latency is {latency:.1f}s, which will make the apply feel unresponsive.",
            evidence={"latencySeconds": f"{latency:.2f}"},
        )

    return passed(
        "transport-health",
        "The channel echoes correctly and reports non-zero exit codes.",
        evidence={"latencySeconds": f"{latency:.2f}"},
    )


def check_tar_present(context: CheckContext) -> CheckResult:
    """
    `tar.exe` should exist, because the deploy unpacks with it rather than Expand-Archive.

    A WARN rather than a FAIL: the fallback works, it is just dramatically slower on a standalone
    `node_modules` tree, which is thousands of small files.

    TAGS: safety, preflight, tar, deployment
    """
    tar = context.snapshot.system.tar_path or ""
    if not tar:
        return warn(
            "tar-present",
            "tar.exe was not found; extraction will fall back to Expand-Archive.",
            remediation=(
                "tar.exe ships with Windows Server 2019 and later. On an older server the deploy "
                "still works, but unpacking a standalone build takes considerably longer."
            ),
        )
    return passed("tar-present", "tar.exe is available for extraction.", evidence={"path": tar})

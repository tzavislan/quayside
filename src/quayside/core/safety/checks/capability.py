"""
Platform capability checks: is the machinery this deployment depends on actually present?

Two checks, and both have the same shape — a missing prerequisite is a FAIL only because the
alternative is installing it silently. The HttpPlatformHandler MSI restarts IIS, and a Node
runtime is software appearing on somebody's server. Neither is unreasonable; both are things the
operator should have agreed to rather than discovered afterwards.

TAGS: safety, preflight, safety-check, httpplatform, node, iis, gate
LINKS:
- src/quayside/core/safety/checks/base.py — the contract these implement
- src/quayside/core/safety/gates.py — the gates that authorise the installs these can require
- docs/hosting-httpplatform.md — why the handler is the hosting model at all
- docs/safety-model.md — section 3, "Platform capability"
"""

from __future__ import annotations

from quayside.core.models import CheckResult, GateId
from quayside.core.safety.checks.base import CheckContext, fail, passed, warn

__all__ = [
    "MINIMUM_HANDLER_VERSION",
    "check_module_httpplatform",
    "check_node_runtime",
]

# 1.2 introduced <environmentVariables>. Below it, the port has to be smuggled through
# `arguments`, which works but makes the generated web.config materially harder to read.
MINIMUM_HANDLER_VERSION = (1, 2)

_HANDLER_MODULE = "httpplatformhandler"


def _version_tuple(text: str) -> tuple[int, ...]:
    """
    Parse a dotted version into comparable integers, ignoring any trailing noise.

    TAGS: version, parsing, defensive
    """
    parts: list[int] = []
    for chunk in (text or "").split("."):
        digits = "".join(character for character in chunk if character.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def _installed_version(installation: object) -> str:
    """
    The version out of one entry of `NodeRuntimeInfo.installations`.

    Entries are `(path, version)` pairs rather than objects. Reading `.version` off one silently
    yields nothing, which made every major-version comparison fail to match — so a correctly
    provisioned server was reported as having no usable runtime.

    TAGS: node, version, parsing, defensive
    """
    if isinstance(installation, (tuple, list)) and len(installation) >= 2:
        return str(installation[1] or "")
    return str(getattr(installation, "version", "") or "")


def check_module_httpplatform(context: CheckContext) -> CheckResult:
    """
    The HttpPlatformHandler global module must be installed, and ideally be 1.2 or later.

    Absent is a FAIL unless the maintenance-window gate was granted, because installing it
    restarts IIS — every site on the machine drops its connections. That is a fine thing to do
    at 6am by arrangement and a terrible thing to do because a tool decided to.

    The version comes from the module DLL's own version resource, which the collector reads from
    the image path recorded in `applicationHost.config`; the configuration itself carries no
    version. When the image could not be read the field is empty, and an empty version skips the
    comparison entirely rather than being read as a low number — "could not tell" must not
    produce the same verdict as "old".

    TAGS: safety, preflight, httpplatform, iis, gate, maintenance-window, version
    """
    modules = context.snapshot.global_modules or ()
    match = next(
        (module for module in modules if _HANDLER_MODULE in (module.name or "").casefold()),
        None,
    )

    if match is None:
        if GateId.MAINTENANCE_WINDOW_MODULE_INSTALL.value in context.confirmed_gates:
            return passed(
                "module-httpplatform",
                "HttpPlatformHandler is absent; the plan will install it under the confirmed "
                "maintenance-window gate.",
                evidence={"gate": GateId.MAINTENANCE_WINDOW_MODULE_INSTALL.value},
            )
        return fail(
            "module-httpplatform",
            "The HttpPlatformHandler IIS module is not installed.",
            evidence={"globalModules": str(len(modules))},
            remediation=(
                "Installing it restarts IIS, dropping connections for every site on this "
                "machine, so quayside will not do it silently. Confirm the maintenance-window "
                "gate to include the install in the plan."
            ),
        )

    reported = (match.version or "").strip()
    version = _version_tuple(reported)
    if version and version < MINIMUM_HANDLER_VERSION:
        return warn(
            "module-httpplatform",
            f"HttpPlatformHandler {reported} predates 1.2.",
            evidence={"version": reported, "image": match.image or "(path not reported)"},
            remediation=(
                "Versions below 1.2 lack <environmentVariables>, so the port has to be passed "
                "through `arguments` instead. It works; the generated web.config is just harder "
                "to read."
            ),
        )

    return passed(
        "module-httpplatform",
        f"HttpPlatformHandler {reported} is installed." if reported else (
            "HttpPlatformHandler is installed; its version could not be read from the image."
        ),
        evidence={
            "image": match.image or "(path not reported)",
            "version": reported or "(not determined)",
        },
    )


def check_node_runtime(context: CheckContext) -> CheckResult:
    """
    A tool-owned Node runtime must exist at a pinned absolute path.

    The requested major version has to match: Next.js standalone output is built against one
    major and will fail at startup on another, which produces a site that deploys cleanly and
    then does not serve.

    A system-wide or nvm-managed Node on PATH is a WARN, not a FAIL. It cannot shadow a pinned
    absolute path — but its presence means somebody may later run `nvm use` and wonder why
    nothing changed, so it is worth naming.

    TAGS: safety, preflight, node, nvm, version, gate
    """
    runtime = context.snapshot.node_runtime
    wanted = (context.spec.node_version or "").strip()
    owned = list(getattr(runtime, "installations", ()) or []) if runtime else []

    if not owned:
        if GateId.NODE_RUNTIME_INSTALL.value in context.confirmed_gates:
            return passed(
                "node-runtime",
                "No tool-owned Node runtime is present; the plan will install one under the "
                "confirmed gate.",
                evidence={"requested": wanted or "(unspecified)"},
            )
        return fail(
            "node-runtime",
            "No tool-owned Node.js runtime was found on the server.",
            evidence={
                "requested": wanted or "(unspecified)",
                "onPath": getattr(runtime, "node_path", "") or "(none)",
            },
            remediation=(
                "quayside pins an absolute interpreter path rather than relying on PATH, so it "
                "needs its own runtime. Confirm the node-runtime gate to include the install."
            ),
        )

    if wanted:
        wanted_major = _version_tuple(wanted)[:1]
        # installations is a tuple of (path, version) pairs, not objects with attributes.
        matching = [
            installation
            for installation in owned
            if _version_tuple(_installed_version(installation))[:1] == wanted_major
        ]
        if not matching:
            available = ", ".join(_installed_version(item) or "?" for item in owned)
            return fail(
                "node-runtime",
                f"No tool-owned Node runtime matches the requested major version {wanted}.",
                evidence={"requested": wanted, "available": available or "(none)"},
                remediation=(
                    "Next.js standalone output is built against one major version and fails at "
                    "startup on another, so the site would deploy cleanly and then not serve."
                ),
            )

    if getattr(runtime, "nvm_present", False) or (getattr(runtime, "node_path", "") or ""):
        return warn(
            "node-runtime",
            "A system-wide or nvm-managed Node is also present on this server.",
            evidence={
                "onPath": getattr(runtime, "node_path", "") or "(none)",
                "nvm": "present" if getattr(runtime, "nvm_present", False) else "absent",
            },
            remediation=(
                "It cannot shadow the pinned absolute path this deployment uses, so nothing is "
                "wrong. Worth knowing because `nvm use` will appear to have no effect on this "
                "site — which is the intended behaviour."
            ),
        )

    return passed(
        "node-runtime",
        f"A tool-owned Node runtime is available ({len(owned)} installation(s)).",
    )

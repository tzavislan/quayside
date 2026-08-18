"""
The site's own `web.config`: one wildcard handler, one supervised Node process, one log file.

This is the entire hosting configuration for a deployed site, and it lives in the site's own
`web.config` rather than anywhere server-wide. That is the whole argument for HttpPlatformHandler
over ARR: nothing rendered here can change how another site on this machine behaves.

Three values in it are not negotiable.

`processPath` is the **absolute** path of a tool-owned interpreter. A bare `node.exe` resolves
through the service account's `PATH`, so the site's runtime would change silently whenever
anything else on the machine touched `PATH` — months later, attributed to the wrong change. This
module refuses to render one, and `core/safety/banned.py` refuses to send one.

`arguments` is `.\\server.js`. A Next.js standalone build starts through its own generated server;
`next start` expects the full development dependency tree, ignores the standalone layout, and
fails on a deployed release. The path is relative because HttpPlatformHandler starts the child
with the site's physical path as its working directory, and the site points at the `current`
junction — so the running process is always the release that junction resolves to. Which release
that is at render time is recorded in the leading comment, because the file travels inside the
release directory it was rendered for.

`PORT` carries `%HTTP_PLATFORM_PORT%`, the loopback port the handler picks fresh at every process
start, and `HOSTNAME` pins the listener to `127.0.0.1` so nothing but IIS can reach the Node
process. Neither is a value an operator supplies; asking for either is refused rather than merged.

Every interpolated value is escaped, because a site name containing an ampersand is a legitimate
name and a malformed `web.config` is a 500.19 on a live site.

TAGS: web-config, httpplatform, handler, xml, nextjs, environment, build-time, node, escaping
LINKS:
- docs/hosting-httpplatform.md — section 3, the annotated shape this renders, attribute by attribute
- src/quayside/core/planner/steps/iis.py — WriteWebConfigStep, which uploads what this returns
- src/quayside/core/planner/builder.py — the caller that pairs this with a resolved interpreter
- src/quayside/core/models/deployment.py — EnvVar.is_build_time, the NEXT_PUBLIC_ split
- src/quayside/core/safety/banned.py — the bare-interpreter rule this module refuses to produce
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PureWindowsPath

from quayside.core.errors import ConfigurationError
from quayside.core.models import STANDALONE_ENTRY_POINT, DeploymentSpec, EnvVar

__all__ = [
    "DEFAULT_OPTIONS",
    "HANDLER_NAME",
    "LOOPBACK_HOSTNAME",
    "NODE_ENVIRONMENT",
    "PORT_VARIABLE",
    "RESERVED_VARIABLES",
    "SERVER_ARGUMENTS",
    "STDOUT_LOG_LEAF",
    "WebConfigOptions",
    "escape_xml",
    "interpreter_path",
    "render_web_config",
    "stdout_log_path",
]

# The module name exactly as IIS registers it; both the handler entry and its `modules` attribute
# have to match it, and a mismatch is a 500.19 rather than a warning.
HANDLER_NAME = "httpPlatformHandler"

# Relative to the working directory HttpPlatformHandler gives the child process, which is the
# site's physical path — the `current` junction, resolving to one release.
SERVER_ARGUMENTS = f".\\{STANDALONE_ENTRY_POINT}"

# The handler substitutes this token at process start with the loopback port it just reserved.
PORT_VARIABLE = "%HTTP_PLATFORM_PORT%"
LOOPBACK_HOSTNAME = "127.0.0.1"
NODE_ENVIRONMENT = "production"

# The handler appends to this file forever and never rotates it, which is why every deployment
# prunes the log directory. An unrotated log on a busy site eventually fills the volume and takes
# every other site on the machine down with it.
STDOUT_LOG_LEAF = "stdout"

# Variables this module owns. An operator-supplied PORT would fight the handler for the loopback
# port, a supplied HOSTNAME would expose the Node process to the network directly, and a supplied
# NODE_ENV would run a production build in development mode. All three are refused rather than
# quietly overridden, because a value that was accepted and ignored is worse than one rejected.
RESERVED_VARIABLES: tuple[str, ...] = ("PORT", "HOSTNAME", "NODE_ENV")

_DRIVE_OR_UNC = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/])")
_INDENT = "  "


@dataclass(frozen=True)
class WebConfigOptions:
    """
    The handler timings a deployment may reasonably vary, and their defaults.

    Every default here is a value that costs an afternoon when it is wrong. Ten seconds is
    HttpPlatformHandler's own startup limit and a cold Next.js start on a modest VPS exceeds it,
    which surfaces as an unexplained 502.3 rather than as a timeout. More than one process per
    application gives two Node instances one injected port to fight over.

    TAGS: httpplatform, web-config, timeout, value-object, defaults
    """

    startup_time_limit_s: int = 120
    startup_retry_count: int = 3
    request_timeout: str = "00:04:00"
    processes_per_application: int = 1

    def __post_init__(self) -> None:
        if self.startup_time_limit_s < 1:
            raise ConfigurationError("startupTimeLimit must be at least one second")
        if self.startup_retry_count < 0:
            raise ConfigurationError("startupRetryCount cannot be negative")
        if self.processes_per_application != 1:
            raise ConfigurationError(
                "processesPerApplication must be 1. The Next.js standalone server is a single "
                "process by design, and a second instance would contend for the one loopback "
                "port HttpPlatformHandler injects."
            )


DEFAULT_OPTIONS = WebConfigOptions()


def escape_xml(value: str) -> str:
    """
    Escape a value so it is safe in both an XML attribute and element text.

    All five predefined entities are replaced, including both quote characters. Attributes here
    are always double-quoted, but a renderer that escaped only what its own quoting needed would
    break the first time somebody changed the quoting.

    TAGS: xml, escaping, sanitization, web-config
    """
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def interpreter_path(node_path: str) -> str:
    """
    Return `node_path` as an absolute Windows interpreter path, or refuse it.

    The refusal is the point. A bare `node.exe`, or any path resolved through the working
    directory, hands the site's runtime version to whatever else last edited `PATH` — and the
    resulting failure appears long afterwards, on a deployment that changed nothing.

    TAGS: node, runtime, path, validation, httpplatform, security
    """
    text = str(node_path).strip().strip('"')
    if not text:
        raise ConfigurationError(
            "web.config needs an absolute path to the Node interpreter this site runs on, and "
            "none was supplied."
        )
    if not _DRIVE_OR_UNC.match(text):
        raise ConfigurationError(
            f"{text!r} is not an absolute interpreter path. processPath must name a drive-letter "
            "or UNC path to a tool-owned node.exe: a relative or bare name resolves through PATH, "
            "so the site's runtime would change whenever anything else on the machine does."
        )
    rendered = str(PureWindowsPath(text))
    if not rendered.lower().endswith(".exe"):
        raise ConfigurationError(
            f"{rendered!r} does not name an executable. processPath must point at node.exe "
            "itself, not at the directory containing it."
        )
    return rendered


def stdout_log_path(spec: DeploymentSpec) -> str:
    """
    Where the handler writes this site's stdout log: outside every release directory.

    Deliberately in `logs\\` beside the releases rather than inside one. A log written into a
    release disappears at the next cutover and again at every rollback, which is exactly when
    somebody needs to read it.

    TAGS: httpplatform, stdout, path, retention, web-config
    """
    return str(PureWindowsPath(spec.deploy_root) / "logs" / STDOUT_LOG_LEAF)


def _reserved_conflicts(spec: DeploymentSpec) -> tuple[str, ...]:
    """
    The variables in a request that this module already owns.

    TAGS: environment, validation, httpplatform
    """
    reserved = {name.upper() for name in RESERVED_VARIABLES}
    return tuple(var.name for var in spec.environment if var.name.upper() in reserved)


def _runtime_variables(spec: DeploymentSpec) -> tuple[tuple[str, str], ...]:
    """
    The environment the Node process starts with: the three pinned values, then the request's.

    The request's runtime variables are sorted by name so that two specs carrying the same
    environment in a different order render the same file and hash alike.

    TAGS: environment, runtime, httpplatform, normalization
    """
    conflicts = _reserved_conflicts(spec)
    if conflicts:
        raise ConfigurationError(
            f"{', '.join(sorted(conflicts))} cannot be set on this deployment. PORT is the "
            "loopback port HttpPlatformHandler picks at every process start, HOSTNAME pins the "
            f"listener to {LOOPBACK_HOSTNAME} so nothing but IIS can reach it, and NODE_ENV is "
            f"{NODE_ENVIRONMENT} because a standalone build is a production build. Remove them "
            "from the environment rather than setting them to the same values."
        )
    pinned = (
        ("PORT", PORT_VARIABLE),
        ("HOSTNAME", LOOPBACK_HOSTNAME),
        ("NODE_ENV", NODE_ENVIRONMENT),
    )
    supplied = tuple(
        (var.name, var.value)
        for var in sorted(spec.runtime_environment, key=lambda item: item.name)
    )
    return pinned + supplied


def _comment_safe(text: str) -> str:
    """
    Make a value legal inside an XML comment.

    A comment may not contain `--` and may not end with `-`; both are hard parse errors rather
    than warnings, so a value carrying either would produce a `web.config` IIS refuses to load.
    Newlines are folded because a comment entry is one line per variable.

    TAGS: xml, escaping, sanitization, web-config
    """
    cleaned = " ".join(str(text).split())
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "- -")
    return f"{cleaned} " if cleaned.endswith("-") else cleaned


def _tag(
    name: str,
    attributes: Sequence[tuple[str, str]],
    *,
    indent: str,
    self_closing: bool,
    wrap: bool = False,
) -> list[str]:
    """
    Render one element, either on a single line or one attribute per line.

    The two elements that carry the whole hosting decision — the handler mapping and
    `httpPlatform` — are wrapped, for the person who opens this file on the server at midnight: a
    single 400-character line hides the one attribute that is wrong. Everything else is short
    enough to read across.

    TAGS: xml, presentation, web-config
    """
    tail = " />" if self_closing else ">"
    if not attributes:
        return [f"{indent}<{name}{tail}"]

    rendered = [f'{key}="{escape_xml(value)}"' for key, value in attributes]
    if not wrap:
        return [f"{indent}<{name} {' '.join(rendered)}{tail}"]

    padding = " " * (len(indent) + len(name) + 2)
    lines: list[str] = []
    for index, item in enumerate(rendered):
        prefix = f"{indent}<{name} " if index == 0 else padding
        suffix = tail if index == len(rendered) - 1 else ""
        lines.append(f"{prefix}{item}{suffix}")
    return lines


def _provenance(spec: DeploymentSpec, release_id: str, tool_version: str) -> list[str]:
    """
    The leading comment: which site, which release, and which build of the tool wrote this.

    XML comments cannot sit between attributes, so everything a reader needs in order to place
    this file is collected here instead. The release id matters most — the file travels inside
    the release directory, so an operator comparing two of them is comparing two deployments.

    TAGS: web-config, provenance, release-id, documentation
    """
    lines = [
        "<!--",
        f"{_INDENT}Generated by quayside for site '{_comment_safe(spec.site_name)}'.",
        f"{_INDENT}release: {_comment_safe(release_id)}",
    ]
    if tool_version.strip():
        lines.append(f"{_INDENT}tool version: {_comment_safe(tool_version)}")
    lines += [
        f"{_INDENT}This file belongs to one release and is rewritten in full on every deploy, so",
        f"{_INDENT}the release serving traffic keeps the configuration it was deployed with and a",
        f"{_INDENT}hand edit here is lost at the next cutover.",
        "-->",
    ]
    return lines


def _build_time_notice(spec: DeploymentSpec, indent: str) -> list[str]:
    """
    Record the NEXT_PUBLIC_ variables as a comment, never as an environment variable.

    Next.js inlines them into the JavaScript during `next build`. Emitting one as an
    `<environmentVariable>` would look like a knob an operator could turn, and turning it would
    do precisely nothing — the old value is already compiled into the bundle that ships to the
    browser. A comment states what the release was built with and says plainly that a rebuild is
    the only thing that changes it.

    TAGS: build-time, environment, nextjs, web-config, presentation
    """
    build_time: tuple[EnvVar, ...] = tuple(
        sorted(spec.build_time_environment, key=lambda item: item.name)
    )
    if not build_time:
        return []
    lines = [
        f"{indent}<!-- Build-time variables, baked into the bundle by `next build` and listed",
        f"{indent}     here for the record. Editing one in this file changes nothing: the value",
        f"{indent}     below is already compiled into the JavaScript this release serves, and",
        f"{indent}     only a rebuild and redeploy can change it.",
    ]
    lines += [
        f"{indent}       {_comment_safe(var.name)} = {_comment_safe(var.value)}"
        for var in build_time
    ]
    lines[-1] = f"{lines[-1]} -->"
    return lines


def render_web_config(
    spec: DeploymentSpec,
    *,
    node_path: str,
    release_id: str,
    log_path: str = "",
    tool_version: str = "",
    options: WebConfigOptions = DEFAULT_OPTIONS,
) -> str:
    """
    Render the complete `web.config` for one release of one site.

    Pure text in, pure text out: no file is written and no server is consulted, so the result can
    be diffed against what is deployed, shown in an approval screen, and hashed into a plan.

    `log_path` defaults to `logs\\stdout` under the deploy root, outside every release directory.
    `node_path` must be absolute and is refused otherwise, which is the one input this function
    validates rather than escapes.

    TAGS: web-config, httpplatform, handler, xml, nextjs, environment, node
    LINKS:
    - docs/hosting-httpplatform.md — section 3, the annotated version of what this emits
    """
    interpreter = interpreter_path(node_path)
    log_file = log_path.strip() or stdout_log_path(spec)
    variables = _runtime_variables(spec)

    inner = _INDENT * 2
    handler_indent = _INDENT * 3
    platform_children = _INDENT * 3
    variable_indent = _INDENT * 4

    lines = ['<?xml version="1.0" encoding="utf-8"?>']
    lines += _provenance(spec, release_id, tool_version)
    lines += ["<configuration>", f"{_INDENT}<system.webServer>", ""]

    # One wildcard handler: pages, API routes and the /_next/static assets all go to Node,
    # because the standalone server serves its own statics. A site-level handler takes
    # precedence over the inherited ones, so no <remove> is needed, and this file is rewritten
    # whole on every deploy, so entries cannot accumulate.
    lines.append(f"{inner}<handlers>")
    lines += _tag(
        "add",
        (
            ("name", HANDLER_NAME),
            ("path", "*"),
            ("verb", "*"),
            ("modules", HANDLER_NAME),
            ("resourceType", "Unspecified"),
            ("requireAccess", "Script"),
        ),
        indent=handler_indent,
        self_closing=True,
        wrap=True,
    )
    lines += [f"{inner}</handlers>", ""]

    lines += _tag(
        "httpPlatform",
        (
            ("processPath", interpreter),
            ("arguments", SERVER_ARGUMENTS),
            ("stdoutLogEnabled", "true"),
            ("stdoutLogFile", log_file),
            ("startupTimeLimit", str(options.startup_time_limit_s)),
            ("startupRetryCount", str(options.startup_retry_count)),
            ("requestTimeout", options.request_timeout),
            ("processesPerApplication", str(options.processes_per_application)),
            ("forwardWindowsAuthToken", "false"),
        ),
        indent=inner,
        self_closing=False,
        wrap=True,
    )
    lines.append(f"{platform_children}<environmentVariables>")
    for name, value in variables:
        lines += _tag(
            "environmentVariable",
            (("name", name), ("value", value)),
            indent=variable_indent,
            self_closing=True,
        )
    lines.append(f"{platform_children}</environmentVariables>")
    notice = _build_time_notice(spec, platform_children)
    if notice:
        lines += ["", *notice]
    lines += [f"{inner}</httpPlatform>", ""]

    # Without PassThrough, IIS discards the body of any 4xx or 5xx Node returns and substitutes
    # its own page, so a custom Next.js 404 silently stops appearing in production.
    lines += _tag(
        "httpErrors",
        (("existingResponse", "PassThrough"),),
        indent=inner,
        self_closing=True,
    )

    # HttpPlatformHandler does not relay WebSocket upgrades. Leaving the IIS WebSocket module
    # enabled produces a connection that half-works; refusing the upgrade outright fails
    # immediately and legibly instead.
    lines += _tag(
        "webSocket",
        (("enabled", "false"),),
        indent=inner,
        self_closing=True,
    )

    lines += ["", f"{_INDENT}</system.webServer>", "</configuration>", ""]
    return "\n".join(lines)

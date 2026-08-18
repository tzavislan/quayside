"""
The parsed form of the read-only inventory the PowerShell collector returns from a server.

Everything here is observed state, never a request: it is what IIS, HTTP.sys, the certificate
store, and the running processes actually said at one moment in time. The planner diffs a
DeploymentSpec against an InventorySnapshot, and every safety check reads from this module, so
the shapes below are deliberately close to the raw JSON while still hiding its quirks behind
properties.

Two details drive most of the design. First, a stopped site still owns its bindings, so port
conflicts must be judged from `state` and not from "is it running". Second, a port can be
claimed by four different mechanisms; `PortSource` is carried all the way to the UI so an
abandoned URL ACL reads differently from a socket something is listening on right now.

TAGS: inventory, snapshot, iis, port-conflict, ssl, value-object
LINKS:
- src/quayside/core/models/server.py — the profile whose id keys a snapshot
- src/quayside/core/models/checks.py — preflight checks consume these objects as evidence
- src/quayside/core/models/deployment.py — DeploymentSpec is diffed against a snapshot
- CODING_RULES.md — rule 7: the collector that produces this data may only read
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum, IntEnum

# IIS treats these as "every address"; a binding on any of them collides with a binding on a
# specific IP for the same port.
WILDCARD_IPS = ("*", "0.0.0.0", "::", "")

_NO_MANAGED_CODE_VALUES = ("", "no managed code", "none")


def normalize_windows_path(path: str) -> str:
    """
    Fold a Windows path into a comparable form: forward slashes flipped, case dropped, no
    trailing separator.

    Path comparison drives the overlap check, and IIS hands back the same directory spelled
    several ways (`C:\\inetpub\\wwwroot\\`, `c:/inetpub/wwwroot`). Comparing raw strings would
    miss a real collision between two sites pointed at one folder.

    TAGS: path-overlap, normalization, iis
    """
    folded = path.strip().replace("/", "\\").rstrip("\\").lower()
    while "\\\\" in folded[2:]:
        folded = folded[:2] + folded[2:].replace("\\\\", "\\")
    return folded


def is_path_within(candidate: str, parent: str) -> bool:
    """
    True when `candidate` is `parent` or lives underneath it.

    Used by the path-overlap check, which must flag a new deploy root nested inside an existing
    site's physical path as well as an exact duplicate.

    TAGS: path-overlap, safety-check
    """
    left = normalize_windows_path(candidate)
    right = normalize_windows_path(parent)
    if not left or not right:
        return False
    return left == right or left.startswith(right + "\\")


def _as_utc(moment: datetime) -> datetime:
    """
    Treat a naive timestamp as UTC so comparisons never raise.

    The collector emits ISO-8601 with an offset, but hand-built fixtures and older snapshots
    carry naive values; certificate expiry must not blow up on those.

    TAGS: normalization, expiry
    """
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


class HostingPattern(Enum):
    """
    How a site currently hands requests to an application.

    The pattern decides whether the tool can adopt a site at all: an ASP.NET Core site is
    someone else's app, while an existing HttpPlatformHandler site may be a previous release
    of ours.

    TAGS: hosting-pattern, iis, httpplatform, iisnode, enum
    """

    ASPNETCORE = "aspnetcore"
    HTTPPLATFORM = "httpplatform"
    IISNODE = "iisnode"
    ARR_PROXY = "arr_proxy"
    STATIC_MANAGED = "static_managed"
    UNKNOWN = "unknown"

    @property
    def hosts_node(self) -> bool:
        """
        True when the pattern already runs a Node process behind IIS.

        TAGS: hosting-pattern, node
        """
        return self in (
            HostingPattern.HTTPPLATFORM,
            HostingPattern.IISNODE,
            HostingPattern.ARR_PROXY,
        )


class SslFlags(IntEnum):
    """
    The `sslFlags` value on an HTTPS binding, as IIS stores it.

    The numbers are a bit field, but IIS only ever writes these four combinations, so they are
    spelled out rather than derived. Port 443 bindings must be SNI (or central-store) — see the
    safety rules.

    TAGS: ssl, sni, central-certificate-store, binding, enum
    """

    IP_BASED = 0
    SNI = 1
    CENTRAL_CERT_STORE = 2
    SNI_AND_CCS = 3

    @property
    def uses_sni(self) -> bool:
        """
        True when the binding is hostname-scoped rather than owning the whole IP:port.

        TAGS: ssl, sni, binding
        """
        return bool(self.value & SslFlags.SNI.value)

    @property
    def uses_central_certificate_store(self) -> bool:
        """
        True when the certificate is resolved from the Central Certificate Store by hostname.

        TAGS: ssl, central-certificate-store, binding
        """
        return bool(self.value & SslFlags.CENTRAL_CERT_STORE.value)


class PortSource(Enum):
    """
    Where the evidence for a port claim came from.

    The four sources answer different questions, and the difference has to survive into the UI:
    a URL ACL is a permission entry that outlives the app that created it, so it can be stale,
    while a TCP listener is a socket that is bound right now and will refuse a second binder.

    TAGS: port-conflict, http-sys, union, stale-reservation, enum
    """

    IIS_BINDING = "iis_binding"
    HTTP_SYS_URL_GROUP = "http_sys_url_group"
    URL_ACL = "url_acl"
    TCP_LISTENER = "tcp_listener"

    @property
    def label(self) -> str:
        """
        Human-readable source name for the conflict table.

        TAGS: port-conflict, presentation
        """
        return {
            PortSource.IIS_BINDING: "IIS binding",
            PortSource.HTTP_SYS_URL_GROUP: "HTTP.sys URL group",
            PortSource.URL_ACL: "HTTP.sys URL ACL",
            PortSource.TCP_LISTENER: "TCP listener",
        }[self]

    @property
    def evidences_live_use(self) -> bool:
        """
        True when the source proves something is using the port at this instant.

        A URL group belongs to a running process and a TCP listener is an open socket; an IIS
        binding is only configuration, and an ACL is only permission.

        TAGS: port-conflict, http-sys
        """
        return self in (PortSource.HTTP_SYS_URL_GROUP, PortSource.TCP_LISTENER)

    @property
    def is_permission_only(self) -> bool:
        """
        True when the source grants the right to use a port without using it.

        TAGS: port-conflict, stale-reservation
        """
        return self is PortSource.URL_ACL


class RunState(Enum):
    """
    Start/stop state shared by IIS sites, application pools, and Windows services.

    A stopped site keeps its bindings and a stopped pool keeps its configuration, so nothing
    here may be read as "this resource is free".

    TAGS: run-state, iis, stopped-site, enum
    """

    STARTED = "started"
    STOPPED = "stopped"
    STARTING = "starting"
    STOPPING = "stopping"
    UNKNOWN = "unknown"

    @property
    def is_running(self) -> bool:
        """
        True only for a fully started resource.

        TAGS: run-state, iis
        """
        return self is RunState.STARTED


class ManagedPipelineMode(Enum):
    """
    Application pool pipeline mode as IIS reports it.

    TAGS: app-pool, pipeline-mode, iis, enum
    """

    INTEGRATED = "integrated"
    CLASSIC = "classic"
    UNKNOWN = "unknown"


class ServiceManager(Enum):
    """
    Which supervisor owns a Node Windows service, inferred from its binary path.

    Restarting a service means talking to whatever wraps it, and NSSM, WinSW, and a bare
    `sc.exe` service each behave differently on stop.

    TAGS: node, service, enum
    """

    NSSM = "nssm"
    WINSW = "winsw"
    PM2 = "pm2"
    SC = "sc"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Binding:
    """
    One IIS binding, already split out of the `ip:port:hostheader` string.

    TAGS: binding, iis, ssl, port-conflict, value-object
    """

    protocol: str
    ip: str
    port: int
    host_header: str = ""
    ssl_flags: SslFlags = SslFlags.IP_BASED
    certificate_thumbprint: str = ""
    raw: str = ""

    @property
    def is_https(self) -> bool:
        """
        True for an HTTPS binding.

        TAGS: binding, ssl
        """
        return self.protocol.lower() == "https"

    @property
    def is_sni_secured(self) -> bool:
        """
        True when this is an HTTPS binding scoped to a hostname rather than to the whole IP.

        Creating a non-SNI binding on port 443 steals the catch-all certificate from every
        other HTTPS site on the box, so the planner refuses to produce one.

        TAGS: binding, sni, safety-rule
        """
        return self.is_https and self.ssl_flags.uses_sni

    @property
    def is_wildcard_ip(self) -> bool:
        """
        True when the binding answers on every address.

        TAGS: binding, port-conflict
        """
        return self.ip.strip() in WILDCARD_IPS

    @property
    def binding_information(self) -> str:
        """
        The binding rebuilt in IIS's own `ip:port:hostheader` form.

        TAGS: binding, iis, presentation
        """
        ip = self.ip.strip() or "*"
        return f"{ip}:{self.port}:{self.host_header}"

    def conflicts_with(self, other: Binding) -> bool:
        """
        True when IIS would refuse to hold both bindings at once.

        Two bindings collide when they share a port, their addresses overlap (a wildcard
        overlaps everything), and their host headers are equal — differing host headers are
        exactly how several sites share port 80.

        TAGS: binding, port-conflict, iis, safety-check
        """
        if self.port != other.port:
            return False
        if self.host_header.lower() != other.host_header.lower():
            return False
        if self.is_wildcard_ip or other.is_wildcard_ip:
            return True
        return self.ip.strip().lower() == other.ip.strip().lower()


@dataclass(frozen=True, slots=True)
class VirtualDirectory:
    """
    A virtual directory inside an application, mapping a URL segment to a folder.

    TAGS: virtual-directory, iis, path-overlap, value-object
    """

    path: str
    physical_path: str
    logon_method: str = ""
    username: str = ""

    @property
    def is_root(self) -> bool:
        """
        True for the implicit `/` virtual directory that every application has.

        TAGS: virtual-directory, iis
        """
        return self.path.strip() in ("/", "")


@dataclass(frozen=True, slots=True)
class WebConfigInfo:
    """
    What the collector could read out of one `web.config`.

    Only the handler-shaped facts are kept. The file itself is never parsed for rewriting here;
    config changes go through appcmd so IIS keeps its schema validation and config history.

    TAGS: web-config, iis, hosting-pattern, httpplatform, value-object
    """

    path: str
    exists: bool
    handlers: tuple[str, ...] = ()
    has_rewrite_rules: bool = False
    process_path: str = ""
    arguments: str = ""
    stdout_log_enabled: bool = False
    stdout_log_file: str = ""
    detected_pattern: HostingPattern = HostingPattern.UNKNOWN
    environment_variables: tuple[tuple[str, str], ...] = ()

    @property
    def environment(self) -> dict[str, str]:
        """
        The declared environment variables as a mapping, for diffing against a spec.

        TAGS: web-config, environment, diff
        """
        return dict(self.environment_variables)

    def has_handler(self, name: str) -> bool:
        """
        True when a handler with this name is declared, compared case-insensitively.

        TAGS: web-config, handler, iis
        """
        needle = name.strip().lower()
        return any(handler.strip().lower() == needle for handler in self.handlers)


@dataclass(frozen=True, slots=True)
class IisApplication:
    """
    An IIS application: a URL path bound to a pool and a folder, with its virtual directories.

    TAGS: application, iis, app-pool, path-overlap, value-object
    """

    path: str
    app_pool_name: str
    physical_path: str
    enabled_protocols: str = "http"
    virtual_directories: tuple[VirtualDirectory, ...] = ()
    web_config: WebConfigInfo | None = None

    @property
    def is_root(self) -> bool:
        """
        True for the site's root application at `/`.

        TAGS: application, iis
        """
        return self.path.strip() in ("/", "")

    @property
    def physical_paths(self) -> tuple[str, ...]:
        """
        Every folder this application touches: its own, plus each virtual directory's.

        TAGS: application, path-overlap, iis
        """
        paths = [self.physical_path] if self.physical_path else []
        paths.extend(vdir.physical_path for vdir in self.virtual_directories if vdir.physical_path)
        return tuple(paths)


@dataclass(frozen=True, slots=True)
class IisSite:
    """
    An IIS site with its bindings, applications, and current run state.

    `state` matters as much as the bindings do: a stopped site has released its sockets but
    still owns its ports in configuration, so starting it later would collide with anything the
    tool put on those ports in the meantime.

    TAGS: site, iis, binding, run-state, stopped-site, value-object
    """

    name: str
    id: int
    state: RunState
    physical_path: str
    app_pool_name: str
    bindings: tuple[Binding, ...] = ()
    applications: tuple[IisApplication, ...] = ()
    web_config: WebConfigInfo | None = None
    auto_start: bool = True

    @property
    def is_running(self) -> bool:
        """
        True when IIS reports the site as started.

        TAGS: site, run-state
        """
        return self.state.is_running

    @property
    def ports(self) -> tuple[int, ...]:
        """
        Every distinct port this site binds, in first-seen order.

        TAGS: site, binding, port-conflict
        """
        seen: list[int] = []
        for binding in self.bindings:
            if binding.port not in seen:
                seen.append(binding.port)
        return tuple(seen)

    @property
    def host_headers(self) -> tuple[str, ...]:
        """
        The non-empty host headers this site answers on.

        TAGS: site, binding, host-header
        """
        return tuple(b.host_header for b in self.bindings if b.host_header)

    @property
    def hosting_pattern(self) -> HostingPattern:
        """
        How the site currently serves requests, taken from the root application's config.

        Falls back to the site-level `web.config` when no root application was captured, and to
        UNKNOWN when neither could be read.

        TAGS: site, hosting-pattern, web-config
        """
        root = self.application("/")
        if root is not None and root.web_config is not None:
            return root.web_config.detected_pattern
        if self.web_config is not None:
            return self.web_config.detected_pattern
        return HostingPattern.UNKNOWN

    @property
    def physical_paths(self) -> tuple[str, ...]:
        """
        Every folder the site touches, including its applications and virtual directories.

        TAGS: site, path-overlap, iis
        """
        paths = [self.physical_path] if self.physical_path else []
        for app in self.applications:
            paths.extend(app.physical_paths)
        return tuple(paths)

    @property
    def app_pool_names(self) -> tuple[str, ...]:
        """
        Every pool this site depends on: its own plus one per application.

        Recycling a pool affects every site in this set, which is why a shared pool turns a
        site-local step into a server-global one.

        TAGS: site, app-pool, risk, server-global
        """
        names = [self.app_pool_name] if self.app_pool_name else []
        for app in self.applications:
            if app.app_pool_name and app.app_pool_name not in names:
                names.append(app.app_pool_name)
        return tuple(names)

    def application(self, path: str) -> IisApplication | None:
        """
        Look up one application by URL path, tolerating a missing or trailing slash.

        TAGS: site, application, lookup
        """
        needle = "/" + path.strip().strip("/").lower()
        for app in self.applications:
            if "/" + app.path.strip().strip("/").lower() == needle:
                return app
        return None


@dataclass(frozen=True, slots=True)
class AppPool:
    """
    An IIS application pool and the settings that decide whether it can host our process.

    TAGS: app-pool, no-managed-code, pipeline-mode, identity, value-object
    """

    name: str
    state: RunState
    managed_runtime_version: str = ""
    pipeline_mode: ManagedPipelineMode = ManagedPipelineMode.INTEGRATED
    identity_type: str = ""
    identity_username: str = ""
    enable_32bit: bool = False
    start_mode: str = "OnDemand"
    idle_timeout_minutes: int = 20
    auto_start: bool = True

    @property
    def is_no_managed_code(self) -> bool:
        """
        True when the pool is set to "No Managed Code".

        A Node site must run in such a pool: loading the CLR in front of a process the
        HttpPlatformHandler already supervises wastes memory and confuses recycling.

        TAGS: app-pool, no-managed-code, httpplatform
        """
        return self.managed_runtime_version.strip().lower() in _NO_MANAGED_CODE_VALUES

    @property
    def is_running(self) -> bool:
        """
        True when the pool is started.

        TAGS: app-pool, run-state
        """
        return self.state.is_running

    @property
    def identity_label(self) -> str:
        """
        The identity as it should read in the UI: the account name when there is one.

        TAGS: app-pool, identity, presentation
        """
        if self.identity_username.strip():
            return self.identity_username.strip()
        return self.identity_type.strip() or "ApplicationPoolIdentity"

    @property
    def idles_out(self) -> bool:
        """
        True when the pool shuts its worker down after an idle period.

        An idle timeout kills the Node process behind HttpPlatformHandler, so the first request
        after a quiet night pays a cold start; the planner sets this to zero for our pools.

        TAGS: app-pool, httpplatform, defaults
        """
        return self.idle_timeout_minutes > 0


@dataclass(frozen=True, slots=True)
class GlobalModule:
    """
    A native module registered in `applicationHost.config` for the whole server.

    Installing one is a server-global act — every site reloads — which is why it sits behind a
    maintenance-window gate.

    `version` is the image file's own version resource, not something `applicationHost.config`
    records: the configuration holds a name and a path and nothing else. It is empty whenever the
    collector could not read the DLL, and an empty string means *unknown*, never *old* — a check
    comparing against a minimum has to skip the comparison rather than guess a number.

    TAGS: global-module, iis, httpplatform, server-global, version, value-object
    """

    name: str
    image: str = ""
    precondition: str = ""
    version: str = ""

    @property
    def is_present(self) -> bool:
        """
        True when the module has an image path, meaning it is really installed.

        TAGS: global-module, iis
        """
        return bool(self.image.strip())


@dataclass(frozen=True, slots=True)
class ArrState:
    """
    Application Request Routing's installation and proxy state.

    Enabling ARR's proxy flips a server-wide switch that starts forwarding for every site, so
    the tool reports it and never turns it on silently.

    TAGS: arr, iis, server-global, value-object
    """

    installed: bool = False
    version: str = ""
    proxy_enabled: bool = False
    preserve_host_header: bool = False
    reverse_rewrite_host_in_response: bool = False

    @property
    def is_ready_for_proxy(self) -> bool:
        """
        True when ARR is installed and its server-level proxy is already on.

        TAGS: arr, iis
        """
        return self.installed and self.proxy_enabled


@dataclass(frozen=True, slots=True)
class Certificate:
    """
    A certificate in the machine store, with just enough detail to judge a binding against it.

    TAGS: ssl, expiry, sni, value-object
    """

    thumbprint: str
    subject: str
    issuer: str = ""
    friendly_name: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    store: str = "LocalMachine\\My"
    has_private_key: bool = True
    dns_names: tuple[str, ...] = ()

    @property
    def is_expired(self) -> bool:
        """
        True when the certificate's validity window has already closed.

        A certificate with no expiry recorded is treated as not expired; the preflight check
        reports the missing date separately rather than blocking on a parsing gap.

        TAGS: ssl, expiry
        """
        if self.not_after is None:
            return False
        return _as_utc(self.not_after) <= datetime.now(timezone.utc)

    @property
    def is_not_yet_valid(self) -> bool:
        """
        True when the certificate's start date is still in the future.

        TAGS: ssl, expiry
        """
        if self.not_before is None:
            return False
        return _as_utc(self.not_before) > datetime.now(timezone.utc)

    @property
    def days_until_expiry(self) -> int | None:
        """
        Whole days left before expiry, negative once past it, or None when no date is known.

        TAGS: ssl, expiry
        """
        if self.not_after is None:
            return None
        delta = _as_utc(self.not_after) - datetime.now(timezone.utc)
        return math.floor(delta.total_seconds() / 86400)

    @property
    def display_name(self) -> str:
        """
        Friendly name when the issuer set one, otherwise the subject.

        TAGS: ssl, presentation
        """
        return self.friendly_name.strip() or self.subject.strip() or self.thumbprint

    def matches_host(self, host: str) -> bool:
        """
        True when this certificate covers a hostname, honouring one level of wildcard.

        Checks the SAN list first because modern clients ignore the common name entirely, then
        falls back to the CN parsed out of the subject for older internal certificates.

        TAGS: ssl, sni, host-header
        """
        needle = host.strip().lower().rstrip(".")
        if not needle:
            return False
        candidates = [name.strip().lower() for name in self.dns_names if name.strip()]
        common_name = re.search(r"CN\s*=\s*([^,]+)", self.subject, re.IGNORECASE)
        if common_name:
            candidates.append(common_name.group(1).strip().lower())
        for candidate in candidates:
            if candidate == needle:
                return True
            if not candidate.startswith("*."):
                continue
            if needle.count(".") == candidate.count(".") and needle.endswith(candidate[1:]):
                return True
        return False


@dataclass(frozen=True, slots=True)
class SslBinding:
    """
    An HTTP.sys certificate binding, as `netsh http show sslcert` reports it.

    TAGS: http-sys, ssl, sni, binding, value-object
    """

    ip_port: str
    certificate_thumbprint: str
    host_name: str = ""
    certificate_store: str = "My"
    application_id: str = ""

    @property
    def uses_sni(self) -> bool:
        """
        True for a hostname-scoped binding rather than one that owns the whole IP:port.

        TAGS: http-sys, sni, ssl
        """
        return bool(self.host_name.strip())

    @property
    def port(self) -> int | None:
        """
        The port out of the `ip:port` pair, or None when it cannot be parsed.

        TAGS: http-sys, ssl, port-conflict
        """
        _, _, tail = self.ip_port.rpartition(":")
        try:
            return int(tail)
        except ValueError:
            return None

    @property
    def is_catch_all(self) -> bool:
        """
        True for the `0.0.0.0:443` style binding that serves every host without SNI.

        This binding must never be touched: replacing it swaps the default certificate for
        every HTTPS site on the server.

        TAGS: http-sys, catch-all, ssl, safety-rule
        """
        head, _, _ = self.ip_port.rpartition(":")
        return not self.uses_sni and head.strip() in WILDCARD_IPS


@dataclass(frozen=True, slots=True)
class PortClaim:
    """
    One reason a port is spoken for, together with the evidence it came from.

    `source` is carried rather than collapsed into a boolean because the remedy differs: a
    stale URL ACL is deleted with one command, while a live listener means another service owns
    the port and the deployment needs a different one.

    TAGS: port-conflict, http-sys, stale-reservation, union, value-object
    """

    port: int
    source: PortSource
    ip: str = "*"
    protocol: str = "http"
    owner: str = ""
    owner_state: RunState = RunState.UNKNOWN
    detail: str = ""

    @property
    def is_live_conflict(self) -> bool:
        """
        True when something is holding this port right now.

        A socket or URL group is live by definition; an IIS binding is live only while its site
        is started, which is the case that a naive "is the port in the config" check gets wrong.

        TAGS: port-conflict, stopped-site, http-sys
        """
        if self.source.evidences_live_use:
            return True
        if self.source is PortSource.IIS_BINDING:
            return self.owner_state.is_running
        return False

    @property
    def is_stale_reservation(self) -> bool:
        """
        True when the port is claimed on paper but nothing is actually using it.

        TAGS: port-conflict, stale-reservation
        """
        return not self.is_live_conflict

    @property
    def label(self) -> str:
        """
        One line for the conflict table: who holds the port and on what evidence.

        TAGS: port-conflict, presentation
        """
        holder = self.owner.strip() or "unknown owner"
        status = "in use" if self.is_live_conflict else "reserved"
        return f"{self.ip}:{self.port} {status} by {holder} ({self.source.label})"


@dataclass(frozen=True, slots=True)
class NodeProcess:
    """
    A running `node.exe`, used to tell our supervised process apart from someone else's.

    TAGS: node, process, port-conflict, value-object
    """

    pid: int
    executable_path: str
    command_line: str = ""
    working_directory: str = ""
    listening_ports: tuple[int, ...] = ()
    parent_pid: int | None = None

    @property
    def looks_like_next_server(self) -> bool:
        """
        True when the command line names a Next.js standalone entry point.

        A standalone build always starts with `server.js`, so this is a strong hint that the
        process belongs to a Next site rather than to an unrelated tool.

        TAGS: node, process, nextjs, standalone
        """
        text = self.command_line.lower()
        return "server.js" in text or "\\.next\\" in text or "/.next/" in text


@dataclass(frozen=True, slots=True)
class NodeService:
    """
    A Windows service that supervises a Node process, and the wrapper that owns it.

    TAGS: node, service, run-state, value-object
    """

    name: str
    display_name: str = ""
    state: RunState = RunState.UNKNOWN
    start_mode: str = ""
    binary_path: str = ""
    manager: ServiceManager = ServiceManager.UNKNOWN
    working_directory: str = ""

    @property
    def is_running(self) -> bool:
        """
        True when the service reports as started.

        TAGS: service, run-state
        """
        return self.state.is_running

    @property
    def starts_automatically(self) -> bool:
        """
        True when Windows starts the service at boot without help.

        TAGS: service, windows
        """
        return self.start_mode.strip().lower().startswith("auto")


@dataclass(frozen=True, slots=True)
class NodeRuntimeInfo:
    """
    What Node tooling exists on the server and where it lives.

    `node_path` is an absolute interpreter path on purpose: HttpPlatformHandler must be pinned
    to one, because a bare `node.exe` resolves through the service account's PATH and silently
    changes version whenever anything touches the global install.

    TAGS: node, runtime, detection, value-object
    """

    node_path: str = ""
    version: str = ""
    npm_version: str = ""
    pnpm_version: str = ""
    yarn_version: str = ""
    nvm_present: bool = False
    installations: tuple[tuple[str, str], ...] = ()

    @property
    def is_installed(self) -> bool:
        """
        True when a usable interpreter path was found.

        TAGS: node, runtime
        """
        return bool(self.node_path.strip())

    @property
    def version_tuple(self) -> tuple[int, ...]:
        """
        The reported version as numbers for comparison, empty when it cannot be parsed.

        TAGS: node, runtime, version
        """
        digits = re.findall(r"\d+", self.version)
        return tuple(int(part) for part in digits[:3])

    def satisfies_major(self, major: int) -> bool:
        """
        True when the installed runtime is at least the given major version.

        TAGS: node, runtime, version, preflight
        """
        parsed = self.version_tuple
        return bool(parsed) and parsed[0] >= major


@dataclass(frozen=True, slots=True)
class DiskInfo:
    """
    Free space on one volume, checked before a release is uploaded and unpacked.

    TAGS: system, preflight, value-object
    """

    drive: str
    total_bytes: int = 0
    free_bytes: int = 0
    label: str = ""
    filesystem: str = ""

    @property
    def used_bytes(self) -> int:
        """
        Bytes currently occupied on the volume.

        TAGS: system, preflight
        """
        return max(self.total_bytes - self.free_bytes, 0)

    @property
    def free_gb(self) -> float:
        """
        Free space in gigabytes, for display.

        TAGS: system, presentation
        """
        return self.free_bytes / (1024**3)

    @property
    def percent_free(self) -> float:
        """
        Share of the volume still free, as a percentage; zero when the size is unknown.

        TAGS: system, preflight
        """
        if self.total_bytes <= 0:
            return 0.0
        return self.free_bytes / self.total_bytes * 100

    def has_free(self, required_bytes: int) -> bool:
        """
        True when the volume can take a payload of the given size.

        TAGS: system, preflight
        """
        return self.free_bytes >= required_bytes


@dataclass(frozen=True, slots=True)
class SystemInfo:
    """
    Identity and capability facts about the server itself.

    TAGS: system, windows, iis, value-object
    """

    hostname: str
    os_caption: str = ""
    os_version: str = ""
    os_build: str = ""
    architecture: str = ""
    iis_version: str = ""
    powershell_version: str = ""
    # "Desktop" is Windows PowerShell; "Core" is PowerShell 7, where the IIS modules load through
    # a compatibility shim and return deserialized objects without raising. The preflight check
    # reads this alongside the version, because quietly wrong inventory data is worse than none.
    powershell_edition: str = ""
    # Extraction uses tar.exe rather than Expand-Archive, which is far slower on a standalone
    # node_modules tree. Empty means the collector did not find it.
    tar_path: str = ""
    dotnet_versions: tuple[str, ...] = ()
    processor_count: int = 0
    total_memory_bytes: int = 0
    time_zone: str = ""

    @property
    def has_iis(self) -> bool:
        """
        True when an IIS version was reported at all.

        TAGS: system, iis
        """
        return bool(self.iis_version.strip())


@dataclass(frozen=True, slots=True)
class CollectorInfo:
    """
    Provenance for a snapshot: which script produced it, when, and as whom.

    Privilege matters when reading a snapshot: an unelevated run cannot see HTTP.sys
    reservations or the machine certificate store, so gaps mean "not visible", not "absent".

    TAGS: collector, provenance, inventory, escalation, value-object
    """

    script_version: str = ""
    schema_version: int = 1
    started_at: datetime | None = None
    finished_at: datetime | None = None
    ran_as: str = ""
    is_elevated: bool = False
    transport: str = ""

    @property
    def duration_seconds(self) -> float | None:
        """
        Wall-clock time the collection took, or None when either timestamp is missing.

        TAGS: collector, inventory
        """
        if self.started_at is None or self.finished_at is None:
            return None
        return (_as_utc(self.finished_at) - _as_utc(self.started_at)).total_seconds()


@dataclass(frozen=True, slots=True)
class InventoryError:
    """
    A section the collector could not read, kept instead of being silently dropped.

    A snapshot with holes is still useful, but a check that reads a missing section has to say
    "could not verify" rather than "passed".

    TAGS: inventory, partial-data, failure-messages, value-object
    """

    stage: str
    message: str
    detail: str = ""
    fatal: bool = False

    @property
    def label(self) -> str:
        """
        Stage and message on one line for the error list.

        TAGS: inventory, presentation
        """
        return f"{self.stage}: {self.message}"


@dataclass(frozen=True, slots=True)
class InventorySnapshot:
    """
    Everything one collector run learned about one server at one moment.

    This is the single read-only view the planner and every safety check work from; nothing
    downstream re-queries the server mid-plan, so a decision made here is a decision made
    against a consistent picture.

    TAGS: inventory, snapshot, iis, port-conflict, lookup
    LINKS:
    - src/quayside/core/models/checks.py — checks turn these lookups into CheckResults
    """

    server_profile_id: str
    collected_at: datetime
    system: SystemInfo
    collector: CollectorInfo
    sites: tuple[IisSite, ...] = ()
    app_pools: tuple[AppPool, ...] = ()
    global_modules: tuple[GlobalModule, ...] = ()
    arr: ArrState = ArrState()
    certificates: tuple[Certificate, ...] = ()
    ssl_bindings: tuple[SslBinding, ...] = ()
    port_claims: tuple[PortClaim, ...] = ()
    node_runtime: NodeRuntimeInfo = NodeRuntimeInfo()
    node_processes: tuple[NodeProcess, ...] = ()
    node_services: tuple[NodeService, ...] = ()
    disks: tuple[DiskInfo, ...] = ()
    errors: tuple[InventoryError, ...] = ()

    def site(self, name: str) -> IisSite | None:
        """
        Find a site by name. IIS site names are case-insensitive, so the match is too.

        TAGS: inventory, site, lookup
        """
        needle = name.strip().lower()
        for candidate in self.sites:
            if candidate.name.strip().lower() == needle:
                return candidate
        return None

    def app_pool(self, name: str) -> AppPool | None:
        """
        Find an application pool by name, matched case-insensitively.

        TAGS: inventory, app-pool, lookup
        """
        needle = name.strip().lower()
        for candidate in self.app_pools:
            if candidate.name.strip().lower() == needle:
                return candidate
        return None

    def certificate(self, thumbprint: str) -> Certificate | None:
        """
        Find a certificate by thumbprint, ignoring case and any spaces the store inserts.

        TAGS: inventory, ssl, lookup
        """
        needle = thumbprint.replace(" ", "").strip().lower()
        for candidate in self.certificates:
            if candidate.thumbprint.replace(" ", "").strip().lower() == needle:
                return candidate
        return None

    def iter_bindings(self) -> Iterator[tuple[IisSite, Binding]]:
        """
        Walk every binding on the server, paired with the site that owns it.

        The owning site travels with the binding because callers invariably need it — to name
        the conflicting site in a message, or to ask whether it is running.

        TAGS: inventory, binding, iteration, port-conflict
        """
        for site in self.sites:
            for binding in site.bindings:
                yield site, binding

    def physical_paths_in_use(self) -> dict[str, tuple[str, ...]]:
        """
        Map every folder IIS points at to the things pointing at it.

        Keys are normalised for comparison; values name the site, application, or virtual
        directory involved, so the path-overlap check can both detect a collision and say who
        it is with. One path having several owners is itself a finding.

        TAGS: inventory, path-overlap, safety-check
        """
        owners: dict[str, list[str]] = {}

        def record(path: str, owner: str) -> None:
            key = normalize_windows_path(path)
            if not key:
                return
            bucket = owners.setdefault(key, [])
            if owner not in bucket:
                bucket.append(owner)

        for site in self.sites:
            if site.physical_path:
                record(site.physical_path, f"site '{site.name}'")
            for app in site.applications:
                if app.physical_path:
                    record(app.physical_path, f"site '{site.name}' application '{app.path}'")
                for vdir in app.virtual_directories:
                    if vdir.physical_path:
                        label = f"site '{site.name}' vdir '{app.path.rstrip('/')}{vdir.path}'"
                        record(vdir.physical_path, label)
        return {path: tuple(names) for path, names in owners.items()}

    def has_global_module(self, name: str) -> bool:
        """
        True when a native module of this name is registered server-wide.

        TAGS: inventory, global-module, httpplatform
        """
        needle = name.strip().lower()
        return any(module.name.strip().lower() == needle for module in self.global_modules)

    def claims_for_port(self, port: int) -> tuple[PortClaim, ...]:
        """
        Every recorded claim on one port, live and stale alike.

        TAGS: inventory, port-conflict, lookup
        """
        return tuple(claim for claim in self.port_claims if claim.port == port)

    def sites_using_pool(self, pool_name: str) -> tuple[IisSite, ...]:
        """
        Sites that depend on a pool, directly or through one of their applications.

        More than one result means recycling that pool is a server-global action rather than a
        site-local one.

        TAGS: inventory, app-pool, risk, lookup
        """
        needle = pool_name.strip().lower()
        return tuple(
            site
            for site in self.sites
            if any(name.strip().lower() == needle for name in site.app_pool_names)
        )

    def disk(self, drive: str) -> DiskInfo | None:
        """
        Find a volume by drive letter, with or without the colon.

        TAGS: inventory, system, lookup
        """
        needle = drive.strip().rstrip(":\\").lower()
        for candidate in self.disks:
            if candidate.drive.strip().rstrip(":\\").lower() == needle:
                return candidate
        return None

    def _change_facts(self) -> Iterator[str]:
        """
        One line per configured object a plan is computed against.

        Run state is in here on purpose: a stopped site holds its bindings, so somebody starting
        it between plan and apply turns a reserved port into a live conflict without changing a
        single line of configuration. Certificate thumbprints are in for the same reason — a
        rebound certificate changes what a 443 binding serves while the binding string stays put.

        TAGS: inventory, snapshot, change-token, binding, stopped-site, iteration
        """
        for site in self.sites:
            yield "\t".join(
                ("site", site.name, str(site.id), site.state.value, site.app_pool_name)
                + tuple(normalize_windows_path(path) for path in site.physical_paths)
            )
            for binding in site.bindings:
                yield "\t".join(
                    (
                        "binding",
                        site.name,
                        binding.protocol,
                        binding.binding_information,
                        str(binding.ssl_flags.value),
                        binding.certificate_thumbprint,
                    )
                )
        for pool in self.app_pools:
            yield "\t".join(("pool", pool.name, pool.state.value, pool.managed_runtime_version))
        for module in self.global_modules:
            yield "\t".join(("module", module.name, module.image))
        yield "\t".join(("arr", str(self.arr.installed), str(self.arr.proxy_enabled)))

    @property
    def change_token(self) -> str:
        """
        A fingerprint of the server configuration this snapshot describes.

        Two collections from an unchanged server produce the same token; any change to the set
        of sites, their bindings, their paths, their pools, the registered global modules, or
        ARR's proxy switch produces a different one. That is the question `snapshot-freshness`
        actually needs answered — *does the plan still describe this server?* — and it is not the
        same question as *how old is this snapshot*, which age alone answers.

        Deliberately **not** the `applicationHost.config` modification time. IIS rewrites that
        file on any `appcmd set`, including one that writes back the value already there, and
        configuration-history rotation touches it as well; an mtime comparison therefore reports
        change on writes that changed nothing observable. A token that cries wolf gets clicked
        past, and this one exists to discard an approved plan.

        Facts are sorted before hashing, so a collector that walks `applicationHost.config` in a
        different order does not read as a changed server.

        TAGS: inventory, snapshot, staleness, drift-detection, change-token, sha256
        """
        digest = hashlib.sha256()
        for line in sorted(self._change_facts()):
            digest.update(line.encode("utf-8"))
            digest.update(b"\n")
        return digest.hexdigest()

    @property
    def is_partial(self) -> bool:
        """
        True when any section failed to collect, so absence of data is not evidence of absence.

        TAGS: inventory, partial-data
        """
        return bool(self.errors)

    @property
    def fatal_errors(self) -> tuple[InventoryError, ...]:
        """
        The collection failures severe enough that planning should not proceed.

        TAGS: inventory, partial-data, preflight
        """
        return tuple(error for error in self.errors if error.fatal)

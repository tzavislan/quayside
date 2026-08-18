"""
The IIS half of the model: sites, application pools, bindings, and a site's own `web.config`.

These carry the details that make an estate hazardous rather than merely large. A stopped site is
kept in full, because it still owns its bindings and reclaims its ports the moment somebody starts
it. An application pool's empty `managedRuntimeVersion` is preserved as an empty string, because
that is **No Managed Code** — what every .NET Core and Node pool uses — and collapsing it into the
absent case mislabels every Node pool on the machine. A binding remembers its `sslFlags`, because
IP-based versus SNI on port 443 is the difference between serving one site and hijacking TLS for
every site on the box.

`read_web_config` classifies from text the way the collector's own scan does, so a `web.config`
this model writes during a deploy is re-read into the same shape the collector would have
reported. Without that, a deployment would succeed and the next inventory would still describe the
site as it was before.

TAGS: iis, site, app-pool, binding, web-config, hosting-pattern, stopped-site, value-object
LINKS:
- src/quayside/core/simulator/virtual_server.py — holds these and mutates them on command
- src/quayside/core/inventory/parsing/iis.py — reads the documents to_document() renders
- src/quayside/core/inventory/classify.py — the engine-side classifier this scan mirrors
- docs/inventory-schema.md — the field-by-field contract these shapes honour
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "STARTED",
    "STOPPED",
    "UNKNOWN",
    "WEB_CONFIG_NAME",
    "VirtualAppPool",
    "VirtualBinding",
    "VirtualSite",
    "empty_web_config",
    "read_handlers",
    "read_web_config",
]

# The three run states the collector reports, spelled exactly as `appcmd` spells them, because
# these strings are rendered straight into the inventory document the real parser reads.
STARTED = "Started"
STOPPED = "Stopped"
UNKNOWN = "Unknown"

WEB_CONFIG_NAME = "web.config"

_PROCESS_PATH_RE = re.compile(r'processPath\s*=\s*"([^"]*)"', re.IGNORECASE)
_ARGUMENTS_RE = re.compile(r'arguments\s*=\s*"([^"]*)"', re.IGNORECASE)
_ENV_PORT_RE = re.compile(
    r'<environmentVariable\s+name\s*=\s*"PORT"\s+value\s*=\s*"(\d+)"', re.IGNORECASE
)
_REWRITE_TARGET_RE = re.compile(
    r'type\s*=\s*"Rewrite"\s+url\s*=\s*"(https?://([^:/"]+):(\d+)[^"]*)"', re.IGNORECASE
)
_HANDLERS_BLOCK_RE = re.compile(r"<handlers\b[^>]*>(.*?)</handlers>", re.IGNORECASE | re.DOTALL)
_HANDLER_ADD_RE = re.compile(r"<add\b([^>]*?)/?>", re.IGNORECASE)
_ATTRIBUTE_RE = re.compile(r'([\w:.-]+)\s*=\s*"([^"]*)"')

# The five attributes the collector reads off each `<handlers><add/>`. The parser expects objects
# with exactly these keys and rejects a bare list of names as a malformed document — which is how
# a deploy could otherwise write a web.config that no later inventory could be read.
_HANDLER_FIELDS = ("name", "path", "verb", "modules", "scriptProcessor")


@dataclass
class VirtualBinding:
    """
    One IIS site binding: the protocol, the `ip:port:hostHeader` triple, and its TLS flags.

    `ssl_flags` follows IIS: 0 is IP-based, 1 is SNI, 2 is the central certificate store, 3 is
    both. The distinction is not cosmetic — an IP-based binding on 443 serves its certificate to
    every request that reaches the address, which is how one deployment breaks TLS for a stranger.

    TAGS: binding, iis, ssl, sni, value-object
    """

    protocol: str = "http"
    ip: str = "*"
    port: int = 80
    host_header: str = ""
    ssl_flags: int = 0
    certificate_hash: str = ""

    @property
    def information(self) -> str:
        """
        The binding rendered as IIS stores it: `ip:port:hostHeader`.

        TAGS: binding, iis, presentation
        """
        return f"{self.ip}:{self.port}:{self.host_header}"

    @property
    def key(self) -> tuple[str, int, str]:
        """
        The identity two bindings collide on: address, port, and host header, case-folded.

        TAGS: binding, port-conflict, normalization
        """
        return (self.ip, self.port, self.host_header.lower())

    def to_document(self) -> dict[str, Any]:
        """
        Render this binding in the shape `iis.sites[].bindings[]` takes on the wire.

        TAGS: binding, json, serialization
        """
        return {
            "protocol": self.protocol, "bindingInformation": self.information,
            "ip": self.ip, "port": self.port, "hostHeader": self.host_header,
            "sslFlags": self.ssl_flags, "certThumbprint": self.certificate_hash or None,
        }

    @classmethod
    def from_document(cls, node: dict[str, Any]) -> VirtualBinding:
        """
        Read one binding out of a collector document.

        TAGS: binding, json, parsing
        """
        return cls(
            protocol=str(node.get("protocol") or "http"), ip=str(node.get("ip") or "*"),
            port=int(node.get("port") or 0), host_header=str(node.get("hostHeader") or ""),
            ssl_flags=int(node.get("sslFlags") or 0),
            certificate_hash=str(node.get("certThumbprint") or ""),
        )

    @classmethod
    def from_information(cls, protocol: str, information: str) -> VirtualBinding:
        """
        Build a binding from the `protocol/ip:port:host` form `appcmd` accepts on its command line.

        A missing or non-numeric port yields 0 rather than raising, which is what the collector
        reports for a `net.tcp` binding whose information string has a different shape entirely.

        TAGS: binding, appcmd, parsing, command-line
        """
        parts = information.split(":")
        address = parts[0] if parts else "*"
        port_text = parts[1] if len(parts) > 1 else ""
        host = ":".join(parts[2:]) if len(parts) > 2 else ""
        port = int(port_text) if port_text.isdigit() else 0
        flags = 1 if protocol.lower() == "https" and host else 0
        return cls(protocol=protocol.lower(), ip=address or "*", port=port, host_header=host,
                   ssl_flags=flags)


@dataclass
class VirtualAppPool:
    """
    One IIS application pool.

    An empty `managed_runtime_version` means **No Managed Code** — the setting every .NET Core
    and Node pool uses — and is not the same as an absent one, which means `v4.0`. Collapsing the
    two mislabels every Node pool on the server, so the empty string is preserved deliberately.

    TAGS: app-pool, no-managed-code, pipeline-mode, iis, value-object
    """

    name: str
    state: str = STARTED
    managed_runtime_version: str = ""
    pipeline_mode: str = "Integrated"
    identity_type: str = "ApplicationPoolIdentity"
    user_name: str = ""
    enable_32bit: bool = False

    def to_document(self) -> dict[str, Any]:
        """
        Render this pool in the shape `iis.appPools[]` takes on the wire.

        TAGS: app-pool, json, serialization
        """
        return {
            "name": self.name, "state": self.state,
            "managedRuntimeVersion": self.managed_runtime_version,
            "managedPipelineMode": self.pipeline_mode, "identityType": self.identity_type,
            "userName": self.user_name, "enable32BitAppOnWin64": self.enable_32bit,
        }

    @classmethod
    def from_document(cls, node: dict[str, Any]) -> VirtualAppPool:
        """
        Read one application pool out of a collector document.

        TAGS: app-pool, json, parsing
        """
        runtime = node.get("managedRuntimeVersion")
        return cls(
            name=str(node.get("name") or ""), state=str(node.get("state") or UNKNOWN),
            managed_runtime_version="v4.0" if runtime is None else str(runtime),
            pipeline_mode=str(node.get("managedPipelineMode") or "Integrated"),
            identity_type=str(node.get("identityType") or ""),
            user_name=str(node.get("userName") or ""),
            enable_32bit=bool(node.get("enable32BitAppOnWin64")),
        )


@dataclass
class VirtualSite:
    """
    One IIS site, including a stopped one.

    A stopped site is kept in full because it still owns its bindings and reclaims its ports the
    moment somebody starts it. Omitting it would report a free port that is not free, which is
    the single most expensive false negative this project guards against.

    `applications`, `vdirs`, and `web_config` are held as raw collector blocks rather than typed
    objects: the tool reads them and rewrites `web_config` on deploy, but never restructures the
    others, so modelling them would add shape without adding behaviour.

    TAGS: site, iis, stopped-site, binding, web-config, value-object
    """

    name: str
    id: int
    physical_path: str
    app_pool: str
    state: str = STARTED
    bindings: list[VirtualBinding] = field(default_factory=list)
    applications: list[dict[str, Any]] = field(default_factory=list)
    vdirs: list[dict[str, Any]] = field(default_factory=list)
    web_config: dict[str, Any] = field(default_factory=dict)

    def to_document(self) -> dict[str, Any]:
        """
        Render this site in the shape `iis.sites[]` takes on the wire.

        TAGS: site, iis, json, serialization
        """
        return {
            "id": self.id, "name": self.name, "state": self.state,
            "physicalPath": self.physical_path, "appPool": self.app_pool,
            "bindings": [binding.to_document() for binding in self.bindings],
            "applications": copy.deepcopy(self.applications),
            "vdirs": copy.deepcopy(self.vdirs),
            "webConfig": copy.deepcopy(self.web_config) or empty_web_config(),
        }

    @classmethod
    def from_document(cls, node: dict[str, Any]) -> VirtualSite:
        """
        Read one site, its bindings, and its raw configuration blocks out of a collector document.

        TAGS: site, iis, json, parsing
        """
        return cls(
            name=str(node.get("name") or ""), id=int(node.get("id") or 0),
            physical_path=str(node.get("physicalPath") or ""),
            app_pool=str(node.get("appPool") or ""), state=str(node.get("state") or UNKNOWN),
            bindings=[VirtualBinding.from_document(b) for b in node.get("bindings") or []],
            applications=copy.deepcopy(list(node.get("applications") or [])),
            vdirs=copy.deepcopy(list(node.get("vdirs") or [])),
            web_config=copy.deepcopy(dict(node.get("webConfig") or {})),
        )


def empty_web_config() -> dict[str, Any]:
    """
    The `webConfig` block the collector reports for a site with no readable configuration.

    Every key is present and empty rather than the block being omitted, because the parser
    distinguishes "no `web.config`" from "a section that failed", and only the first is this.

    TAGS: web-config, json, defaults
    """
    return {
        "present": False, "parseError": None, "hostingPattern": "unknown", "handlers": [],
        "proxyTargets": [], "httpPlatform": {"processPath": None, "arguments": None,
                                             "envPort": None},
    }


def read_handlers(text: str) -> list[dict[str, str]]:
    """
    Read every `<handlers><add/>` element into the object shape the collector reports.

    Five attributes, always present and possibly empty, because the parser reads `handlers` as a
    list of objects and rejects anything else as a malformed document. A handler entry that was
    only its name would make every inventory taken after a deploy unreadable — a failure that
    would appear nowhere until the first post-deploy verification.

    TAGS: web-config, handler, json, parsing, json-contract
    """
    entries: list[dict[str, str]] = []
    for body in _HANDLERS_BLOCK_RE.findall(text):
        for attributes in _HANDLER_ADD_RE.findall(body):
            found = {key.lower(): value for key, value in _ATTRIBUTE_RE.findall(attributes)}
            entries.append({field: found.get(field.lower(), "") for field in _HANDLER_FIELDS})
    return entries


def read_web_config(text: str) -> dict[str, Any]:
    """
    Classify a `web.config` the way the collector's own scan does, from its text alone.

    The signatures are the ones that decide how a site is hosted: an `AspNetCoreModule` handler
    means .NET Core, `httpPlatformHandler` means Node hosted the way this tool deploys, `iisnode`
    means the unmaintained legacy handler, and a rewrite action pointing at an absolute
    `http://host:port/` URL means a reverse proxy whose loopback port is already spoken for even
    though it appears in no binding table.

    Order matters: a proxied site frequently also carries a rewrite module reference, so the
    handler signatures are tested before the rewrite target.

    TAGS: web-config, hosting-pattern, httpplatform, iisnode, reverse-proxy, parsing
    """
    block = empty_web_config()
    block["present"] = True
    lowered = text.lower()
    targets = [
        {"url": url, "host": host, "port": int(port), "source": "rewrite"}
        for url, host, port in _REWRITE_TARGET_RE.findall(text)
    ]
    block["proxyTargets"] = targets
    block["handlers"] = read_handlers(text)
    if "httpplatformhandler" in lowered:
        block["hostingPattern"] = "httpplatform"
    elif "aspnetcoremodule" in lowered:
        block["hostingPattern"] = "aspnetcore"
    elif "iisnode" in lowered:
        block["hostingPattern"] = "iisnode"
    elif targets:
        block["hostingPattern"] = "arr-proxy"
    else:
        block["hostingPattern"] = "static-managed"
    process = _PROCESS_PATH_RE.search(text)
    arguments = _ARGUMENTS_RE.search(text)
    env_port = _ENV_PORT_RE.search(text)
    block["httpPlatform"] = {
        "processPath": process.group(1) if process else None,
        "arguments": arguments.group(1) if arguments else None,
        "envPort": int(env_port.group(1)) if env_port else None,
    }
    return block

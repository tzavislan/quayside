"""
A stateful model of one Windows web host: IIS sites and pools, HTTP.sys, sockets, and a filesystem.

This is a *model*, not a mock. It holds state, and a mutation made by one command is visible to
every command that follows — which is the only reason a rollback test proves anything. A mock
that answered each call from a canned table would let a rollback that undid nothing pass, because
nothing it did was ever observable.

Two design decisions are worth knowing before reading further.

**The model owns what quayside changes; everything else passes through from the seed capture.**
A `VirtualServer` is built from a collector document — normally a sanitized capture of a real
estate — and keeps that document. Sites, pools, bindings, global modules, HTTP.sys reservations,
the socket table, and the filesystem are modelled because a deployment touches them. Certificates,
disks, `system.tar`, and the Node processes already running are carried verbatim, because quayside
never mutates them and a second-rate copy of a real capture is worse than the capture. Rendering a
fresh inventory therefore yields a document of exactly the shape `inventory.ps1` emits, which the
real parser reads without knowing a server was never involved.

**A refusal is data, not a defect.** When the modelled server declines — a duplicate binding on a
site somebody tries to start, a `Set-Content` into a directory that does not exist — these methods
raise `ServerRefusal` carrying the text the real tool prints. The transport turns that into a
non-zero `ExecResult`, because that is what a real channel would return. `SimulatorError` is the
opposite case and is deliberately outside quayside's own exception hierarchy: it means the
simulator was asked something it does not model, and no `except QuaysideError` anywhere in the
engine may swallow it into a green test.

The value objects this class holds live beside it — errors, the filesystem, the IIS shapes, and
the HTTP.sys tables each in their own module — and every one of them is re-exported here, so
`from quayside.core.simulator.virtual_server import VirtualBinding` keeps working and the package
surface in `__init__.py` stays the sanctioned import.

TAGS: test-infrastructure, iis, http-sys, port-conflict, filesystem, windows, inventory, json
LINKS:
- src/quayside/core/simulator/errors.py — the refusal and harness-defect exceptions raised here
- src/quayside/core/simulator/filesystem.py — the virtual filesystem this server owns
- src/quayside/core/simulator/iis_objects.py — the site, pool and binding shapes it holds
- src/quayside/core/simulator/http_sys.py — URL groups, URL ACLs, sockets, and Node installs
- src/quayside/core/simulator/fake_transport.py — turns PowerShell into calls on this model
- src/quayside/core/simulator/scenarios.py — builds the named servers tests and demos run against
- src/quayside/core/inventory/parser.py — reads the document to_inventory_document() renders
- docs/inventory-schema.md — the field-by-field contract that rendering honours
- tests/fixtures/inventory/crowded_server.json — the capture the primary scenario is seeded from
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from typing import Any

from quayside.core.simulator.errors import (
    ForbiddenCommandError,
    ServerRefusal,
    SimulatorError,
    UnknownCommandError,
)
from quayside.core.simulator.filesystem import (
    DIRECTORY,
    FILE,
    JUNCTION,
    VirtualFile,
    VirtualFilesystem,
    normalize_path,
)
from quayside.core.simulator.http_sys import (
    HttpSysState,
    ListeningSocket,
    NodeInstall,
    UrlAcl,
    UrlGroup,
    url_port,
)
from quayside.core.simulator.iis_objects import (
    STARTED,
    STOPPED,
    UNKNOWN,
    WEB_CONFIG_NAME,
    VirtualAppPool,
    VirtualBinding,
    VirtualSite,
    empty_web_config,
    read_web_config,
)

__all__ = [
    "DIRECTORY",
    "FILE",
    "JUNCTION",
    "STARTED",
    "STOPPED",
    "UNKNOWN",
    "ForbiddenCommandError",
    "HttpSysState",
    "ListeningSocket",
    "NodeInstall",
    "ServerRefusal",
    "SimulatorError",
    "UnknownCommandError",
    "UrlAcl",
    "UrlGroup",
    "VirtualAppPool",
    "VirtualBinding",
    "VirtualFile",
    "VirtualFilesystem",
    "VirtualServer",
    "VirtualSite",
    "empty_web_config",
    "normalize_path",
    "read_web_config",
]

# The schema version this model renders. It matches the collector's, and the parser rejects a
# document whose major version it was not written against — so a bump here without a matching
# parser change fails loudly rather than producing a subtly wrong snapshot.
SCHEMA_VERSION = "1.0"


class VirtualServer:
    """
    One modelled Windows web host, seeded from a collector capture and mutated by commands.

    Construct it with `from_inventory_document`, hand it to a `SimulatedTransport`, and every
    command the engine issues lands here. Ask it for `to_inventory_document()` afterwards and the
    result is a document of the shape `inventory.ps1` emits, reflecting every mutation — which is
    how a test observes that a deployment happened, and how a rollback test observes the estate
    returning to the shape it started in.

    TAGS: test-infrastructure, iis, http-sys, inventory, snapshot, windows
    LINKS:
    - src/quayside/core/simulator/fake_transport.py — the only caller in normal use
    """

    def __init__(self, document: dict[str, Any]) -> None:
        self._seed = copy.deepcopy(document)
        collector = dict(self._seed.get("collector") or {})
        iis = dict(self._seed.get("iis") or {})
        ports = dict(self._seed.get("ports") or {})
        node = dict(self._seed.get("node") or {})
        arr = dict(iis.get("arr") or {})
        self.hostname = str(collector.get("hostName") or "WIN-SIMULATED")
        self.sites = {
            str(node_.get("name") or "").lower(): VirtualSite.from_document(node_)
            for node_ in iis.get("sites") or []
        }
        self.app_pools = {
            str(pool.get("name") or "").lower(): VirtualAppPool.from_document(pool)
            for pool in iis.get("appPools") or []
        }
        self.global_modules = {
            str(module.get("name") or ""): str(module.get("image") or "")
            for module in iis.get("globalModules") or []
        }
        self.http_sys = HttpSysState(
            url_groups=[
                UrlGroup(url=str(g.get("url") or ""), pid=int(g.get("pid") or 0),
                         process_name=str(g.get("processName") or ""))
                for g in ports.get("httpSysUrlGroups") or []
            ],
            url_acls=[
                UrlAcl(url=str(a.get("url") or ""),
                       users=tuple(str(u) for u in a.get("users") or []))
                for a in ports.get("urlAcls") or []
            ],
        )
        self.sockets = [
            ListeningSocket(
                address=str(s.get("address") or "*"), port=int(s.get("port") or 0),
                pid=int(s.get("pid") or 0), process_name=str(s.get("processName") or ""),
                command_line=str(s.get("commandLine") or ""),
            )
            for s in ports.get("tcpListeners") or []
        ]
        self.node_installs = [
            NodeInstall(path=str(i.get("path") or ""), version=str(i.get("version") or ""))
            for i in node.get("toolOwnedInstalls") or []
        ]
        self.excluded_port_ranges = tuple(
            (int(r.get("start") or 0), int(r.get("end") or r.get("start") or 0))
            for r in ports.get("excludedPortRanges") or []
        )
        self.arr_installed = bool(arr.get("installed"))
        self.arr_proxy_enabled = bool(arr.get("proxyEnabled"))
        self.filesystem = VirtualFilesystem()
        self._seed_filesystem()

    @classmethod
    def from_inventory_document(cls, document: dict[str, Any]) -> VirtualServer:
        """
        Build a server from a collector document — normally a sanitized capture of a real estate.

        TAGS: inventory, json, factory, fixtures
        """
        return cls(document)

    @classmethod
    def from_inventory_json(cls, text: str) -> VirtualServer:
        """
        Build a server from the raw JSON text of a collector document.

        TAGS: inventory, json, factory, fixtures
        """
        return cls(json.loads(text))

    def _seed_filesystem(self) -> None:
        """
        Create the directories the seeded estate already implies.

        Every site's physical path and every application's exist before quayside arrives, and a
        preflight check that asked whether a path was free would otherwise be told yes about a
        directory full of somebody else's website.

        TAGS: filesystem, site, inventory
        """
        for site in self.sites.values():
            if site.physical_path:
                self.filesystem.mkdir(site.physical_path)
            for application in site.applications:
                path = str(application.get("physicalPath") or "")
                if path:
                    self.filesystem.mkdir(path)

    # ----------------------------------------------------------------------------------
    # Queries
    # ----------------------------------------------------------------------------------

    def site(self, name: str) -> VirtualSite:
        """
        Look up a site by name, case-insensitively, refusing when there is no such site.

        TAGS: site, iis, lookup
        """
        found = self.sites.get(name.strip().strip('"').lower())
        if found is None:
            raise ServerRefusal(f'ERROR ( message:Site "{name}" was not found. )')
        return found

    def app_pool(self, name: str) -> VirtualAppPool:
        """
        Look up an application pool by name, refusing when there is no such pool.

        TAGS: app-pool, iis, lookup
        """
        found = self.app_pools.get(name.strip().strip('"').lower())
        if found is None:
            raise ServerRefusal(f'ERROR ( message:Application pool "{name}" was not found. )')
        return found

    def has_global_module(self, name: str) -> bool:
        """
        Report whether a server-level native module is registered.

        The one that matters is `httpPlatformHandler`: without it every deployment this tool
        makes returns 500 with nothing in the site's own log to explain it, because IIS never
        reaches the handler at all.

        TAGS: global-module, httpplatform, iis, detection
        """
        return any(existing.lower() == name.lower() for existing in self.global_modules)

    def is_port_excluded(self, port: int) -> bool:
        """
        Report whether a port falls inside a range Windows has reserved.

        Hyper-V and the dynamic-port allocator claim ranges in the 3000–4000 region that a naive
        port picker walks straight into; a socket inside one refuses to bind with no useful
        message at all. Consulted as a query rather than enforced on site start, because HTTP.sys
        legitimately reserves 80 and 443 on every server that runs IIS.

        TAGS: excluded-port-range, hyper-v, port-conflict
        """
        return any(start <= port <= end for start, end in self.excluded_port_ranges)

    def binding_conflict(self, binding: VirtualBinding, *, ignoring: str = "") -> str:
        """
        Name the started site already serving this exact address, port and host header.

        Only a *started* site conflicts, which is the hazard exactly as it occurs: two sites may
        carry the same binding in configuration indefinitely, and the collision surfaces the
        moment somebody starts the second one.

        TAGS: binding, port-conflict, stopped-site, site
        """
        for site in self.sites.values():
            if site.name.lower() == ignoring.lower() or site.state != STARTED:
                continue
            if any(existing.key == binding.key for existing in site.bindings):
                return site.name
        return ""

    def socket_owner(self, port: int) -> str:
        """
        Name the non-HTTP.sys process listening on a port, if one is.

        PID 4 is skipped unless a URL group agrees HTTP.sys really is fronting that port, because
        the System process also owns SMB on 445 and NetBIOS on 139 — attributing those to
        HTTP.sys would be a different lie from the one this avoids.

        TAGS: tcp-listener, port-conflict, http-sys, process
        """
        for socket in self.sockets:
            if socket.port != port:
                continue
            if socket.pid == 4 and port in self.http_sys.listening_ports:
                continue
            return socket.process_name or f"pid {socket.pid}"
        return ""

    # ----------------------------------------------------------------------------------
    # Mutations
    # ----------------------------------------------------------------------------------

    def add_site(
        self,
        name: str,
        physical_path: str,
        app_pool: str,
        bindings: list[VirtualBinding],
        *,
        state: str = STARTED,
    ) -> VirtualSite:
        """
        Create a site, the way `appcmd add site` does.

        A duplicate binding is deliberately *allowed* at this point and refused at start. That is
        what IIS does, and the sanitized production capture this model is usually seeded from
        contains exactly that situation on port 80 — so a planner that assumed configuration-time
        rejection would be wrong about a real estate.

        TAGS: site, iis, appcmd, binding, stopped-site
        """
        if name.lower() in self.sites:
            raise ServerRefusal(f'ERROR ( message:Cannot add duplicate collection entry of type '
                                f'"site" with unique key attribute "name" set to "{name}". )')
        if app_pool and app_pool.lower() not in self.app_pools:
            raise ServerRefusal(f'ERROR ( message:Application pool "{app_pool}" was not found. )')
        site = VirtualSite(
            name=name, id=max((s.id for s in self.sites.values()), default=0) + 1,
            physical_path=normalize_path(physical_path), app_pool=app_pool, state=STOPPED,
            bindings=list(bindings),
            applications=[{"path": "/", "appPool": app_pool,
                           "physicalPath": normalize_path(physical_path)}],
            vdirs=[{"path": "/", "physicalPath": normalize_path(physical_path)}],
            web_config=empty_web_config(),
        )
        self.sites[name.lower()] = site
        if state == STARTED:
            self.start_site(name)
        return site

    def delete_site(self, name: str) -> None:
        """
        Remove a site entirely, the way `appcmd delete site` does.

        TAGS: site, iis, appcmd, rollback
        """
        self.sites.pop(self.site(name).name.lower(), None)

    def start_site(self, name: str) -> None:
        """
        Start a site, refusing when one of its bindings is already being served.

        This is where the stopped-site hazard becomes visible. A port that reads as free in every
        live table is still claimed in configuration by a stopped site, and the collision appears
        only here — which is why a deployment that checked live listeners alone would fail at the
        last step of an apply rather than in preflight.

        TAGS: site, iis, port-conflict, stopped-site, binding
        """
        site = self.site(name)
        for binding in site.bindings:
            owner = self.binding_conflict(binding, ignoring=site.name)
            if owner:
                raise ServerRefusal(
                    f'ERROR ( message:Cannot start site "{site.name}". The binding '
                    f'"{binding.information}" is already in use by site "{owner}". )'
                )
            holder = self.socket_owner(binding.port)
            if holder and binding.port not in self.http_sys.listening_ports:
                raise ServerRefusal(
                    f'ERROR ( message:Cannot start site "{site.name}". Port {binding.port} is '
                    f'held by {holder}. )'
                )
        site.state = STARTED
        for binding in site.bindings:
            url = f"{binding.protocol}://{binding.host_header or '+'}:{binding.port}/"
            self.http_sys.url_groups.append(UrlGroup(url=url, pid=4, process_name="System"))

    def stop_site(self, name: str) -> None:
        """
        Stop a site and release the URL groups it was serving.

        The bindings stay in configuration, because a stopped site reclaims its ports the instant
        it is started again. Dropping them here would model a port as free that is not.

        TAGS: site, iis, stopped-site, http-sys, url-group
        """
        site = self.site(name)
        site.state = STOPPED
        ports = {binding.port for binding in site.bindings}
        hosts = {binding.host_header.lower() or "+" for binding in site.bindings}
        self.http_sys.url_groups[:] = [
            group for group in self.http_sys.url_groups
            if not (url_port(group.url) in ports
                    and group.url.partition("://")[2].split(":")[0].lower() in hosts)
        ]

    def add_binding(self, site_name: str, binding: VirtualBinding) -> None:
        """
        Add a binding to a site, refusing a non-SNI certificate binding on the shared 443 port.

        An IP-based binding on 443 presents its certificate to every request that reaches the
        address, so it hijacks TLS for every other site on the machine. There is no flag to allow
        it and there must never be one — the whole promise of this tool is that a deployment
        cannot break a stranger's site.

        TAGS: binding, sni, catch-all, ssl, safety, server-global
        """
        site = self.site(site_name)
        if binding.port == 443 and binding.ssl_flags == 0:
            raise ForbiddenCommandError(
                f'Refused to add "{binding.information}" to site "{site.name}": an IP-based '
                "binding on port 443 presents its certificate to every request that reaches the "
                "address, which hijacks TLS for every other site on this server. Use SNI "
                "(sslFlags=1)."
            )
        if any(existing.key == binding.key for existing in site.bindings):
            raise ServerRefusal(
                f'ERROR ( message:Cannot add duplicate collection entry of type "binding" with '
                f'unique key attribute "bindingInformation" set to "{binding.information}". )'
            )
        site.bindings.append(binding)

    def remove_binding(self, site_name: str, information: str) -> None:
        """
        Remove a binding from a site by its `ip:port:hostHeader` string.

        TAGS: binding, iis, appcmd, rollback
        """
        site = self.site(site_name)
        wanted = information.strip().strip("'\"").lower()
        remaining = [b for b in site.bindings if b.information.lower() != wanted]
        if len(remaining) == len(site.bindings):
            raise ServerRefusal(f'ERROR ( message:Binding "{information}" was not found on site '
                                f'"{site.name}". )')
        site.bindings[:] = remaining

    def add_app_pool(self, name: str, *, runtime: str = "", pipeline: str = "Integrated",
                     identity: str = "ApplicationPoolIdentity") -> VirtualAppPool:
        """
        Create an application pool, the way `appcmd add apppool` does.

        The default runtime is the empty string — **No Managed Code** — because that is what a
        Node site needs and defaulting to `v4.0` would load the managed pipeline into a worker
        that has no use for it.

        TAGS: app-pool, no-managed-code, iis, appcmd
        """
        if name.lower() in self.app_pools:
            raise ServerRefusal(f'ERROR ( message:Cannot add duplicate collection entry of type '
                                f'"add" with unique key attribute "name" set to "{name}". )')
        pool = VirtualAppPool(name=name, state=STARTED, managed_runtime_version=runtime,
                              pipeline_mode=pipeline, identity_type=identity)
        self.app_pools[name.lower()] = pool
        return pool

    def delete_app_pool(self, name: str) -> None:
        """
        Remove an application pool, refusing while a site still points at it.

        TAGS: app-pool, iis, appcmd, rollback
        """
        pool = self.app_pool(name)
        users = [s.name for s in self.sites.values() if s.app_pool.lower() == pool.name.lower()]
        if users:
            raise ServerRefusal(
                f'ERROR ( message:Application pool "{pool.name}" is still used by: '
                f'{", ".join(sorted(users))}. )'
            )
        self.app_pools.pop(pool.name.lower(), None)

    def set_app_pool_state(self, name: str, state: str) -> None:
        """
        Start or stop an application pool.

        TAGS: app-pool, iis, run-state
        """
        self.app_pool(name).state = state

    def install_global_module(self, name: str, image: str) -> None:
        """
        Register a server-level native module, as installing the HttpPlatformHandler MSI does.

        Server-global by nature, which is why the step that does it is gated behind a typed
        confirmation rather than run because a deployment happened to need it.

        TAGS: global-module, httpplatform, install, server-global, gate
        """
        self.global_modules[name] = image

    def write_file(self, path: str, data: bytes | str) -> None:
        """
        Write a file and re-read any site configuration the write just changed.

        Writing a `web.config` into a site's physical path is how a deployment changes that
        site's hosting pattern, so the site's reported configuration is refreshed here. Without
        it a deploy would succeed and the very next inventory would still describe the site the
        way it was before, which is the class of staleness this model exists to eliminate.

        TAGS: filesystem, web-config, hosting-pattern, inventory
        """
        payload = data.encode("utf-8") if isinstance(data, str) else data
        self.filesystem.write(path, payload)
        resolved = self.filesystem.resolve(path)
        parent, _, name = resolved.rpartition("\\")
        if name.lower() != WEB_CONFIG_NAME:
            return
        for site in self.sites.values():
            if site.physical_path and self.filesystem.resolve(site.physical_path).lower() == (
                parent.lower()
            ):
                site.web_config = read_web_config(payload.decode("utf-8", errors="replace"))

    def install_node(self, path: str, version: str) -> NodeInstall:
        """
        Record a side-by-side Node installation quayside owns.

        Tool-owned by construction: the interpreter is pinned by absolute path in the site's own
        `web.config`, and nothing here touches the machine's Node or its `PATH`, because doing so
        would re-point every other Node service on the box.

        TAGS: node, runtime, install, symlink
        """
        self.filesystem.mkdir(normalize_path(path).rpartition("\\")[0])
        self.filesystem.write(path, b"MZ")
        install = NodeInstall(path=normalize_path(path), version=version, source="toolOwned")
        self.node_installs.append(install)
        return install

    # ----------------------------------------------------------------------------------
    # Rendering
    # ----------------------------------------------------------------------------------

    def to_inventory_document(self) -> dict[str, Any]:
        """
        Render the current state as a collector document the real parser can read.

        Sections quayside mutates are rebuilt from the model; the rest is carried verbatim from
        the seed capture. `collectedAt` is stamped now, so a freshness check sees a snapshot as
        new as the run that produced it rather than as old as the fixture on disk.

        TAGS: inventory, json, snapshot, serialization, provenance
        LINKS:
        - docs/inventory-schema.md — the envelope and section shapes reproduced here
        """
        document = copy.deepcopy(self._seed)
        document["schemaVersion"] = SCHEMA_VERSION
        document["collectedAt"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        sites = sorted(self.sites.values(), key=lambda site: site.id)
        iis = dict(document.get("iis") or {})
        iis["sites"] = [site.to_document() for site in sites]
        iis["appPools"] = [pool.to_document() for pool in self.app_pools.values()]
        iis["globalModules"] = [{"name": n, "image": i} for n, i in self.global_modules.items()]
        iis["arr"] = {"installed": self.arr_installed, "proxyEnabled": self.arr_proxy_enabled}
        document["iis"] = iis

        ports = dict(document.get("ports") or {})
        ports["iisBindingPorts"] = [
            {"port": b.port, "hostHeader": b.host_header, "siteName": s.name, "siteState": s.state}
            for s in sites for b in s.bindings if b.port > 0
        ]
        ports["httpSysUrlGroups"] = [
            {"url": g.url, "pid": g.pid, "processName": g.process_name}
            for g in self.http_sys.url_groups
        ]
        ports["urlAcls"] = [{"url": a.url, "users": list(a.users)} for a in self.http_sys.url_acls]
        ports["tcpListeners"] = [socket.to_document() for socket in self.sockets]
        ports["excludedPortRanges"] = [
            {"start": start, "end": end} for start, end in self.excluded_port_ranges
        ]
        document["ports"] = ports

        node = dict(document.get("node") or {})
        node["toolOwnedInstalls"] = [
            {"path": install.path, "version": install.version, "source": install.source}
            for install in self.node_installs
        ]
        document["node"] = node
        return document

    def to_inventory_json(self) -> str:
        """
        Render the current state as the JSON text `inventory.ps1` writes to stdout.

        TAGS: inventory, json, serialization
        """
        return json.dumps(self.to_inventory_document(), indent=2)

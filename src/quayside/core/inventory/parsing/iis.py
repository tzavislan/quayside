"""
The `iis` section: sites, bindings, applications, `web.config`, pools, modules, and ARR.

Sites and port claims come back from `parse_sites` together, which looks odd until you need it.
A reverse-proxied site's loopback target exists only in the raw `webConfig` block — `WebConfigInfo`
has no field for one — so the claim has to be built while that raw node is still in hand. Losing
it would lose the only record of a port that appears in no IIS binding, no socket table and no
HTTP.sys table, which is precisely the port a naive deployment lands on top of.

TAGS: inventory, parsing, iis, site, binding, app-pool, web-config, proxy-target
LINKS:
- docs/inventory-schema.md — the iis.sites[] contract, field by field
- src/quayside/core/inventory/classify.py — decides each site's hosting pattern from these facts
- src/quayside/core/inventory/parsing/envelope.py — the shape helpers every read here goes through
- src/quayside/core/inventory/parsing/ports.py — unions these claims with the four port tables
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from quayside.core.inventory.classify import (
    HostingFacts,
    ProxyTarget,
    classify_hosting_pattern,
    proxy_target_detail,
)
from quayside.core.inventory.parsing.envelope import (
    flag,
    integer,
    mapping,
    objects,
    run_state,
    text,
)
from quayside.core.models import (
    AppPool,
    ArrState,
    Binding,
    GlobalModule,
    IisApplication,
    IisSite,
    ManagedPipelineMode,
    PortClaim,
    PortSource,
    RunState,
    SslFlags,
    VirtualDirectory,
    WebConfigInfo,
)

__all__ = [
    "parse_app_pool",
    "parse_arr",
    "parse_global_modules",
    "parse_sites",
]

_PIPELINE_MODES = {
    "integrated": ManagedPipelineMode.INTEGRATED,
    "classic": ManagedPipelineMode.CLASSIC,
}

# IIS omits an attribute that holds its default value, so an absent managedRuntimeVersion means
# v4.0 while one that is present and empty means "No Managed Code" — the setting every .NET Core
# and Node pool uses. Collapsing the two mislabels every such pool on the server.
_DEFAULT_MANAGED_RUNTIME = "v4.0"


def parse_sites(iis_raw: Mapping[str, Any]) -> tuple[tuple[IisSite, ...], tuple[PortClaim, ...]]:
    """
    Parse every site, and harvest the loopback ports their configurations claim.

    The two come back together because a proxy target exists only in the raw `web.config` block:
    `WebConfigInfo` has no field for one, so the claim has to be built while the raw node is
    still in hand. Losing it would lose the only record of a port that appears in no binding, no
    socket table, and no HTTP.sys table.

    TAGS: iis, site, proxy-target, port-conflict, parsing
    """
    sites: list[IisSite] = []
    claims: list[PortClaim] = []
    for index, node in enumerate(objects(iis_raw, "sites", context="iis")):
        context = f"iis.sites[{index}]"
        name = text(node, "name", context=context)
        state = run_state(text(node, "state", context=context, default="unknown"))
        physical_path = text(node, "physicalPath", context=context)
        web_config_raw = mapping(node, "webConfig", context=context)
        facts = _hosting_facts(web_config_raw, context=context)

        sites.append(
            IisSite(
                name=name,
                id=integer(node, "id", context=context),
                state=state,
                physical_path=physical_path,
                app_pool_name=text(node, "appPool", context=context),
                bindings=tuple(
                    _parse_binding(entry, context=context)
                    for entry in objects(node, "bindings", context=context)
                ),
                applications=_parse_applications(node, context=context),
                web_config=_parse_web_config(web_config_raw, facts, physical_path, context=context),
            )
        )
        claims.extend(_proxy_claims(facts, name, state))
    return tuple(sites), tuple(claims)


def _parse_binding(node: Mapping[str, Any], *, context: str) -> Binding:
    """
    Parse one IIS binding, including the ones that have no `ip:port:host` form at all.

    A `net.tcp` or `net.msmq` binding uses a different information format entirely, so the
    collector leaves its port null. Port 0 is recorded rather than dropping the binding: no real
    binding uses port 0, the raw string is preserved for a human, and the port union skips it.

    TAGS: binding, iis, ssl, sni, parsing
    """
    raw_information = text(node, "bindingInformation", context=context)
    flags = integer(node, "sslFlags", context=context)
    try:
        ssl_flags = SslFlags(flags)
    except ValueError:
        # An unrecognised flag combination is read as IP-based, which is the conservative
        # reading: the SNI check refuses an IP-based binding on 443 rather than allowing it.
        ssl_flags = SslFlags.IP_BASED
    return Binding(
        protocol=text(node, "protocol", context=context, default="http"),
        ip=text(node, "ip", context=context, default="*"),
        port=max(integer(node, "port", context=context), 0),
        host_header=text(node, "hostHeader", context=context),
        ssl_flags=ssl_flags,
        certificate_thumbprint=text(node, "certThumbprint", context=context).replace(" ", ""),
        raw=raw_information,
    )


def _parse_applications(node: Mapping[str, Any], *, context: str) -> tuple[IisApplication, ...]:
    """
    Parse a site's applications and attach each virtual directory to the one that owns it.

    The collector reports virtual directories in a flat site-level list whose paths are already
    combined with their application's path, so they are matched back by that path. Anything that
    matches no application is attached to the root, where it is at least visible to the
    path-overlap check rather than silently dropped.

    TAGS: application, virtual-directory, iis, path-overlap, parsing
    """
    applications = objects(node, "applications", context=context)
    known = {_url_path(text(app, "path", context=context, default="/")) for app in applications}

    buckets: dict[str, list[VirtualDirectory]] = {}
    for entry in objects(node, "vdirs", context=context):
        path = text(entry, "path", context=context, default="/")
        key = _url_path(path)
        buckets.setdefault(key if key in known else "/", []).append(
            VirtualDirectory(path=path, physical_path=text(entry, "physicalPath", context=context))
        )

    parsed: list[IisApplication] = []
    for app in applications:
        path = text(app, "path", context=context, default="/")
        parsed.append(
            IisApplication(
                path=path,
                app_pool_name=text(app, "appPool", context=context),
                physical_path=text(app, "physicalPath", context=context),
                virtual_directories=tuple(buckets.get(_url_path(path), ())),
            )
        )
    return tuple(parsed)


def _hosting_facts(web_config_raw: Mapping[str, Any], *, context: str) -> HostingFacts:
    """
    Reduce the raw `webConfig` block to the facts the classifier reasons over.

    The handler signature joins each handler's name, `modules` and `scriptProcessor`, because the
    module attribute is frequently the only place the giveaway appears — an ASP.NET Core site's
    handler is often named for the extension it maps.

    TAGS: web-config, handler, hosting-pattern, proxy-target, parsing
    """
    handlers: list[str] = []
    signature: list[str] = []
    for entry in objects(web_config_raw, "handlers", context=context):
        handlers.append(text(entry, "name", context=context))
        signature.append(
            " ".join(
                (
                    text(entry, "name", context=context),
                    text(entry, "modules", context=context),
                    text(entry, "scriptProcessor", context=context),
                )
            )
        )

    targets: list[ProxyTarget] = []
    for entry in objects(web_config_raw, "proxyTargets", context=context):
        targets.append(
            ProxyTarget(
                url=text(entry, "url", context=context),
                host=text(entry, "host", context=context),
                port=integer(entry, "port", context=context),
                source=text(entry, "source", context=context, default="rewrite"),
            )
        )

    return HostingFacts(
        present=flag(web_config_raw, "present", context=context, default=False),
        parse_error=text(web_config_raw, "parseError", context=context),
        handlers=tuple(name for name in handlers if name),
        handler_signature=" ".join(signature),
        proxy_targets=tuple(targets),
        reported_pattern=text(web_config_raw, "hostingPattern", context=context),
    )


def _parse_web_config(
    web_config_raw: Mapping[str, Any],
    facts: HostingFacts,
    physical_path: str,
    *,
    context: str,
) -> WebConfigInfo | None:
    """
    Build the site's `web.config` facts, or None when the collector reported nothing at all.

    `has_rewrite_rules` is a lower bound by construction: the collector reports only rewrite
    actions that target an absolute URL, so a site whose rules all rewrite locally reads as
    False here. The field is used to explain a proxy classification, never to decide one.

    `environment_variables` carries the single variable the contract exposes — the fixed `PORT`
    an httpPlatform block declares. A block using `%HTTP_PLATFORM_PORT%` contributes nothing on
    purpose: that port is assigned per worker and cannot be reserved.

    TAGS: web-config, httpplatform, hosting-pattern, environment, parsing
    """
    if not web_config_raw:
        return None
    platform = mapping(web_config_raw, "httpPlatform", context=context)
    env_port = integer(platform, "envPort", context=context)
    environment = (("PORT", str(env_port)),) if env_port > 0 else ()
    return WebConfigInfo(
        path=f"{physical_path.rstrip(chr(92))}\\web.config" if physical_path else "",
        exists=facts.present,
        handlers=facts.handlers,
        has_rewrite_rules=any(target.source == "rewrite" for target in facts.proxy_targets),
        process_path=text(platform, "processPath", context=context),
        arguments=text(platform, "arguments", context=context),
        detected_pattern=classify_hosting_pattern(facts),
        environment_variables=environment,
    )


def _proxy_claims(facts: HostingFacts, site_name: str, state: RunState) -> list[PortClaim]:
    """
    Turn a site's loopback proxy targets into port claims owned by that site.

    The owner state travels with the claim, which is what makes a stopped reverse proxy readable
    as a reservation rather than a live conflict — while still reserving the port, because
    starting the site is one click away and the backend it forwards to may already be running.

    TAGS: proxy-target, port-conflict, stopped-site, reverse-proxy
    """
    claims: list[PortClaim] = []
    for target in facts.local_proxy_targets:
        scheme, separator, _ = target.url.partition("://")
        claims.append(
            PortClaim(
                port=target.port,
                source=PortSource.IIS_BINDING,
                ip=target.host or "localhost",
                protocol=scheme.lower() if separator else "http",
                owner=site_name,
                owner_state=state,
                detail=proxy_target_detail(target),
            )
        )
    return claims


def parse_app_pool(node: Mapping[str, Any]) -> AppPool:
    """
    Parse one application pool, preserving the empty `managedRuntimeVersion`.

    TAGS: app-pool, no-managed-code, pipeline-mode, iis, parsing
    """
    runtime = (
        text(node, "managedRuntimeVersion", context="iis.appPools")
        if "managedRuntimeVersion" in node
        else _DEFAULT_MANAGED_RUNTIME
    )
    mode = text(node, "managedPipelineMode", context="iis.appPools").strip().lower()
    return AppPool(
        name=text(node, "name", context="iis.appPools"),
        state=run_state(text(node, "state", context="iis.appPools", default="unknown")),
        managed_runtime_version=runtime,
        pipeline_mode=_PIPELINE_MODES.get(mode, ManagedPipelineMode.UNKNOWN),
        identity_type=text(node, "identityType", context="iis.appPools"),
        identity_username=text(node, "userName", context="iis.appPools"),
        enable_32bit=flag(node, "enable32BitAppOnWin64", context="iis.appPools", default=False),
    )


def parse_global_modules(iis_raw: Mapping[str, Any]) -> tuple[GlobalModule, ...]:
    """
    Parse the server-level native module registrations, including each image's file version.

    `version` is absent from older collector output and from any module whose DLL could not be
    read, and the empty string it defaults to means *not determined* — never *old*. The
    `module-httpplatform` check skips its minimum-version comparison on an empty value rather
    than treating it as a low number.

    TAGS: global-module, iis, httpplatform, version, parsing
    """
    return tuple(
        GlobalModule(
            name=text(entry, "name", context="iis.globalModules"),
            image=text(entry, "image", context="iis.globalModules"),
            version=text(entry, "version", context="iis.globalModules"),
        )
        for entry in objects(iis_raw, "globalModules", context="iis")
    )


def parse_arr(iis_raw: Mapping[str, Any]) -> ArrState:
    """
    Parse Application Request Routing's installed and proxy-enabled state.

    TAGS: arr, iis, reverse-proxy, parsing
    """
    arr_raw = mapping(iis_raw, "arr", context="iis")
    return ArrState(
        installed=flag(arr_raw, "installed", context="iis.arr", default=False),
        proxy_enabled=flag(arr_raw, "proxyEnabled", context="iis.arr", default=False),
    )


def _url_path(path: str) -> str:
    """
    Normalise an IIS application or virtual-directory path for comparison.

    TAGS: application, virtual-directory, normalization
    """
    return "/" + path.strip().strip("/").lower()

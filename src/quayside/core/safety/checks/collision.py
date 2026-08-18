"""
Collision checks: would this deployment take something that already belongs to someone else?

The six checks here are the ones that earn the project its premise. Every other group answers
"can we work here"; these answer "will we break what is already running". They are also the group
most likely to produce a FAIL on a real server, which is the point — a crowded box is exactly
where a deployment tool should be hardest to satisfy.

The recurring theme is that *absence of evidence is not evidence of absence*. A stopped site holds
no listener but owns its port. A reverse-proxied app's loopback port appears in no IIS binding. A
site that exists but is not in the ownership registry is not ours merely because the name matches
what we wanted. Each check below is written to treat the unobserved as occupied.

TAGS: safety, preflight, safety-check, port-conflict, binding, sni, certificate, path-overlap
LINKS:
- src/quayside/core/safety/checks/base.py — the contract these implement
- src/quayside/core/inventory/registry.py — PortRegistry, the four-source union these consume
- src/quayside/core/safety/ownership.py — decides whether an existing name is ours
- docs/safety-model.md — section 3, "Collision", including why each source is load-bearing
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from quayside.core.inventory import build_port_registry
from quayside.core.models import (
    Binding,
    BindingRequest,
    CheckResult,
    PortSource,
    SslFlags,
    is_path_within,
    normalize_windows_path,
)
from quayside.core.safety.checks.base import CheckContext, fail, passed, warn

__all__ = [
    "CERT_EXPIRY_WARN_DAYS",
    "check_binding_uniqueness",
    "check_cert_available",
    "check_physical_path_overlap",
    "check_port_conflict_union",
    "check_site_name_collision",
    "check_sni_only",
]

CERT_EXPIRY_WARN_DAYS = 30
HTTPS_PORT = 443

# Roots under which many unrelated sites conventionally live. A sibling here is legal but worth
# flagging, because a deletion typo in that neighbourhood is expensive.
SHARED_PARENTS = (r"c:\inetpub\wwwroot", r"c:\inetpub", r"c:\sites")


def _normalized(value: str | None) -> str:
    """
    Casefolded, trimmed comparison form for a Windows identifier.

    TAGS: normalization, comparison
    """
    return (value or "").strip().casefold()


def check_site_name_collision(context: CheckContext) -> CheckResult:
    """
    The proposed site name must be free, or already ours.

    Existing-and-ours is a PASS: that is a redeploy, and the plan updates in place. Existing-and-
    not-ours is a FAIL with no override, because the alternative is silently reconfiguring
    somebody's site because it happened to be called what we wanted.

    Stopped sites count. A name is taken whether or not the site is currently running.

    TAGS: safety, preflight, site, ownership-registry, stopped-site
    """
    wanted = _normalized(context.spec.site_name)
    if not wanted:
        return fail("site-name-collision", "The deployment specifies no site name.")

    exact = [site for site in context.snapshot.sites if _normalized(site.name) == wanted]
    if exact:
        site = exact[0]
        if context.ownership.owns_site(site.name):
            return passed(
                "site-name-collision",
                f"Site {site.name!r} already exists and is managed by this tool; it will be "
                "updated in place.",
                evidence={"site": site.name, "state": str(site.state), "owned": "true"},
            )
        return fail(
            "site-name-collision",
            f"A site named {site.name!r} already exists and was not created by this tool.",
            evidence={
                "site": site.name,
                "state": str(site.state),
                "physicalPath": site.physical_path or "(none)",
            },
            remediation=(
                "Choose a different site name, or adopt the existing site explicitly through the "
                "EXISTING_SITE_ADOPTION gate. quayside will not reconfigure a site it did not "
                "create."
            ),
        )

    # A name differing only by case or surrounding whitespace is almost always somebody about to
    # create a second site by accident; IIS treats the two as distinct.
    near = [
        site.name
        for site in context.snapshot.sites
        if _normalized(site.name).replace(" ", "") == wanted.replace(" ", "")
    ]
    if near:
        return warn(
            "site-name-collision",
            f"An existing site differs from {context.spec.site_name!r} only by case or spacing.",
            evidence={"existing": ", ".join(near)},
            remediation=(
                "IIS treats these as separate sites. Confirm you did not mean to redeploy the "
                "existing one."
            ),
        )

    return passed(
        "site-name-collision",
        f"No site named {context.spec.site_name!r} exists.",
        evidence={"sitesOnServer": str(len(context.snapshot.sites))},
    )


def _binding_triple(binding: Binding | BindingRequest) -> tuple[str, int, str]:
    """
    The `(ip, port, hostHeader)` identity IIS uses to decide whether two bindings collide.

    TAGS: binding, normalization, comparison
    """
    ip = (getattr(binding, "ip", "") or "*").strip() or "*"
    port = int(getattr(binding, "port", 0) or 0)
    return (ip, port, _normalized(getattr(binding, "host_header", "")))


def check_binding_uniqueness(context: CheckContext) -> CheckResult:
    """
    Each planned binding's exact IP:port:hostHeader triple must be unused.

    A duplicate triple does not fail at creation — it fails when the site is *started*, with event
    15005, which means a deploy could appear to succeed and leave a site that will not come up.
    Stopped sites are included for the same reason as everywhere else.

    TAGS: safety, preflight, binding, port-conflict, stopped-site, iis
    """
    requested = context.spec.bindings or ()
    if not requested:
        return warn("binding-uniqueness", "The deployment requests no bindings.")

    existing: dict[tuple[str, int, str], str] = {}
    wildcards: list[tuple[int, str]] = []
    for site in context.snapshot.sites:
        owned = context.ownership.owns_site(site.name)
        for binding in site.bindings:
            triple = _binding_triple(binding)
            if not owned:
                existing.setdefault(triple, site.name)
            if not triple[2]:
                wildcards.append((triple[1], site.name))

    conflicts = [
        f"{ip}:{port}:{host or '(any host)'} is bound by {existing[(ip, port, host)]}"
        for ip, port, host in (_binding_triple(request) for request in requested)
        if (ip, port, host) in existing
    ]
    if conflicts:
        return fail(
            "binding-uniqueness",
            "A requested binding is already in use by another site.",
            evidence={f"conflict{index}": text for index, text in enumerate(conflicts, 1)},
            remediation=(
                "IIS accepts a duplicate binding at creation and refuses it at site start, so "
                "this would produce a site that cannot come up. Change the host header or port."
            ),
        )

    shadowing = [
        f"{owner} binds *:{port}: with no host header"
        for port, owner in wildcards
        if port in {int(request.port) for request in requested}
    ]
    if shadowing:
        return warn(
            "binding-uniqueness",
            "Another site holds a host-header-less binding on a port this deployment uses.",
            evidence={f"wildcard{index}": text for index, text in enumerate(shadowing, 1)},
            remediation=(
                "IIS prefers the more specific host header, so this normally works — but the "
                "wildcard site will receive any request whose Host does not match ours."
            ),
        )

    return passed(
        "binding-uniqueness",
        f"All {len(requested)} requested binding(s) are unused.",
    )


def check_port_conflict_union(context: CheckContext) -> CheckResult:
    """
    Every requested port must be free across all four ownership sources.

    No single source is sufficient, and the check is only as good as the weakest one:
    IIS bindings miss non-IIS listeners; HTTP.sys URL groups are the only way to attribute a
    kernel-held port to a process; URL ACLs record reservations that frequently outlive their
    software; and the TCP listener table cannot attribute anything behind HTTP.sys, which shows up
    as PID 4.

    A **stale reservation is a WARN, not a FAIL** — treating years-old debris as fatal would block
    deploys for no safety benefit, and the operator can see it and decide.

    TAGS: safety, preflight, port-conflict, http-sys, url-acl, tcp-listener, stale-reservation
    """
    requested = sorted({int(request.port) for request in (context.spec.bindings or ())})
    if not requested:
        return warn("port-conflict-union", "The deployment requests no ports.")

    registry = build_port_registry(
        context.snapshot, excluded_ranges=context.excluded_port_ranges
    )
    hard: list[str] = []
    stale: list[str] = []

    for port in requested:
        excluded = registry.excluded_range_for(port)
        if excluded is not None:
            low, high = excluded
            hard.append(
                f"{port} falls inside the reserved TCP range {low}-{high}, which Windows will "
                "refuse to bind with no useful error"
            )
            continue

        claims = registry.claims_for(port)
        owning = [
            claim
            for claim in claims
            if not (
                claim.source is PortSource.IIS_BINDING
                and context.ownership.owns_site(claim.owner or "")
            )
        ]
        if not owning:
            continue

        live = [claim for claim in owning if claim.source is not PortSource.URL_ACL]
        if live:
            for claim in live:
                owner = claim.owner or "(unattributed)"
                state = f", {claim.owner_state}" if claim.owner_state else ""
                hard.append(f"{port} is held by {owner}{state} via {claim.source.value}")
        else:
            stale.append(
                f"{port} is reserved by a URL ACL ({owning[0].owner or 'unknown'}) with nothing "
                "listening"
            )

    if hard:
        return fail(
            "port-conflict-union",
            "A requested port is already claimed.",
            evidence={f"conflict{index}": text for index, text in enumerate(hard, 1)},
            remediation=(
                "Choose a different port. A stopped site still owns its binding and reclaims the "
                "port the moment somebody starts it, so 'nothing is listening' is not 'free'."
            ),
        )

    if stale:
        return warn(
            "port-conflict-union",
            "A requested port carries a stale HTTP.sys reservation.",
            evidence={f"reservation{index}": text for index, text in enumerate(stale, 1)},
            remediation=(
                "Nothing is listening, so the bind will most likely succeed. The reservation is "
                "usually debris from uninstalled software."
            ),
        )

    return passed(
        "port-conflict-union",
        f"Port(s) {', '.join(str(port) for port in requested)} are free across all four sources.",
        evidence={"sourcesChecked": "IIS bindings, HTTP.sys URL groups, URL ACLs, TCP listeners"},
    )


def check_sni_only(context: CheckContext) -> CheckResult:
    """
    Every planned 443 binding must use SNI, and the machine-wide certificate binding is untouchable.

    `sslFlags=0` on 443 claims the shared TLS endpoint for the address. Every other HTTPS site on
    the machine would then be served this deployment's certificate, producing name-mismatch errors
    across sites that were working a minute earlier. This is the single most damaging thing a
    deployment can do to a shared server, and it looks entirely routine in a config file.

    TAGS: safety, preflight, sni, ssl, certificate, binding, http-sys
    """
    https = [
        request
        for request in (context.spec.bindings or ())
        if int(request.port) == HTTPS_PORT or _normalized(request.protocol) == "https"
    ]
    if not https:
        return passed("sni-only", "No HTTPS bindings are requested.")

    ip_based = [
        request
        for request in https
        if int(getattr(request, "ssl_flags", 0) or 0) & int(SslFlags.SNI) == 0
    ]
    if ip_based:
        return fail(
            "sni-only",
            "A requested HTTPS binding is IP-based rather than SNI.",
            evidence={
                f"binding{index}": f"{request.ip or '*'}:{request.port}:"
                f"{request.host_header or '(any host)'} sslFlags={request.ssl_flags}"
                for index, request in enumerate(ip_based, 1)
            },
            remediation=(
                "Set sslFlags=1 (SNI). An IP-based binding on 443 takes over TLS for every site "
                "on this machine, which would serve this certificate to all of them."
            ),
        )

    # An IP-based binding is one registered against an address rather than a hostname, so it is
    # identified by having an ip_port and no host_name.
    foreign_ip_based = [
        binding
        for binding in context.snapshot.ssl_bindings
        if not (binding.host_name or "").strip()
        and str(binding.ip_port or "").strip().endswith(":443")
    ]
    if foreign_ip_based:
        return warn(
            "sni-only",
            "An IP-based certificate binding already exists on port 443.",
            evidence={
                f"binding{index}": str(binding.ip_port or "")
                for index, binding in enumerate(foreign_ip_based, 1)
            },
            remediation=(
                "This deployment uses SNI and will not disturb it, but the existing binding is "
                "the machine-wide TLS default and constrains what else can be added."
            ),
        )

    return passed("sni-only", f"All {len(https)} HTTPS binding(s) use SNI.")


def check_cert_available(context: CheckContext) -> CheckResult:
    """
    A usable certificate must exist for every requested HTTPS host.

    Usable means four things at once: it matches the host, it has a private key, it has not
    expired, and it is where HTTP.sys can find it. A certificate failing any one of them produces
    a site that starts and then serves TLS errors, which is worse than a deploy that refused.

    TAGS: safety, preflight, certificate, ssl, sni, expiry
    """
    https_hosts = {
        _normalized(request.host_header)
        for request in (context.spec.bindings or ())
        if int(request.port) == HTTPS_PORT and request.host_header
    }
    if not https_hosts:
        return passed("cert-available", "No HTTPS bindings require a certificate.")

    now = datetime.now(timezone.utc)
    soon = now + timedelta(days=CERT_EXPIRY_WARN_DAYS)
    missing: list[str] = []
    warnings: list[str] = []

    for host in sorted(https_hosts):
        candidates = [
            certificate
            for certificate in context.snapshot.certificates
            if host in {_normalized(name) for name in certificate.dns_names}
            or _normalized(certificate.subject).endswith(f"cn={host}")
        ]
        if not candidates:
            missing.append(f"no certificate matches {host}")
            continue

        usable = [certificate for certificate in candidates if certificate.has_private_key]
        if not usable:
            missing.append(f"the certificate for {host} has no private key")
            continue

        best = max(usable, key=lambda certificate: certificate.not_after or now)
        expiry = best.not_after
        if expiry is None:
            warnings.append(f"the certificate for {host} reports no expiry date")
            continue

        expiry = expiry if expiry.tzinfo else expiry.replace(tzinfo=timezone.utc)
        if expiry <= now:
            missing.append(f"the certificate for {host} expired on {expiry.date().isoformat()}")
        elif expiry <= soon:
            days = (expiry - now).days
            warnings.append(f"the certificate for {host} expires in {days} day(s)")

    if missing:
        return fail(
            "cert-available",
            "A requested HTTPS host has no usable certificate.",
            evidence={f"host{index}": text for index, text in enumerate(missing, 1)},
            remediation=(
                "Install a certificate covering the host into LocalMachine\\My or "
                "LocalMachine\\WebHosting, with its private key, before deploying over HTTPS."
            ),
        )

    if warnings:
        return warn(
            "cert-available",
            "A certificate for a requested host needs attention.",
            evidence={f"host{index}": text for index, text in enumerate(warnings, 1)},
            remediation=(
                "Renew before it lapses; the site serves TLS errors the moment it does."
            ),
        )

    return passed(
        "cert-available",
        f"A valid certificate exists for {len(https_hosts)} HTTPS host(s).",
    )


def check_physical_path_overlap(context: CheckContext) -> CheckResult:
    """
    The deploy root must not overlap any other site's content.

    Nesting in either direction is a FAIL. If our root contains theirs, our cleanup step can
    delete their site. If theirs contains ours, their site can serve our source — including
    `.env` files and anything else under the deploy root.

    A *sibling* under a conventional shared parent is a WARN: legal and common, but it is the
    neighbourhood where a mistyped delete path is expensive.

    TAGS: safety, preflight, path-overlap, traversal, filesystem, iis
    """
    target = normalize_windows_path(str(context.spec.deploy_root))
    if not target:
        return fail("physical-path-overlap", "The deployment specifies no deploy root.")

    overlaps: list[str] = []
    for site in context.snapshot.sites:
        if context.ownership.owns_site(site.name):
            continue
        for label, raw in _site_paths(site):
            other = normalize_windows_path(raw)
            if not other:
                continue
            if other == target:
                overlaps.append(f"{site.name} {label} is the same path")
            elif is_path_within(target, other):
                overlaps.append(f"{site.name} {label} ({other}) contains the deploy root")
            elif is_path_within(other, target):
                overlaps.append(f"{site.name} {label} ({other}) is inside the deploy root")

    if overlaps:
        return fail(
            "physical-path-overlap",
            "The deploy root overlaps content belonging to another site.",
            evidence={f"overlap{index}": text for index, text in enumerate(overlaps, 1)},
            remediation=(
                "Choose a deploy root that shares no ancestry with another site. Nested roots let "
                "one site serve another's source, and let a cleanup step delete it."
            ),
        )

    parent = target.rsplit("\\", 1)[0] if "\\" in target else target
    if parent in SHARED_PARENTS:
        neighbours = sum(
            1
            for site in context.snapshot.sites
            if normalize_windows_path(site.physical_path or "").startswith(parent + "\\")
        )
        if neighbours:
            return warn(
                "physical-path-overlap",
                f"The deploy root is a sibling of {neighbours} other site(s) under {parent}.",
                evidence={"sharedParent": parent, "neighbours": str(neighbours)},
                remediation=(
                    "Legal and common, but a mistyped delete path in this directory reaches "
                    "other people's sites. A dedicated root outside the shared parent is safer."
                ),
            )

    return passed("physical-path-overlap", f"The deploy root {target} overlaps no other site.")


def _site_paths(site: object) -> list[tuple[str, str]]:
    """
    Every physical path one site occupies: its root, its applications, and its virtual directories.

    Applications and virtual directories are included because a site's content is not only its
    root — a nested application under someone else's site is still their content.

    TAGS: iis, path, site, virtual-directory, iteration
    """
    paths: list[tuple[str, str]] = []
    root = getattr(site, "physical_path", "") or ""
    if root:
        paths.append(("root", root))
    for application in getattr(site, "applications", ()) or ():
        candidate = getattr(application, "physical_path", "") or ""
        if candidate:
            paths.append((f"application {getattr(application, 'path', '')}", candidate))
    # Virtual directories hang off each application, not off the site. Reading them from the
    # site yielded nothing, so their paths were never compared — a hole in a check whose whole
    # job is finding overlapping content.
    for application in getattr(site, "applications", ()) or ():
        for vdir in getattr(application, "virtual_directories", ()) or ():
            candidate = getattr(vdir, "physical_path", "") or ""
            if candidate:
                paths.append((f"virtual directory {getattr(vdir, 'path', '')}", candidate))
    return paths

"""
Which hosting pattern a site already uses, and what that says about who may touch it.

The classification is *ordered*, not scored, and the order is the whole point. A site can carry
evidence for more than one pattern at once — a .NET Core application with a rewrite rule in front
of it looks like a reverse proxy if you check for proxies first — so the rules are tried in a
fixed sequence that resolves ambiguity towards "this belongs to someone else". The same order is
implemented server-side in the collector; the two must agree, because the collector sees XML
elements that do not survive into the JSON and this module sees nothing else.

The second job here is the loopback port a site's configuration implies. A reverse-proxied site
that is stopped still owns the port its rewrite rule points at, and nothing in the IIS binding
table, the socket table, or the HTTP.sys tables mentions that port at all. Harvesting it is the
only way a deployment avoids landing on top of a neighbour that happens to be down.

TAGS: hosting-pattern, iis, web-config, handler, httpplatform, iisnode, arr, proxy-target
LINKS:
- src/quayside/core/inventory/parser.py — fills HostingFacts out of the collector's webConfig block
- src/quayside/core/inventory/ports.py — turns the harvested targets into port claims
- scripts/collect/30-iis.ps1 — the server-side classifier this mirrors, in the same order
- docs/inventory-schema.md — the hostingPattern table and what each value means for the tool
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from quayside.core.models import HostingPattern, PortClaim

__all__ = [
    "ADOPTABLE_PATTERNS",
    "ASPNETCORE_SIGNATURES",
    "CLASSIFICATION_ORDER",
    "HTTPPLATFORM_SIGNATURES",
    "IISNODE_SIGNATURES",
    "LOOPBACK_HOST_NAMES",
    "PROXY_TARGET_DETAIL_PREFIX",
    "REPORTED_PATTERNS",
    "HostingFacts",
    "ProxyTarget",
    "adoption_blocker",
    "classify_hosting_pattern",
    "describe_pattern",
    "is_adoptable",
    "is_proxy_target_claim",
    "pattern_from_reported",
    "proxy_target_detail",
]

# Hostnames that resolve to this machine without a DNS lookup. Anything else in a rewrite target
# is another host entirely and claims no port here.
LOOPBACK_HOST_NAMES = frozenset({"localhost", "localhost.localdomain"})

# Every port claim harvested from a site's configuration carries this prefix in its detail, which
# is how the port registry tells a proxy target apart from an ordinary IIS binding. PortSource has
# four members because the collector has four independent tables; a proxy target is a fifth *kind*
# of claim riding on the IIS-configuration source, and the marker is the seam between them.
PROXY_TARGET_DETAIL_PREFIX = "proxy-target: "

# Matched case-insensitively against the handler fingerprint (name + modules + scriptProcessor),
# because the handler that gives a site away is often named something generic while its `modules`
# attribute names the real module.
ASPNETCORE_SIGNATURES = ("aspnetcore",)
HTTPPLATFORM_SIGNATURES = ("httpplatform",)
IISNODE_SIGNATURES = ("iisnode",)

# The wire spellings the collector emits, hyphenated, mapped onto the enum's underscored members.
REPORTED_PATTERNS = {
    "aspnetcore": HostingPattern.ASPNETCORE,
    "httpplatform": HostingPattern.HTTPPLATFORM,
    "iisnode": HostingPattern.IISNODE,
    "arr-proxy": HostingPattern.ARR_PROXY,
    "arr_proxy": HostingPattern.ARR_PROXY,
    "static-managed": HostingPattern.STATIC_MANAGED,
    "static_managed": HostingPattern.STATIC_MANAGED,
    "unknown": HostingPattern.UNKNOWN,
}

# The order the rules are tried in. Each entry is documented in `classify_hosting_pattern`; the
# tuple is public so a test can assert the order rather than infer it from behaviour.
CLASSIFICATION_ORDER = (
    HostingPattern.ASPNETCORE,
    HostingPattern.HTTPPLATFORM,
    HostingPattern.IISNODE,
    HostingPattern.ARR_PROXY,
    HostingPattern.STATIC_MANAGED,
)

_HANDLER_SIGNATURES = {
    HostingPattern.ASPNETCORE: ASPNETCORE_SIGNATURES,
    HostingPattern.HTTPPLATFORM: HTTPPLATFORM_SIGNATURES,
    HostingPattern.IISNODE: IISNODE_SIGNATURES,
}

# Only a site this tool already deploys can be adopted. Everything else — including UNKNOWN — is
# treated as somebody else's, which is the conservative reading and the only safe one.
ADOPTABLE_PATTERNS = (HostingPattern.HTTPPLATFORM,)

_ADOPTION_BLOCKERS = {
    HostingPattern.ASPNETCORE: (
        "the site is an ASP.NET Core application, which is unmistakably someone else's"
    ),
    HostingPattern.IISNODE: (
        "the site is hosted by iisnode, which is unmaintained upstream; this tool detects it "
        "and never deploys onto it or converts it"
    ),
    HostingPattern.ARR_PROXY: (
        "the site is a reverse proxy in front of a service this tool did not start"
    ),
    HostingPattern.STATIC_MANAGED: (
        "the site serves static or classic managed content and is not a Node deployment"
    ),
    HostingPattern.UNKNOWN: (
        "the site's web.config could not be read, so what it owns is unknown; an unreadable "
        "site is assumed to own resources rather than assumed to be empty"
    ),
}

_PATTERN_DESCRIPTIONS = {
    HostingPattern.ASPNETCORE: "ASP.NET Core (AspNetCoreModule)",
    HostingPattern.HTTPPLATFORM: "Node behind HttpPlatformHandler",
    HostingPattern.IISNODE: "Node behind iisnode (legacy)",
    HostingPattern.ARR_PROXY: "reverse proxy to a local port",
    HostingPattern.STATIC_MANAGED: "static or classic managed content",
    HostingPattern.UNKNOWN: "unknown — no readable web.config",
}


@dataclass(frozen=True, slots=True)
class ProxyTarget:
    """
    One origin a site forwards requests to, harvested from its `web.config`.

    A target on this machine is a port claim nothing else reports. A target on another host is
    not: it tells us where the site sends traffic and costs us no local port, so the two cases
    are separated by `claims_local_port` rather than by the caller remembering to check.

    TAGS: proxy-target, reverse-proxy, rewrite, port-conflict, value-object
    """

    url: str
    host: str
    port: int
    source: str = "rewrite"

    @property
    def is_loopback(self) -> bool:
        """
        True when the target host is this machine.

        Literal addresses are judged by the standard library rather than by a `127.` prefix
        test, so `127.0.0.53` and `::1` are both recognised and `127.0.0.1.example.com` is not.

        TAGS: proxy-target, normalization, port-conflict
        """
        name = self.host.strip().strip("[]").lower()
        if not name:
            return False
        if name in LOOPBACK_HOST_NAMES:
            return True
        try:
            return ipaddress.ip_address(name).is_loopback
        except ValueError:
            return False

    @property
    def claims_local_port(self) -> bool:
        """
        True when this target reserves a port on the server being surveyed.

        TAGS: proxy-target, port-conflict, reverse-proxy
        """
        return self.is_loopback and 0 < self.port <= 65535

    @property
    def label(self) -> str:
        """
        The target as one line for a conflict table.

        TAGS: proxy-target, presentation
        """
        return f"{self.url} (from {self.source})"


@dataclass(frozen=True, slots=True)
class HostingFacts:
    """
    Everything the collector could say about one `web.config`, in the shape the rules need.

    `handler_signature` is kept alongside `handlers` because the giveaway is frequently not the
    handler's name: an ASP.NET Core site's handler is often named for the extension it maps
    while its `modules` attribute names AspNetCoreModuleV2. Classifying on names alone misses it.

    TAGS: web-config, hosting-pattern, handler, value-object
    """

    present: bool = False
    parse_error: str = ""
    handlers: tuple[str, ...] = ()
    handler_signature: str = ""
    proxy_targets: tuple[ProxyTarget, ...] = ()
    reported_pattern: str = ""

    @property
    def haystack(self) -> str:
        """
        Handler names and attributes as one lowercase string to search for signatures.

        TAGS: web-config, handler, normalization
        """
        return " ".join((*self.handlers, self.handler_signature)).lower()

    @property
    def reported(self) -> HostingPattern | None:
        """
        The collector's own verdict, or None when it said nothing this build understands.

        TAGS: web-config, hosting-pattern, version
        """
        return pattern_from_reported(self.reported_pattern)

    @property
    def is_readable(self) -> bool:
        """
        True when a `web.config` exists and parsed, so an absence of evidence means something.

        TAGS: web-config, partial-data
        """
        return self.present and not self.parse_error.strip()

    @property
    def local_proxy_targets(self) -> tuple[ProxyTarget, ...]:
        """
        The subset of targets that reserve a port on this server.

        TAGS: proxy-target, port-conflict
        """
        return tuple(target for target in self.proxy_targets if target.claims_local_port)


def pattern_from_reported(value: str) -> HostingPattern | None:
    """
    Map the collector's `hostingPattern` string onto the enum, tolerating an unknown value.

    An unrecognised value is a minor schema bump — a new pattern this build has never heard of —
    and degrades to None so the local evidence decides instead of the parser raising.

    TAGS: hosting-pattern, version, defensive
    """
    return REPORTED_PATTERNS.get(value.strip().lower().replace(" ", "-"))


def _matches(pattern: HostingPattern, facts: HostingFacts) -> bool:
    """
    Decide whether one pattern's evidence is present, without regard to the others.

    Two independent sources count. Handler evidence is what this build can see for itself. The
    collector's reported value is what it saw and could not pass on: `<aspNetCore>`,
    `<httpPlatform>` and `<iisnode>` are configuration *elements*, not handlers, and the JSON
    contract carries no field for them — so a site configured purely through an element would
    look like plain static content here if its report were ignored.

    TAGS: hosting-pattern, handler, web-config, detection
    """
    haystack = facts.haystack
    if any(signature in haystack for signature in _HANDLER_SIGNATURES.get(pattern, ())):
        return True
    if facts.reported is pattern:
        return True
    if pattern is HostingPattern.ARR_PROXY:
        return any(target.source == "rewrite" for target in facts.proxy_targets)
    if pattern is HostingPattern.STATIC_MANAGED:
        return facts.is_readable
    return False


def classify_hosting_pattern(facts: HostingFacts) -> HostingPattern:
    """
    Decide how a site is hosted, trying the rules in a fixed and deliberate order.

    The order is `CLASSIFICATION_ORDER`, and every position in it is a decision:

    1. **aspnetcore** outranks everything. An AspNetCoreModule handler means a .NET Core
       application, which this tool will never host, adopt, or convert. Anything else it also
       looks like is irrelevant once that is known.
    2. **httpplatform** next, because it is the only pattern this tool produces. It has to beat
       `arr-proxy`: our own deployments frequently carry a rewrite rule as well, and a
       proxy-first order would make the tool refuse to recognise its own previous release.
    3. **iisnode** next. Legacy Node, detected so it can be reported and left alone.
    4. **arr-proxy** only when no handler identified the site, which is why it sits below all
       three. A rewrite action to an absolute URL is weak evidence on its own — plenty of sites
       proxy one path while hosting everything else themselves.
    5. **static-managed** when a `web.config` was read and named nothing recognisable.
    6. **unknown** otherwise: no `web.config`, or one that would not parse. Treated
       conservatively everywhere downstream — an unreadable site is assumed to own resources.

    TAGS: hosting-pattern, iis, web-config, ordering, taxonomy, detection
    LINKS:
    - scripts/collect/30-iis.ps1 — the server-side classifier that must stay in this order
    """
    for pattern in CLASSIFICATION_ORDER:
        if _matches(pattern, facts):
            return pattern
    return HostingPattern.UNKNOWN


def is_adoptable(pattern: HostingPattern) -> bool:
    """
    True when a site in this state could become one this tool manages.

    Adoption still requires an explicit typed confirmation and is journaled; this only answers
    whether asking the question is reasonable at all.

    TAGS: hosting-pattern, safety, ownership-registry
    """
    return pattern in ADOPTABLE_PATTERNS


def adoption_blocker(pattern: HostingPattern) -> str:
    """
    Why a site in this state may not be adopted, or an empty string when it may.

    Phrased as a reason rather than a code because it is shown verbatim to the operator who has
    to decide what to do instead.

    TAGS: hosting-pattern, safety, ownership-registry, presentation
    """
    if is_adoptable(pattern):
        return ""
    return _ADOPTION_BLOCKERS.get(pattern, _ADOPTION_BLOCKERS[HostingPattern.UNKNOWN])


def describe_pattern(pattern: HostingPattern) -> str:
    """
    A short human-readable name for a hosting pattern.

    TAGS: hosting-pattern, presentation
    """
    return _PATTERN_DESCRIPTIONS.get(pattern, _PATTERN_DESCRIPTIONS[HostingPattern.UNKNOWN])


def proxy_target_detail(target: ProxyTarget) -> str:
    """
    The `detail` text a port claim carries when it came from a proxy target.

    TAGS: proxy-target, port-conflict, presentation
    """
    return f"{PROXY_TARGET_DETAIL_PREFIX}{target.url} (from {target.source})"


def is_proxy_target_claim(claim: PortClaim) -> bool:
    """
    True when a port claim was harvested from a site's proxy configuration.

    TAGS: proxy-target, port-conflict, lookup
    """
    return claim.detail.startswith(PROXY_TARGET_DETAIL_PREFIX)

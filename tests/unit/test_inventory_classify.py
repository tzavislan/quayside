"""
Hosting-pattern classification, and the loopback ports a site's configuration implies.

The order the rules are tried in is the substance of this module, not an implementation detail:
a site can carry evidence for two patterns at once, and the order resolves the ambiguity towards
"this belongs to someone else". The same order is implemented server-side in the collector, so
the tests state it explicitly rather than inferring it from one example.

TAGS: unit-tests, inventory, hosting-pattern, web-config, proxy-target, port-conflict
LINKS:
- src/quayside/core/inventory/classify.py — the module under test
- scripts/collect/30-iis.ps1 — the server-side classifier that must stay in the same order
- docs/inventory-schema.md — the hostingPattern table and what each value means
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from quayside.core.inventory import (
    ADOPTABLE_PATTERNS,
    CLASSIFICATION_ORDER,
    HostingFacts,
    ProxyTarget,
    adoption_blocker,
    classify_hosting_pattern,
    describe_pattern,
    is_adoptable,
    is_proxy_target_claim,
    parse_inventory,
    pattern_from_reported,
    proxy_target_detail,
)
from quayside.core.models import HostingPattern, PortClaim, PortSource

FIXTURE = Path("tests/fixtures/inventory/crowded_server.json")


@pytest.fixture(scope="module")
def snapshot(repo_root: Path):
    document: dict[str, Any] = json.loads((repo_root / FIXTURE).read_text(encoding="utf-8"))
    return parse_inventory(document, server_profile_id="crowded")


def facts(**overrides: Any) -> HostingFacts:
    """A readable web.config with no recognisable handler, plus whatever a test overrides."""
    return HostingFacts(present=True, **overrides)


def rewrite_to(url: str, host: str, port: int) -> ProxyTarget:
    """One rewrite action pointing at an absolute URL."""
    return ProxyTarget(url=url, host=host, port=port, source="rewrite")


# ---------------------------------------------------------------------------------------
# The order, which is the whole design
# ---------------------------------------------------------------------------------------


def test_the_classification_order_is_the_documented_one() -> None:
    assert CLASSIFICATION_ORDER == (
        HostingPattern.ASPNETCORE,
        HostingPattern.HTTPPLATFORM,
        HostingPattern.IISNODE,
        HostingPattern.ARR_PROXY,
        HostingPattern.STATIC_MANAGED,
    )


def test_aspnetcore_outranks_every_other_signature() -> None:
    # A .NET Core site with a rewrite rule in front of it is still a .NET Core site, and this
    # tool will never host, adopt, or convert one.
    both = facts(
        handlers=("aspNetCore", "httpplatformhandler"),
        handler_signature="aspNetCore AspNetCoreModuleV2 httpPlatformHandler",
        proxy_targets=(rewrite_to("http://localhost:5000/", "localhost", 5000),),
    )

    assert classify_hosting_pattern(both) is HostingPattern.ASPNETCORE


def test_httpplatform_outranks_a_rewrite_rule() -> None:
    # Our own deployments frequently carry a rewrite rule as well; a proxy-first order would make
    # the tool refuse to recognise its own previous release.
    ours = facts(
        handlers=("httpPlatformHandler",),
        handler_signature="httpPlatformHandler",
        proxy_targets=(rewrite_to("http://localhost:8080/", "localhost", 8080),),
    )

    assert classify_hosting_pattern(ours) is HostingPattern.HTTPPLATFORM


def test_iisnode_is_detected_so_it_can_be_left_alone() -> None:
    legacy = facts(handlers=("iisnode",), handler_signature="iisnode")

    assert classify_hosting_pattern(legacy) is HostingPattern.IISNODE


def test_a_rewrite_to_an_absolute_url_is_a_proxy_when_no_handler_identified_the_site() -> None:
    proxy = facts(proxy_targets=(rewrite_to("http://localhost:3000/{R:1}", "localhost", 3000),))

    assert classify_hosting_pattern(proxy) is HostingPattern.ARR_PROXY


def test_a_readable_config_naming_nothing_recognisable_is_static_managed() -> None:
    static = facts(handlers=("StaticFile",))

    assert classify_hosting_pattern(static) is HostingPattern.STATIC_MANAGED


def test_an_unreadable_config_is_unknown_rather_than_assumed_empty() -> None:
    assert classify_hosting_pattern(HostingFacts()) is HostingPattern.UNKNOWN
    assert classify_hosting_pattern(facts(parse_error="unclosed tag")) is HostingPattern.UNKNOWN


# ---------------------------------------------------------------------------------------
# The two independent sources of evidence
# ---------------------------------------------------------------------------------------


def test_the_giveaway_is_read_from_the_modules_attribute_not_only_the_handler_name() -> None:
    # An ASP.NET Core site's handler is often named for the extension it maps, while its modules
    # attribute names the real module. Classifying on names alone misses it.
    disguised = facts(
        handlers=("ExtensionlessUrlHandler-Integrated-4.0",),
        handler_signature="ExtensionlessUrlHandler-Integrated-4.0 AspNetCoreModuleV2 ",
    )

    assert classify_hosting_pattern(disguised) is HostingPattern.ASPNETCORE


def test_the_collectors_own_verdict_counts_when_the_config_used_an_element() -> None:
    # <httpPlatform> is a configuration element, not a handler, and the JSON contract carries no
    # field for it — so a site configured purely that way would look like static content here.
    reported_only = facts(reported_pattern="httpplatform")

    assert classify_hosting_pattern(reported_only) is HostingPattern.HTTPPLATFORM


@pytest.mark.parametrize(
    ("reported", "expected"),
    [
        ("aspnetcore", HostingPattern.ASPNETCORE),
        ("arr-proxy", HostingPattern.ARR_PROXY),
        ("arr_proxy", HostingPattern.ARR_PROXY),
        ("Static-Managed", HostingPattern.STATIC_MANAGED),
        ("unknown", HostingPattern.UNKNOWN),
    ],
)
def test_the_wire_spellings_map_onto_the_enum(reported: str, expected: HostingPattern) -> None:
    assert pattern_from_reported(reported) is expected


def test_a_pattern_this_build_has_never_heard_of_degrades_to_local_evidence() -> None:
    # A minor schema bump adds a pattern. Raising on it would refuse a document that is otherwise
    # entirely readable.
    assert pattern_from_reported("quantum-proxy") is None
    assert classify_hosting_pattern(facts(reported_pattern="quantum-proxy")) is (
        HostingPattern.STATIC_MANAGED
    )


# ---------------------------------------------------------------------------------------
# Proxy targets: which ones cost us a local port
# ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    ["localhost", "LOCALHOST", "127.0.0.1", "127.0.0.53", "::1", "[::1]"],
)
def test_a_target_on_this_machine_claims_a_local_port(host: str) -> None:
    assert rewrite_to(f"http://{host}:5000/", host, 5000).claims_local_port is True


@pytest.mark.parametrize("host", ["example.com", "10.0.0.5", "127.0.0.1.example.com", ""])
def test_a_target_on_another_host_costs_us_nothing(host: str) -> None:
    # A literal address is judged by the standard library rather than by a "127." prefix test, so
    # 127.0.0.1.example.com is a hostname somebody else owns, not a loopback address.
    assert rewrite_to(f"http://{host}:5000/", host, 5000).claims_local_port is False


@pytest.mark.parametrize("port", [0, -1, 70000])
def test_a_target_with_an_impossible_port_claims_nothing(port: int) -> None:
    assert rewrite_to("http://localhost/", "localhost", port).claims_local_port is False


def test_only_the_local_targets_are_offered_for_reservation() -> None:
    mixed = facts(
        proxy_targets=(
            rewrite_to("http://localhost:3000/", "localhost", 3000),
            rewrite_to("http://api.partner.example:443/", "api.partner.example", 443),
        )
    )

    assert [target.port for target in mixed.local_proxy_targets] == [3000]


def test_a_proxy_claim_is_recognisable_as_one_afterwards() -> None:
    target = rewrite_to("http://localhost:3000/{R:1}", "localhost", 3000)
    claim = PortClaim(
        port=3000,
        source=PortSource.IIS_BINDING,
        owner="GammaWeb",
        detail=proxy_target_detail(target),
    )
    ordinary = PortClaim(port=80, source=PortSource.IIS_BINDING, detail="binding example.com")

    assert is_proxy_target_claim(claim) is True
    assert is_proxy_target_claim(ordinary) is False


# ---------------------------------------------------------------------------------------
# Adoption: who may be touched at all
# ---------------------------------------------------------------------------------------


def test_only_a_site_this_tool_already_deploys_may_be_adopted() -> None:
    assert ADOPTABLE_PATTERNS == (HostingPattern.HTTPPLATFORM,)
    assert is_adoptable(HostingPattern.HTTPPLATFORM) is True


@pytest.mark.parametrize(
    "pattern",
    [
        HostingPattern.ASPNETCORE,
        HostingPattern.IISNODE,
        HostingPattern.ARR_PROXY,
        HostingPattern.STATIC_MANAGED,
        HostingPattern.UNKNOWN,
    ],
)
def test_everything_else_is_someone_elses_and_says_why(pattern: HostingPattern) -> None:
    assert is_adoptable(pattern) is False
    assert adoption_blocker(pattern).strip()


def test_the_adoptable_pattern_has_no_blocker_text() -> None:
    assert adoption_blocker(HostingPattern.HTTPPLATFORM) == ""


def test_the_iisnode_refusal_says_it_is_never_converted() -> None:
    assert "never deploys onto it" in adoption_blocker(HostingPattern.IISNODE)


def test_an_unknown_site_is_assumed_to_own_resources() -> None:
    assert "assumed to own resources" in adoption_blocker(HostingPattern.UNKNOWN)


def test_every_pattern_has_a_human_readable_name() -> None:
    for pattern in HostingPattern:
        assert describe_pattern(pattern).strip()


# ---------------------------------------------------------------------------------------
# The crowded server
# ---------------------------------------------------------------------------------------


def test_the_six_proxied_sites_are_classified_as_proxies(snapshot) -> None:
    proxied = [
        site.name for site in snapshot.sites if site.hosting_pattern is HostingPattern.ARR_PROXY
    ]

    assert sorted(proxied) == [
        "AlphaApi",
        "BetaApi-Proxy",
        "BetaApp",
        "BetaGame-Proxy",
        "GammaAPI",
        "GammaWeb",
    ]


def test_a_static_site_is_not_mistaken_for_a_proxy_because_of_a_neighbour(snapshot) -> None:
    assert snapshot.site("alpha-example.com").hosting_pattern is HostingPattern.STATIC_MANAGED
    assert snapshot.site("Default Web Site").hosting_pattern is HostingPattern.STATIC_MANAGED


def test_no_site_on_this_server_may_be_adopted(snapshot) -> None:
    # Nine sites, none of them ours: every one has to be refused with a reason an operator reads.
    for site in snapshot.sites:
        assert is_adoptable(site.hosting_pattern) is False
        assert adoption_blocker(site.hosting_pattern).strip()


def test_each_proxy_claim_names_the_site_that_forwards_to_it(snapshot) -> None:
    proxied = {
        claim.port: claim.owner for claim in snapshot.port_claims if is_proxy_target_claim(claim)
    }

    assert proxied == {
        3000: "GammaWeb",
        3001: "BetaApp",
        5000: "AlphaApi",
        5050: "GammaAPI",
        5100: "BetaApi-Proxy",
        41236: "BetaGame-Proxy",
    }

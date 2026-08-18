"""
The six checks that answer "would this deployment take something that already belongs to someone".

Every assertion here is written against the same asymmetry: a wrong FAIL costs an operator one
renamed site, and a wrong PASS takes down a stranger's business. So the cases that get the most
attention are the ones where the naive answer is "free" — a stopped site that still owns its
binding, a loopback port that appears in no binding table at all, a 443 binding whose `sslFlags=0`
looks entirely routine in a config file and quietly claims TLS for the whole machine.

The crowded-server fixture was kept for exactly these. It really contains two sites both bound to
`*:80:api.alpha-example.com`, one of them stopped; six ARR-proxied sites forwarding to loopback
ports that no IIS binding mentions; and 443 bindings with `sslFlags=0` sitting beside ones with
SNI.

TAGS: unit-tests, safety, preflight, site, binding, host-header, stopped-site, port-conflict, sni
LINKS:
- src/quayside/core/safety/checks/collision.py — the module under test
- src/quayside/core/inventory/registry.py — the four-source port union port-conflict-union consumes
- src/quayside/core/safety/ownership.py — decides whether an existing name or path is already ours
- tests/fixtures/inventory/crowded_server.json — the real nine-site server these are driven from
- docs/safety-model.md — section 3, "Collision", and why each of the four port sources is needed
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from quayside.core.inventory import parse_inventory
from quayside.core.models import (
    Binding,
    BindingRequest,
    Certificate,
    CheckResult,
    DeploymentRecord,
    DeploymentSpec,
    IisSite,
    InventorySnapshot,
    PortClaim,
    PortSource,
    RunState,
    Severity,
    SslFlags,
)
from quayside.core.safety.checks.base import CheckContext
from quayside.core.safety.checks.collision import (
    check_binding_uniqueness,
    check_cert_available,
    check_physical_path_overlap,
    check_port_conflict_union,
    check_site_name_collision,
    check_sni_only,
)
from quayside.core.safety.ownership import OwnershipRegistry

SERVER = "vps-1"
DEPLOY_ROOT = Path(r"C:\sites\zavventures")

# The six loopback ports the fixture's ARR sites forward to. None of them appears in any IIS
# binding, and two unrelated NSSM services both declare PORT=3000, which is why "not in the
# binding table" is worthless as a definition of free.
PROXY_TARGET_PORTS = (3000, 3001, 5000, 5050, 5100, 41236)


@pytest.fixture(scope="module")
def snapshot(repo_root: Path) -> InventorySnapshot:
    """
    The real nine-site server, parsed once for the whole module.

    TAGS: unit-tests, fixtures, snapshot, inventory
    """
    document = json.loads(
        (repo_root / "tests" / "fixtures" / "inventory" / "crowded_server.json").read_text(
            encoding="utf-8"
        )
    )
    return parse_inventory(document, server_profile_id=SERVER)


def make_spec(
    *,
    site_name: str = "zavventures",
    deploy_root: Path = DEPLOY_ROOT,
    bindings: tuple[BindingRequest, ...] = (),
) -> DeploymentSpec:
    """
    The request under test: a new site, its root, and whatever bindings the case needs.

    TAGS: unit-tests, fixtures, deployment-spec
    """
    return DeploymentSpec(
        server_profile_id=SERVER,
        site_name=site_name,
        app_pool_name="zavventures-pool",
        deploy_root=deploy_root,
        bindings=bindings,
    )


def make_context(
    snapshot: InventorySnapshot,
    spec: DeploymentSpec | None = None,
    ownership: OwnershipRegistry | None = None,
) -> CheckContext:
    """
    A context around one snapshot, defaulting to a request that collides with nothing.

    TAGS: unit-tests, fixtures, preflight
    """
    return CheckContext(
        spec=spec or make_spec(),
        snapshot=snapshot,
        ownership=ownership or OwnershipRegistry(SERVER),
    )


def owning(
    site_name: str, *, pool: str = "zavventures-pool", root: str = str(DEPLOY_ROOT)
) -> OwnershipRegistry:
    """
    A registry that claims one site, which is how a redeploy differs from a hostile takeover.

    TAGS: unit-tests, fixtures, ownership-registry
    """
    return OwnershipRegistry(SERVER).claim(
        DeploymentRecord(
            server_profile_id=SERVER,
            site_name=site_name,
            app_pool_name=pool,
            deploy_root=Path(root),
        )
    )


def evidence(result: CheckResult) -> dict[str, str]:
    """
    A result's evidence rows as a mapping, so a test can name one fact instead of matching prose.

    TAGS: unit-tests, evidence, preflight
    """
    return {row.label: row.detail for row in result.evidence}


def evidence_text(result: CheckResult) -> str:
    """
    Every evidence detail joined, for asserting that some fact was reported without fixing its key.

    TAGS: unit-tests, evidence, preflight
    """
    return " | ".join(row.detail for row in result.evidence)


# --------------------------------------------------------------------------------------
# site-name-collision
# --------------------------------------------------------------------------------------


def test_an_unused_site_name_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, site
    """
    result = check_site_name_collision(make_context(snapshot))

    assert result.severity is Severity.PASS
    assert int(evidence(result)["sitesOnServer"]) == len(snapshot.sites)


def test_an_existing_unowned_site_fails(snapshot: InventorySnapshot) -> None:
    """
    The name matching what we wanted is not evidence that the site is ours.

    There is no override on this branch on purpose: the alternative is silently reconfiguring a
    production site because somebody typed its name.

    TAGS: unit-tests, preflight, site, ownership-registry, veto, safety
    """
    result = check_site_name_collision(make_context(snapshot, make_spec(site_name="GammaWeb")))

    assert result.severity is Severity.FAIL
    assert evidence(result)["site"] == "GammaWeb"
    assert evidence(result)["physicalPath"] == "C:\\inetpub\\gamma-web\\iis-root"
    assert "adopt" in result.remediation.casefold()


def test_a_stopped_site_still_holds_its_name(snapshot: InventorySnapshot) -> None:
    """
    `Alpha.ApiSite` has been stopped for years and is still a site. Deploying over it is not free
    because nothing is currently serving from it.

    TAGS: unit-tests, preflight, site, stopped-site, run-state
    """
    result = check_site_name_collision(
        make_context(snapshot, make_spec(site_name="Alpha.ApiSite"))
    )

    assert result.severity is Severity.FAIL
    assert evidence(result)["state"] == str(RunState.STOPPED)


def test_an_existing_site_the_registry_owns_passes(snapshot: InventorySnapshot) -> None:
    """
    Existing-and-ours is a redeploy: the plan updates in place rather than refusing.

    TAGS: unit-tests, preflight, site, ownership-registry
    """
    result = check_site_name_collision(
        make_context(snapshot, make_spec(site_name="GammaWeb"), owning("GammaWeb"))
    )

    assert result.severity is Severity.PASS
    assert evidence(result)["owned"] == "true"


def test_a_name_differing_only_by_spacing_warns(snapshot: InventorySnapshot) -> None:
    """
    IIS treats "Gamma Web" and "GammaWeb" as two separate sites, which is almost never what
    somebody typing the second one meant.

    TAGS: unit-tests, preflight, site, iis
    """
    result = check_site_name_collision(make_context(snapshot, make_spec(site_name="Gamma Web")))

    assert result.severity is Severity.WARN
    assert evidence(result)["existing"] == "GammaWeb"


# --------------------------------------------------------------------------------------
# binding-uniqueness
# --------------------------------------------------------------------------------------


def test_a_free_binding_triple_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, binding, host-header
    """
    spec = make_spec(bindings=(BindingRequest(port=80, host_header="zavventures.com"),))
    result = check_binding_uniqueness(make_context(snapshot, spec))
    assert result.severity is Severity.PASS


def test_a_duplicate_triple_fails_and_names_the_stopped_site_holding_it(
    snapshot: InventorySnapshot,
) -> None:
    """
    Two sites on this server bind `*:80:api.alpha-example.com`, and the first of them is stopped.

    A duplicate is accepted at creation and refused at site *start*, with event 15005 — so a deploy
    that ignored the stopped site would appear to succeed and leave a site that will not come up.

    TAGS: unit-tests, preflight, binding, host-header, stopped-site, iis, veto
    """
    spec = make_spec(bindings=(BindingRequest(port=80, host_header="api.alpha-example.com"),))
    result = check_binding_uniqueness(make_context(snapshot, spec))

    assert result.severity is Severity.FAIL
    assert "Alpha.ApiSite" in evidence_text(result)
    assert "api.alpha-example.com" in evidence_text(result)


def test_a_duplicate_triple_on_a_site_we_own_passes(snapshot: InventorySnapshot) -> None:
    """
    Rebinding our own site's binding is a redeploy, not a collision.

    TAGS: unit-tests, preflight, binding, ownership-registry
    """
    spec = make_spec(bindings=(BindingRequest(port=80, host_header="api.alpha-example.com"),))
    registry = owning("AlphaApi").claim(
        DeploymentRecord(
            server_profile_id=SERVER,
            site_name="Alpha.ApiSite",
            app_pool_name="DefaultAppPool",
            deploy_root=Path(r"C:\inetpub\wwwroot"),
        )
    )
    result = check_binding_uniqueness(make_context(snapshot, spec, registry))
    assert result.severity is Severity.PASS


def test_a_host_header_less_binding_on_the_same_port_warns(
    snapshot: InventorySnapshot,
) -> None:
    """
    IIS prefers the more specific host header, so this works — but the wildcard site receives every
    request whose Host does not match ours, which is worth knowing before it happens.

    TAGS: unit-tests, preflight, binding, host-header, iis
    """
    catch_all = IisSite(
        name="LegacyCatchAll",
        id=99,
        state=RunState.STARTED,
        physical_path=r"C:\inetpub\legacy",
        app_pool_name="DefaultAppPool",
        bindings=(Binding(protocol="http", ip="*", port=8080, host_header=""),),
    )
    crowded = replace(snapshot, sites=(*snapshot.sites, catch_all))
    spec = make_spec(bindings=(BindingRequest(port=8080, host_header="zavventures.com"),))

    result = check_binding_uniqueness(make_context(crowded, spec))

    assert result.severity is Severity.WARN
    assert "LegacyCatchAll" in evidence_text(result)


def test_requesting_no_bindings_warns(snapshot: InventorySnapshot) -> None:
    """
    A site with no bindings answers nothing. That is a request worth querying, not a collision.

    TAGS: unit-tests, preflight, binding
    """
    assert check_binding_uniqueness(make_context(snapshot)).severity is Severity.WARN


# --------------------------------------------------------------------------------------
# port-conflict-union
# --------------------------------------------------------------------------------------


def test_an_unclaimed_port_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, port-conflict, union
    """
    spec = make_spec(bindings=(BindingRequest(port=8080, host_header="zavventures.com"),))
    result = check_port_conflict_union(make_context(snapshot, spec))

    assert result.severity is Severity.PASS
    assert "URL ACL" in evidence(result)["sourcesChecked"]


def test_a_port_held_by_a_live_node_process_fails(snapshot: InventorySnapshot) -> None:
    """
    Port 3000 is a Next standalone `server.js` behind an ARR rewrite on `GammaWeb`.

    It appears in no IIS binding whatsoever — only in the socket table and in a rewrite rule — so
    the union of sources is the only thing that finds it.

    TAGS: unit-tests, preflight, port-conflict, tcp-listener, proxy-target, union, veto
    """
    spec = make_spec(bindings=(BindingRequest(port=3000, host_header="zavventures.com"),))
    result = check_port_conflict_union(make_context(snapshot, spec))

    assert result.severity is Severity.FAIL
    assert "node.exe" in evidence_text(result)
    # Assert on what the operator can act on — the process holding it — rather than the
    # source enum name, which is an implementation detail of the claim record.
    assert "node.exe" in evidence_text(result)


@pytest.mark.parametrize("port", PROXY_TARGET_PORTS)
def test_every_loopback_port_a_site_forwards_to_is_refused(
    snapshot: InventorySnapshot, port: int
) -> None:
    """
    Six sites on this server proxy to a backend on loopback. Not one of those ports is in the
    binding table, and taking any of them breaks its site the next time that backend restarts.

    TAGS: unit-tests, preflight, port-conflict, proxy-target, reverse-proxy, union, veto
    """
    spec = make_spec(bindings=(BindingRequest(port=port, host_header="zavventures.com"),))
    assert check_port_conflict_union(make_context(snapshot, spec)).severity is Severity.FAIL


def test_a_port_claimed_only_by_a_stale_url_acl_warns(snapshot: InventorySnapshot) -> None:
    """
    Port 5357 carries a URL ACL granted to BUILTIN\\Users with nothing listening behind it.

    Treating years-old debris as fatal would block deployments for no safety benefit, so the
    reservation is reported distinctly and the operator decides. This is the one place in the
    conflict logic where "claimed" deliberately does not mean "refused".

    TAGS: unit-tests, preflight, port-conflict, url-acl, stale-reservation
    """
    spec = make_spec(bindings=(BindingRequest(port=5357, host_header="zavventures.com"),))
    result = check_port_conflict_union(make_context(snapshot, spec))

    assert result.severity is Severity.WARN
    assert "URL ACL" in evidence_text(result)
    assert "stale" in result.remediation.casefold()


def test_an_iis_binding_on_a_site_we_own_does_not_claim_the_port(
    snapshot: InventorySnapshot,
) -> None:
    """
    Our own site's binding is not a conflict with itself, which is what makes a redeploy possible.

    TAGS: unit-tests, preflight, port-conflict, ownership-registry
    """
    ours = IisSite(
        name="zavventures",
        id=42,
        state=RunState.STARTED,
        physical_path=str(DEPLOY_ROOT / "current"),
        app_pool_name="zavventures-pool",
        bindings=(Binding(protocol="http", ip="*", port=8081, host_header="zavventures.com"),),
    )
    claim = PortClaim(
        port=8081,
        source=PortSource.IIS_BINDING,
        owner="zavventures",
        owner_state=RunState.STARTED,
        detail="binding zavventures.com",
    )
    redeploy = replace(snapshot, sites=(ours,), port_claims=(claim,))
    spec = make_spec(bindings=(BindingRequest(port=8081, host_header="zavventures.com"),))

    # Asserted from both sides so the pass cannot come from the port simply having no claim.
    assert check_port_conflict_union(make_context(redeploy, spec)).severity is Severity.FAIL

    result = check_port_conflict_union(make_context(redeploy, spec, owning("zavventures")))
    assert result.severity is Severity.PASS


def test_requesting_no_ports_warns(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, port-conflict
    """
    assert check_port_conflict_union(make_context(snapshot)).severity is Severity.WARN


# --------------------------------------------------------------------------------------
# sni-only
# --------------------------------------------------------------------------------------


def test_no_https_bindings_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, sni, ssl
    """
    spec = make_spec(bindings=(BindingRequest(port=80, host_header="zavventures.com"),))
    assert check_sni_only(make_context(snapshot, spec)).severity is Severity.PASS


@pytest.mark.parametrize("flags", [SslFlags.SNI, SslFlags.SNI_AND_CCS])
def test_an_sni_scoped_https_binding_passes(
    snapshot: InventorySnapshot, flags: SslFlags
) -> None:
    """
    Both flag values that set the SNI bit are acceptable; the central certificate store is
    orthogonal to who owns the endpoint.

    TAGS: unit-tests, preflight, sni, ssl, central-certificate-store
    """
    spec = make_spec(
        bindings=(
            BindingRequest(
                port=443,
                protocol="https",
                host_header="zavventures.com",
                ssl_flags=flags,
            ),
        )
    )
    assert check_sni_only(make_context(snapshot, spec)).severity is Severity.PASS


@pytest.mark.parametrize("flags", [SslFlags.IP_BASED, SslFlags.CENTRAL_CERT_STORE])
def test_a_443_binding_without_the_sni_bit_fails(
    snapshot: InventorySnapshot, flags: SslFlags
) -> None:
    """
    The single most damaging thing a deployment can do to a shared server, and it looks entirely
    routine in a config file.

    `sslFlags=0` on 443 claims the machine-wide TLS endpoint for the address: every other HTTPS
    site on this box — five of them here, on four separate certificates — would then be served this
    deployment's certificate, producing name-mismatch errors across sites that worked a minute ago.

    TAGS: unit-tests, preflight, sni, ssl, catch-all, http-sys, veto, safety
    """
    spec = make_spec(
        bindings=(
            BindingRequest(
                port=443,
                protocol="https",
                host_header="zavventures.com",
                ssl_flags=flags,
            ),
        )
    )
    result = check_sni_only(make_context(snapshot, spec))

    assert result.severity is Severity.FAIL
    assert f"sslFlags={flags}" in evidence_text(result)
    assert "sslFlags=1" in result.remediation


def test_port_443_is_judged_by_port_not_only_by_protocol(snapshot: InventorySnapshot) -> None:
    """
    A binding declared `http` on 443 still lands on the TLS endpoint, so the protocol string is
    not allowed to be the only thing that selects a binding for this check.

    TAGS: unit-tests, preflight, sni, ssl, binding, defensive
    """
    spec = make_spec(
        bindings=(BindingRequest(port=443, protocol="http", host_header="zavventures.com"),)
    )
    assert check_sni_only(make_context(snapshot, spec)).severity is Severity.FAIL


# --------------------------------------------------------------------------------------
# cert-available
# --------------------------------------------------------------------------------------


def https_spec(host: str = "zavventures.com") -> DeploymentSpec:
    """
    A request for one SNI-scoped HTTPS binding on the given host.

    TAGS: unit-tests, fixtures, ssl, sni
    """
    return make_spec(
        bindings=(
            BindingRequest(
                port=443,
                protocol="https",
                host_header=host,
                ssl_flags=SslFlags.SNI,
            ),
        )
    )


def certificate_for(host: str, *, days: int | None = 365, private_key: bool = True) -> Certificate:
    """
    A certificate covering one host, dated relative to now so the test does not rot.

    `days=None` models a store entry whose expiry the collector could not read.

    TAGS: unit-tests, fixtures, certificate, expiry
    """
    expiry = None if days is None else datetime.now(timezone.utc) + timedelta(days=days)
    return Certificate(
        thumbprint="a" * 40,
        subject=f"CN={host}",
        dns_names=(host,),
        not_after=expiry,
        has_private_key=private_key,
    )


def with_certificates(snapshot: InventorySnapshot, *certs: Certificate) -> InventorySnapshot:
    """
    The same snapshot with a certificate store containing exactly these entries.

    TAGS: unit-tests, fixtures, certificate
    """
    return replace(snapshot, certificates=certs)


def test_a_request_with_no_https_needs_no_certificate(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, certificate, ssl
    """
    spec = make_spec(bindings=(BindingRequest(port=80, host_header="zavventures.com"),))
    assert check_cert_available(make_context(snapshot, spec)).severity is Severity.PASS


def test_a_valid_certificate_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, certificate, ssl, sni
    """
    store = with_certificates(snapshot, certificate_for("zavventures.com"))
    assert check_cert_available(make_context(store, https_spec())).severity is Severity.PASS


def test_no_matching_certificate_fails(snapshot: InventorySnapshot) -> None:
    """
    The real store holds six certificates, none of them for a host this deployment asked for.

    TAGS: unit-tests, preflight, certificate, ssl, veto
    """
    result = check_cert_available(make_context(snapshot, https_spec()))

    assert result.severity is Severity.FAIL
    assert "zavventures.com" in evidence_text(result)


def test_a_certificate_without_its_private_key_fails(snapshot: InventorySnapshot) -> None:
    """
    A certificate HTTP.sys cannot use serves TLS errors, which is worse than a deploy that refused.

    TAGS: unit-tests, preflight, certificate, ssl, veto
    """
    store = with_certificates(snapshot, certificate_for("zavventures.com", private_key=False))
    result = check_cert_available(make_context(store, https_spec()))

    assert result.severity is Severity.FAIL
    assert "private key" in evidence_text(result)


def test_an_expired_certificate_fails(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, certificate, expiry, veto
    """
    store = with_certificates(snapshot, certificate_for("zavventures.com", days=-1))
    assert check_cert_available(make_context(store, https_spec())).severity is Severity.FAIL


def test_a_certificate_expiring_inside_the_window_warns(snapshot: InventorySnapshot) -> None:
    """
    Still usable today; the site starts serving TLS errors the moment it lapses.

    TAGS: unit-tests, preflight, certificate, expiry
    """
    store = with_certificates(snapshot, certificate_for("zavventures.com", days=10))
    result = check_cert_available(make_context(store, https_spec()))

    assert result.severity is Severity.WARN
    assert "expires in" in evidence_text(result)


def test_a_certificate_with_no_recorded_expiry_warns(snapshot: InventorySnapshot) -> None:
    """
    An unreadable date is not a valid date. Reporting it beats assuming either answer.

    TAGS: unit-tests, preflight, certificate, expiry, partial-data
    """
    store = with_certificates(snapshot, certificate_for("zavventures.com", days=None))
    assert check_cert_available(make_context(store, https_spec())).severity is Severity.WARN


def test_a_subject_alternative_name_is_enough(snapshot: InventorySnapshot) -> None:
    """
    The fixture's alpha certificate covers three hosts through its SAN list, which is how modern
    clients match; the common name alone would not be sufficient evidence.

    The assertion is "not a refusal" rather than a pass because this certificate carries the real
    server's real expiry date, which walks toward the thirty-day warning window as time passes.
    What is being asserted is the SAN match, and that must not decay.

    TAGS: unit-tests, preflight, certificate, ssl, sni
    """
    result = check_cert_available(
        make_context(snapshot, https_spec("www.alpha-example.com"))
    )
    assert result.severity is not Severity.FAIL


# --------------------------------------------------------------------------------------
# physical-path-overlap
# --------------------------------------------------------------------------------------


def test_a_deploy_root_of_its_own_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, path-overlap, filesystem
    """
    result = check_physical_path_overlap(make_context(snapshot))
    assert result.severity is Severity.PASS


def test_the_exact_path_of_another_site_fails(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, path-overlap, veto
    """
    spec = make_spec(deploy_root=Path(r"C:\inetpub\gamma-web\iis-root"))
    result = check_physical_path_overlap(make_context(snapshot, spec))

    assert result.severity is Severity.FAIL
    assert "GammaWeb" in evidence_text(result)


def test_a_deploy_root_nested_inside_another_site_fails(snapshot: InventorySnapshot) -> None:
    """
    Their site can serve our source, including whatever `.env` files live under the deploy root.

    TAGS: unit-tests, preflight, path-overlap, traversal, veto, safety
    """
    spec = make_spec(deploy_root=Path(r"C:\inetpub\wwwroot\zavventures"))
    result = check_physical_path_overlap(make_context(snapshot, spec))

    assert result.severity is Severity.FAIL
    assert "contains the deploy root" in evidence_text(result)


def test_a_deploy_root_containing_another_site_fails(snapshot: InventorySnapshot) -> None:
    """
    The dangerous direction. Our own cleanup and retention steps delete inside the deploy root, so
    a root that swallows somebody else's site puts their content behind our delete path.

    TAGS: unit-tests, preflight, path-overlap, traversal, veto, safety
    """
    spec = make_spec(deploy_root=Path(r"C:\inetpub"))
    result = check_physical_path_overlap(make_context(snapshot, spec))

    assert result.severity is Severity.FAIL
    assert "is inside the deploy root" in evidence_text(result)


def test_an_application_path_counts_as_that_site_s_content(
    snapshot: InventorySnapshot,
) -> None:
    """
    A site's content is not only its root. `alpha-example.com` has four applications, one of which
    points at `C:\\DeltaPlatform\\web\\studio` — a directory nothing about the site's root reveals.

    TAGS: unit-tests, preflight, path-overlap, application, iis, veto
    """
    spec = make_spec(deploy_root=Path(r"C:\DeltaPlatform\web\studio"))
    result = check_physical_path_overlap(make_context(snapshot, spec))

    assert result.severity is Severity.FAIL
    assert "application /studio" in evidence_text(result)


def test_overlapping_a_site_we_own_is_not_a_collision(snapshot: InventorySnapshot) -> None:
    """
    Redeploying into our own tree is the normal case, not a finding.

    TAGS: unit-tests, preflight, path-overlap, ownership-registry
    """
    spec = make_spec(site_name="GammaWeb", deploy_root=Path(r"C:\inetpub\gamma-web\iis-root"))
    registry = owning("GammaWeb", pool="DefaultAppPool", root=r"C:\inetpub\gamma-web")
    result = check_physical_path_overlap(make_context(snapshot, spec, registry))

    assert result.severity is Severity.PASS

"""
The DNS package: what records a deployment needs, what resolves today, and the verdict over both.

Nothing here touches a name server. `socket.getaddrinfo` is replaced in every test that exercises
the resolver, because a suite whose result depends on the state of the internet — or on whether
the machine running it happens to have a DNS server it can reach — fails for reasons nobody can
act on, and teaches people to re-run rather than to read.

The assertions that matter most are about *distinctions*. "Does not resolve" is not "the lookup
failed"; "the lookup failed" is not "points elsewhere"; and none of the three is ever a FAIL,
because deploying before the record is moved is a correct sequence and a check that blocks correct
work gets switched off.

TAGS: unit-tests, dns, resolution, a-record, cname, severity, safety-check
LINKS:
- src/quayside/core/dns/records.py — required_records and the table it renders
- src/quayside/core/dns/resolver.py — resolve_host and the three outcomes it distinguishes
- src/quayside/core/safety/checks/dns.py — dns_verdict, the judgement asserted here
- src/quayside/core/safety/checks/registry.py — why dns-resolves sits beside the eighteen
"""

from __future__ import annotations

import socket
import time
from pathlib import Path

import pytest

from quayside.core.dns import (
    APEX_LABEL,
    DnsRecord,
    HostResolution,
    RecordType,
    ServerAddresses,
    by_host,
    host_headers,
    records_for_hosts,
    required_records,
    resolve_host,
    resolve_required,
    resolve_server_addresses,
)
from quayside.core.models import BindingRequest, DeploymentSpec, Severity, SslFlags
from quayside.core.safety.checks import (
    ALL_CHECKS,
    CHECK_NAMES,
    DNS_CHECK_NAMES,
    DNS_CHECKS,
    check_dns_resolves,
    dns_verdict,
)

SERVER = "vps-1"
HERE_V4 = "203.0.113.10"
HERE_V6 = "2001:db8::1"
ELSEWHERE = "198.51.100.7"


def spec_for(*hosts: str) -> DeploymentSpec:
    """
    A deployment binding port 80 for each named host, and nothing else.

    TAGS: unit-tests, fixtures, deployment-spec
    """
    return DeploymentSpec(
        server_profile_id=SERVER,
        site_name="zavventures",
        app_pool_name="zavventures-pool",
        deploy_root=Path(r"C:\sites\zavventures"),
        bindings=tuple(BindingRequest(port=80, host_header=host) for host in hosts),
    )


def here(*addresses: str) -> ServerAddresses:
    """
    The target's addresses, sorted into families, with a provenance nobody has to check.

    TAGS: unit-tests, fixtures, dns
    """
    return ServerAddresses.from_values(addresses or (HERE_V4,), source="the test")


def fake_resolver(answers: dict[str, list[str]]):
    """
    A `Resolver` that answers from a table and reports anything absent as not resolving.

    TAGS: unit-tests, fixtures, dns, test-infrastructure
    """

    def resolve(host: str, *, expected=(), timeout: float = 5.0) -> HostResolution:
        del timeout
        found = tuple(answers.get(host, ()))
        return HostResolution(
            host=host,
            addresses=found,
            expected=tuple(expected),
            unresolved=not found,
        )

    return resolve


# --------------------------------------------------------------------------------------
# What a deployment requires
# --------------------------------------------------------------------------------------


def test_host_headers_are_deduplicated_and_bindings_without_one_are_skipped() -> None:
    spec = DeploymentSpec(
        server_profile_id=SERVER,
        site_name="zavventures",
        app_pool_name="zavventures-pool",
        deploy_root=Path(r"C:\sites\zavventures"),
        bindings=(
            BindingRequest(port=80, host_header="Example.com"),
            BindingRequest(port=80),
            BindingRequest(
                port=443,
                protocol="https",
                host_header="example.com.",
                ssl_flags=SslFlags.SNI,
            ),
        ),
    )

    assert host_headers(spec) == ("example.com",)


def test_each_host_gets_an_a_record_pointed_at_the_server() -> None:
    required = required_records(spec_for("example.com"), here(HERE_V4))

    assert [(record.type, record.value) for record in required.records] == [
        (RecordType.A, HERE_V4)
    ]


def test_a_server_with_ipv6_also_gets_an_aaaa_record() -> None:
    required = required_records(spec_for("example.com"), here(HERE_V4, HERE_V6))

    assert [(record.type, record.value) for record in required.records] == [
        (RecordType.A, HERE_V4),
        (RecordType.AAAA, HERE_V6),
    ]


def test_www_follows_the_apex_through_a_cname_when_both_are_bound() -> None:
    """
    The address is written in one place, so moving the server later cannot leave half of it behind.
    """
    required = required_records(spec_for("example.com", "www.example.com"), here(HERE_V4))

    kinds = {record.name: record.type for record in required.records}
    assert kinds == {"example.com": RecordType.A, "www.example.com": RecordType.CNAME}
    assert required.records_for("www.example.com")[0].value == "example.com"


def test_a_www_host_with_no_apex_binding_gets_its_own_address_record() -> None:
    """
    There is nothing to alias to. A CNAME onto a name the deployment never binds would point at a
    record the operator was never told to create.
    """
    required = required_records(spec_for("www.example.com"), here(HERE_V4))

    assert [record.type for record in required.records] == [RecordType.A]


def test_a_cname_reports_the_addresses_it_ultimately_reaches() -> None:
    """
    A resolver chases the alias and answers with addresses, so comparing against the alias target
    would never match what a lookup returns.
    """
    required = required_records(spec_for("example.com", "www.example.com"), here(HERE_V4, HERE_V6))

    assert required.expected_addresses("www.example.com") == (HERE_V4, HERE_V6)


def test_an_unknown_server_address_produces_no_records_and_names_every_host() -> None:
    required = required_records(spec_for("example.com", "shop.example.com"), ServerAddresses())

    assert required.records == ()
    assert required.unaddressed == ("example.com", "shop.example.com")
    assert required.hosts == ("example.com", "shop.example.com")
    assert required.as_table() == ""


def test_a_deployment_that_binds_no_host_header_needs_no_records() -> None:
    required = required_records(spec_for(), here())

    assert required.records == ()
    assert required.hosts == ()


def test_addresses_are_sorted_into_families_and_junk_is_dropped() -> None:
    addresses = ServerAddresses.from_values(["203.0.113.10", "not-an-ip", "", "2001:db8::1"])

    assert addresses.ipv4 == ("203.0.113.10",)
    assert addresses.ipv6 == ("2001:db8::1",)
    assert addresses.is_known


def test_an_empty_address_set_is_not_known() -> None:
    assert not ServerAddresses().is_known
    assert not ServerAddresses.from_values(["nonsense"]).is_known


# --------------------------------------------------------------------------------------
# The registrar's table
# --------------------------------------------------------------------------------------


def test_the_zone_is_the_suffix_the_bound_hosts_share() -> None:
    required = required_records(spec_for("example.com", "www.example.com"), here())

    assert required.zone == "example.com"


def test_a_single_subdomain_falls_back_to_its_last_two_labels() -> None:
    required = required_records(spec_for("app.example.com"), here())

    assert required.zone == "example.com"


def test_the_host_label_is_what_a_registrar_form_asks_for() -> None:
    apex = DnsRecord(name="example.com", type=RecordType.A, value=HERE_V4)
    www = DnsRecord(name="www.example.com", type=RecordType.CNAME, value="example.com")
    foreign = DnsRecord(name="example.net", type=RecordType.A, value=HERE_V4)

    assert apex.host_label("example.com") == APEX_LABEL
    assert www.host_label("example.com") == "www"
    assert foreign.host_label("example.com") == "example.net"


def test_the_table_is_aligned_and_carries_a_header_row() -> None:
    """
    It exists to be read beside a registrar's form and pasted into a ticket, so the columns have to
    line up and every value has to be present in full.
    """
    required = required_records(spec_for("example.com", "www.example.com"), here(HERE_V4))
    lines = required.as_table().splitlines()

    assert lines[0].split() == ["Type", "Name", "Value", "TTL"]
    assert len(lines) == 3
    starts = {line.index("300") for line in lines[1:]}
    assert len(starts) == 1, f"the TTL column is not aligned: {lines}"
    assert all(HERE_V4 in line or "example.com" in line for line in lines[1:])


# --------------------------------------------------------------------------------------
# Resolution
# --------------------------------------------------------------------------------------


def test_a_name_that_resolves_reports_its_addresses_in_the_resolvers_own_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Order is the order a client will try them in; sorting would misreport which one is reached.
    """

    def fake(host, port, *args, **kwargs):
        del host, port, args, kwargs
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ELSEWHERE, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (HERE_V4, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    found = resolve_host("example.com", expected=[HERE_V4])

    assert found.addresses == (ELSEWHERE, HERE_V4)
    assert found.resolves
    assert not found.unresolved
    assert not found.lookup_failed


def test_a_name_with_no_address_record_is_an_answer_and_not_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    The ordinary pre-cutover state. Raising here would force every caller into an except branch
    that means "fine, actually", and the first one written broadly would swallow a broken resolver.
    """

    def fake(host, port, *args, **kwargs):
        del host, port, args, kwargs
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    found = resolve_host("example.com", expected=[HERE_V4])

    assert found.unresolved
    assert not found.lookup_failed
    assert found.addresses == ()
    assert found.summary == "does not resolve"


def test_a_resolver_that_is_broken_is_reported_as_unknown_not_as_pointed_elsewhere(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Reporting an unreachable name server as a DNS misconfiguration sends the operator to edit a
    zone that was already correct.
    """

    def fake(host, port, *args, **kwargs):
        del host, port, args, kwargs
        raise socket.gaierror(-11, "Temporary failure in name resolution")

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    found = resolve_host("example.com", expected=[HERE_V4])

    assert found.lookup_failed
    assert not found.unresolved
    assert not found.points_elsewhere
    assert "Temporary failure" in found.error


def test_a_lookup_that_never_answers_gives_up_and_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    getaddrinfo cannot be cancelled, so the deadline is honoured by abandoning it. A timeout is an
    error rather than "does not resolve": a slow resolver says nothing about where a name points.
    """

    def fake(host, port, *args, **kwargs):
        del host, port, args, kwargs
        time.sleep(2.0)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    started = time.monotonic()
    found = resolve_host("example.com", timeout=0.05)

    assert time.monotonic() - started < 1.5
    assert found.lookup_failed
    assert not found.unresolved


def test_a_malformed_name_is_an_error_rather_than_a_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake(host, port, *args, **kwargs):
        del host, port, args, kwargs
        raise UnicodeError("label too long")

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    found = resolve_host("x" * 300 + ".example.com")

    assert found.lookup_failed


def test_an_empty_hostname_is_refused_without_a_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*args, **kwargs):
        del args, kwargs
        pytest.fail("an empty hostname must not reach the resolver")

    monkeypatch.setattr(socket, "getaddrinfo", explode)

    assert resolve_host("   ").lookup_failed


def test_pointing_here_means_any_overlap_with_what_was_expected() -> None:
    """
    A name may legitimately carry several address records. Demanding an exact match would report a
    working round-robin as misconfigured.
    """
    found = HostResolution(
        host="example.com", addresses=(HERE_V4, ELSEWHERE), expected=(HERE_V4,)
    )

    assert found.points_here
    assert not found.points_elsewhere
    assert found.extra_addresses == (ELSEWHERE,)


def test_pointing_elsewhere_needs_an_expected_address_to_be_measured_against() -> None:
    unknown_target = HostResolution(host="example.com", addresses=(ELSEWHERE,))

    assert not unknown_target.points_here
    assert not unknown_target.points_elsewhere


def test_a_literal_server_address_is_taken_at_its_word(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Looking up something the operator typed as an address introduces a way for the tool to
    disagree with it.
    """

    def explode(*args, **kwargs):
        del args, kwargs
        pytest.fail("an address literal must not be resolved")

    monkeypatch.setattr(socket, "getaddrinfo", explode)
    addresses = resolve_server_addresses(HERE_V4)

    assert addresses.ipv4 == (HERE_V4,)
    assert HERE_V4 in addresses.source


def test_a_server_hostname_is_resolved_once_and_records_where_the_answer_came_from() -> None:
    addresses = resolve_server_addresses(
        "web-01.example.com", resolve=fake_resolver({"web-01.example.com": [HERE_V4]})
    )

    assert addresses.ipv4 == (HERE_V4,)
    assert "web-01.example.com" in addresses.source


def test_a_server_hostname_that_does_not_resolve_leaves_the_address_unknown() -> None:
    addresses = resolve_server_addresses("web-01.example.com", resolve=fake_resolver({}))

    assert not addresses.is_known
    assert "does not resolve" in addresses.source


def test_every_required_host_is_resolved_against_the_addresses_it_should_have() -> None:
    required = records_for_hosts(["example.com", "www.example.com"], here(HERE_V4))
    lines: list[str] = []

    results = resolve_required(
        required,
        resolve=fake_resolver({"example.com": [HERE_V4], "www.example.com": [HERE_V4]}),
        on_progress=lines.append,
    )

    assert [found.host for found in results] == ["example.com", "www.example.com"]
    assert all(found.points_here for found in results)
    assert any("www.example.com" in line for line in lines)


def test_resolutions_are_keyed_by_lowercased_name() -> None:
    indexed = by_host((HostResolution(host="Example.COM."),))

    assert set(indexed) == {"example.com"}


# --------------------------------------------------------------------------------------
# The verdict
# --------------------------------------------------------------------------------------


def test_names_that_already_point_here_pass() -> None:
    verdict = dns_verdict(
        ["example.com"],
        {"example.com": HostResolution("example.com", (HERE_V4,), (HERE_V4,))},
    )

    assert verdict.severity is Severity.PASS


def test_a_name_pointing_somewhere_else_warns_and_says_what_it_found() -> None:
    verdict = dns_verdict(
        ["example.com"],
        {"example.com": HostResolution("example.com", (ELSEWHERE,), (HERE_V4,))},
    )

    assert verdict.severity is Severity.WARN
    detail = " ".join(row.as_line for row in verdict.evidence)
    assert ELSEWHERE in detail
    assert HERE_V4 in detail


def test_a_name_that_does_not_resolve_warns() -> None:
    verdict = dns_verdict(
        ["example.com"],
        {"example.com": HostResolution("example.com", (), (HERE_V4,), unresolved=True)},
    )

    assert verdict.severity is Severity.WARN


def test_nobody_having_looked_is_reported_as_unchecked_rather_than_as_wrong() -> None:
    """
    "Nobody asked" and "the answer is wrong" are different facts. Collapsing them teaches an
    operator to ignore the row on every run where the lookup had not been made.
    """
    verdict = dns_verdict(["example.com"], {})

    assert verdict.severity is Severity.WARN
    assert "not checked" in verdict.message.lower()


def test_one_unchecked_host_among_correct_ones_still_warns() -> None:
    verdict = dns_verdict(
        ["example.com", "shop.example.com"],
        {"example.com": HostResolution("example.com", (HERE_V4,), (HERE_V4,))},
    )

    assert verdict.severity is Severity.WARN
    assert "shop.example.com was not looked up" in " ".join(
        row.detail for row in verdict.evidence
    )


def test_a_deployment_with_no_host_header_passes_because_no_name_has_to_resolve() -> None:
    assert dns_verdict([], {}).severity is Severity.PASS


def test_the_verdict_always_says_the_site_will_be_unreachable_until_the_record_changes() -> None:
    """
    The consequence is the point. It is what an operator needs in order to decide, and it is the
    reason this can warn without also forbidding anything.
    """
    verdict = dns_verdict(
        ["example.com"],
        {"example.com": HostResolution("example.com", (), (HERE_V4,), unresolved=True)},
    )

    assert "unreachable" in verdict.message
    assert "until the records are changed" in verdict.message
    assert "propagation" in verdict.remediation.lower()


@pytest.mark.parametrize(
    "resolution",
    [
        HostResolution("example.com", (ELSEWHERE,), (HERE_V4,)),
        HostResolution("example.com", (), (HERE_V4,), unresolved=True),
        HostResolution("example.com", (), (HERE_V4,), error="SERVFAIL"),
        HostResolution("example.com", (ELSEWHERE,)),
        HostResolution("example.com"),
    ],
)
def test_no_dns_answer_can_ever_produce_a_failure(resolution: HostResolution) -> None:
    """
    Staging a site and moving the record afterwards is a correct sequence. A FAIL would block it,
    and a check that blocks correct work is the first argument for inventing an override.
    """
    verdict = dns_verdict(["example.com"], {"example.com": resolution})

    assert verdict.severity is not Severity.FAIL


def test_the_check_reads_the_resolutions_handed_to_it_and_looks_nothing_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A check is a pure function of its context. Reaching for a resolver from inside one would break
    the property that lets the whole suite run against the simulator.
    """
    from quayside.core.safety.checks.base import CheckContext
    from quayside.core.safety.ownership import OwnershipRegistry

    def explode(*args, **kwargs):
        del args, kwargs
        pytest.fail("a preflight check must not perform a lookup")

    monkeypatch.setattr(socket, "getaddrinfo", explode)

    spec = spec_for("example.com")
    context = CheckContext(
        spec=spec,
        snapshot=None,  # type: ignore[arg-type]
        ownership=OwnershipRegistry(SERVER),
        dns_resolution={"example.com": HostResolution("example.com", (HERE_V4,), (HERE_V4,))},
    )

    assert check_dns_resolves(context).severity is Severity.PASS


# --------------------------------------------------------------------------------------
# Where the check sits
# --------------------------------------------------------------------------------------


def test_dns_resolves_is_registered_and_named_consistently() -> None:
    assert DNS_CHECK_NAMES == ("dns-resolves",)
    assert len(DNS_CHECKS) == 1
    assert DNS_CHECKS[0] is check_dns_resolves


def test_the_gating_suite_is_untouched_by_this_addition() -> None:
    """
    `dns-resolves` cannot FAIL, so it gates nothing, and the suite whose worst verdict decides
    whether a plan may be built is left exactly as it was.
    """
    assert check_dns_resolves not in ALL_CHECKS
    assert "dns-resolves" not in CHECK_NAMES
    assert len(ALL_CHECKS) == len(CHECK_NAMES) == 18

"""
The `ssl` section: HTTP.sys certificate bindings and the machine certificate store.

`netsh http show sslcert` is authoritative for what is presented on the wire, and it reports an
SNI binding as `hostnameport` with a `hostname:port` value while an IP-based one is `ipport` with
`ip:port`. That distinction decides whether a certificate is served to one hostname or to every
request reaching the address, so it is preserved rather than flattened: the `0.0.0.0:443` entry is
the machine-wide binding, and replacing it breaks TLS for every site on the server that leans on
it.

TAGS: inventory, parsing, ssl, sni, certificate, http-sys, catch-all
LINKS:
- docs/inventory-schema.md — the ssl section and why the wildcard binding is called out
- src/quayside/core/inventory/parsing/envelope.py — the shape helpers every read here goes through
- src/quayside/core/models/inventory.py — SslBinding.is_catch_all, the property this data feeds
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from quayside.core.inventory.parsing.envelope import flag, objects, strings, text, timestamp
from quayside.core.models import Certificate, SslBinding

__all__ = [
    "parse_certificates",
    "parse_ssl_bindings",
]


def parse_ssl_bindings(ssl_raw: Mapping[str, Any]) -> tuple[SslBinding, ...]:
    """
    Parse the HTTP.sys certificate bindings, keeping IP-based and SNI entries distinguishable.

    `netsh` reports an SNI binding as `hostnameport` with a `hostname:port` value and an IP-based
    one as `ipport` with `ip:port`. The distinction decides whether a certificate is served to
    one hostname or to every request that reaches the address, which is why `host_name` is set
    only for the hostname forms.

    TAGS: http-sys, ssl, sni, certificate, parsing
    """
    bindings: list[SslBinding] = []
    for entry in objects(ssl_raw, "httpSysBindings", context="ssl"):
        value = text(entry, "value", context="ssl.httpSysBindings")
        kind = text(entry, "kind", context="ssl.httpSysBindings", default="ipport").lower()
        host_name = value.rpartition(":")[0] if kind in ("hostnameport", "ccs") else ""
        bindings.append(
            SslBinding(
                ip_port=value,
                certificate_thumbprint=text(
                    entry, "certHash", context="ssl.httpSysBindings"
                ).replace(" ", ""),
                host_name=host_name,
                certificate_store=text(
                    entry, "storeName", context="ssl.httpSysBindings", default="My"
                ),
                application_id=text(entry, "appId", context="ssl.httpSysBindings"),
            )
        )
    return tuple(bindings)


def parse_certificates(ssl_raw: Mapping[str, Any]) -> tuple[Certificate, ...]:
    """
    Parse the machine certificate store entries a binding can be judged against.

    TAGS: certificate, ssl, expiry, parsing
    """
    certificates: list[Certificate] = []
    for entry in objects(ssl_raw, "certificates", context="ssl"):
        certificates.append(
            Certificate(
                thumbprint=text(entry, "thumbprint", context="ssl.certificates").replace(" ", ""),
                subject=text(entry, "subject", context="ssl.certificates"),
                not_after=timestamp(entry.get("notAfter"), context="ssl.certificates.notAfter"),
                not_before=timestamp(entry.get("notBefore"), context="ssl.certificates.notBefore"),
                has_private_key=flag(
                    entry, "hasPrivateKey", context="ssl.certificates", default=True
                ),
                dns_names=strings(entry, "dnsNames", context="ssl.certificates"),
            )
        )
    return tuple(certificates)

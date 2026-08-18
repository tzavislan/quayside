"""
The non-IIS sources of port ownership: HTTP.sys, the listening-socket table, and Node installs.

None of these tables is sufficient on its own, which is why they are modelled separately rather
than merged into one set of busy ports. A URL group is something serving traffic right now. A URL
ACL is only the *right* to listen, and it outlives the software that made it — so it goes stale,
and the tool reports a stale reservation as a warning rather than a conflict. A listening socket
carries the owning command line, which is the only place a loopback port behind an ARR rule is
attributable to a real process. Keeping the three apart is what makes that distinction testable
instead of asserted.

HTTP.sys owns its sockets as PID 4, the System process, which also owns SMB on 445 and NetBIOS on
139. That ambiguity is preserved here rather than resolved by a guess: `ListeningSocket` records
the pid, and the caller decides what it means by asking whether a URL group agrees.

TAGS: http-sys, url-group, url-acl, stale-reservation, tcp-listener, port-conflict, node
LINKS:
- src/quayside/core/simulator/virtual_server.py — updates this state when a site starts or stops
- src/quayside/core/inventory/registry.py — the engine-side union of the same four sources
- src/quayside/core/inventory/parsing/ports.py — reads the documents these render into
- docs/inventory-schema.md — the `ports` section contract
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "HttpSysState",
    "ListeningSocket",
    "NodeInstall",
    "UrlAcl",
    "UrlGroup",
    "url_port",
]


def url_port(url: str) -> int:
    """
    Pull the port out of an HTTP.sys prefix such as `HTTPS://+:443/`.

    `urllib` is not used because these are not URLs: `+` and `*` are legal hosts here and a
    standard parser either rejects them or returns no hostname at all.

    TAGS: http-sys, url-group, parsing
    """
    scheme, _, rest = url.partition("://")
    authority = rest.split("/")[0]
    _, separator, port_text = authority.rpartition(":")
    if separator and port_text.isdigit():
        return int(port_text)
    return 443 if scheme.lower() == "https" else 80


@dataclass
class ListeningSocket:
    """
    One listening TCP socket and the process command line behind it.

    HTTP.sys owns its sockets as PID 4, which is why a port fronted by IIS looks in the socket
    table like a stray system service squatting on it. The pid is kept so that ambiguity stays
    visible instead of being resolved by a guess.

    TAGS: tcp-listener, port-conflict, process, value-object
    """

    address: str
    port: int
    pid: int
    process_name: str
    command_line: str = ""

    def to_document(self) -> dict[str, Any]:
        """
        Render this socket in the shape `ports.tcpListeners[]` takes on the wire.

        TAGS: tcp-listener, json, serialization
        """
        return {
            "address": self.address, "port": self.port, "pid": self.pid,
            "processName": self.process_name, "commandLine": self.command_line,
        }


@dataclass
class UrlGroup:
    """
    One HTTP.sys URL group: a prefix that something is listening on right now, and its owner.

    TAGS: url-group, http-sys, port-conflict, value-object
    """

    url: str
    pid: int = 0
    process_name: str = ""


@dataclass
class UrlAcl:
    """
    One HTTP.sys URL reservation: the right to listen, which is not the same as listening.

    A reservation outlives the software that made it, so these are the claims that go stale. The
    tool reports them as warnings rather than conflicts, and modelling them separately from URL
    groups is what makes that distinction testable.

    TAGS: url-acl, stale-reservation, http-sys, value-object
    """

    url: str
    users: tuple[str, ...] = ()


@dataclass
class NodeInstall:
    """
    One Node.js installation on the box, with the absolute path a `web.config` can pin.

    `source` is `onPath`, `msi`, or `toolOwned`. Only the last is quayside's to touch: the tool
    installs its interpreter side by side and pins it absolutely, and never runs `nvm use`,
    because that swaps the global symlink for every other service on the machine.

    TAGS: node, runtime, install, value-object
    """

    path: str
    version: str
    source: str = "toolOwned"


@dataclass
class HttpSysState:
    """
    The HTTP.sys half of the port picture: what is listening now, and what is merely reserved.

    TAGS: http-sys, url-group, url-acl, port-conflict
    """

    url_groups: list[UrlGroup] = field(default_factory=list)
    url_acls: list[UrlAcl] = field(default_factory=list)

    def reserve(self, url: str, *users: str) -> None:
        """
        Add a URL ACL, replacing any reservation already held for the same prefix.

        TAGS: url-acl, http-sys
        """
        self.release(url)
        self.url_acls.append(UrlAcl(url=url, users=tuple(users)))

    def release(self, url: str) -> None:
        """
        Drop the reservation for a prefix, if there is one.

        TAGS: url-acl, http-sys, rollback
        """
        self.url_acls[:] = [acl for acl in self.url_acls if acl.url.lower() != url.lower()]

    @property
    def listening_ports(self) -> frozenset[int]:
        """
        Every port a URL group is currently serving.

        TAGS: url-group, http-sys, port-conflict
        """
        return frozenset(url_port(group.url) for group in self.url_groups) - {0}

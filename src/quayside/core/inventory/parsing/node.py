"""
The `node` and `system` sections: interpreters, processes, supervised services, disks, host.

This data is read purely to inform and to warn. The tool never mutates an existing Node
installation and never runs `nvm use`, because switching the global symlink silently re-points
every other Node service on the machine; a deployment pins an absolute interpreter path in its own
`web.config` instead. An installation with no path on disk is dropped for the same reason — an
interpreter this tool cannot name absolutely is of no use to it.

TAGS: inventory, parsing, node, runtime, process, service, nssm, disk, system
LINKS:
- docs/inventory-schema.md — the node and system sections, field by field
- src/quayside/core/inventory/parsing/envelope.py — the shape helpers every read here goes through
- src/quayside/core/models/inventory.py — NodeRuntimeInfo and the rest of the shapes produced
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from quayside.core.inventory.parsing.envelope import (
    flag,
    integer,
    integers,
    mapping,
    objects,
    run_state,
    text,
)
from quayside.core.models import (
    DiskInfo,
    NodeProcess,
    NodeRuntimeInfo,
    NodeService,
    ServiceManager,
    SystemInfo,
)

__all__ = [
    "parse_disks",
    "parse_node_processes",
    "parse_node_runtime",
    "parse_node_services",
    "parse_system",
]

_OS_VERSION_RE = re.compile(r"(\d+(?:\.\d+){1,3})\s*$")

_SERVICE_MANAGERS = {
    "nssm": ServiceManager.NSSM,
    "winsw": ServiceManager.WINSW,
    "pm2": ServiceManager.PM2,
    "node": ServiceManager.SC,
}


def parse_node_runtime(node_raw: Mapping[str, Any]) -> NodeRuntimeInfo:
    """
    Parse the Node installations found on the server.

    Installations are recorded as (path, version) pairs and entries with no path are dropped: an
    MSI product code with no install location cannot be pinned in a `web.config`, and an
    interpreter this tool cannot name by absolute path is of no use to it.

    TAGS: node, runtime, detection, parsing
    """
    on_path = mapping(node_raw, "onPath", context="node")
    nvm = mapping(node_raw, "nvm", context="node")
    installations: list[tuple[str, str]] = []
    for key in ("msiInstalls", "toolOwnedInstalls"):
        for entry in objects(node_raw, key, context="node"):
            path = text(entry, "path", context=f"node.{key}")
            if path:
                installations.append((path, text(entry, "version", context=f"node.{key}")))
    return NodeRuntimeInfo(
        node_path=text(on_path, "path", context="node.onPath"),
        version=text(on_path, "version", context="node.onPath"),
        nvm_present=flag(nvm, "present", context="node.nvm", default=False),
        installations=tuple(installations),
    )


def parse_node_processes(node_raw: Mapping[str, Any]) -> tuple[NodeProcess, ...]:
    """
    Parse the running `node.exe` processes and the ports they hold.

    TAGS: node, process, port-conflict, parsing
    """
    return tuple(
        NodeProcess(
            pid=integer(entry, "pid", context="node.processes"),
            executable_path=text(entry, "exePath", context="node.processes"),
            command_line=text(entry, "commandLine", context="node.processes"),
            listening_ports=integers(entry, "listeningPorts", context="node.processes"),
        )
        for entry in objects(node_raw, "processes", context="node")
    )


def parse_node_services(node_raw: Mapping[str, Any]) -> tuple[NodeService, ...]:
    """
    Parse the Windows services that supervise a Node process.

    TAGS: node, service, nssm, run-state, parsing
    """
    services: list[NodeService] = []
    for entry in objects(node_raw, "services", context="node"):
        context = "node.services"
        wrapper = text(entry, "wrapper", context=context).strip().lower()
        params = mapping(entry, "nssmParams", context=context)
        services.append(
            NodeService(
                name=text(entry, "name", context=context),
                state=run_state(text(entry, "state", context=context, default="unknown")),
                start_mode=text(entry, "startMode", context=context),
                binary_path=text(entry, "pathName", context=context),
                manager=_SERVICE_MANAGERS.get(wrapper, ServiceManager.UNKNOWN),
                working_directory=text(params, "appDirectory", context=f"{context}.nssmParams"),
            )
        )
    return tuple(services)


def parse_disks(system_raw: Mapping[str, Any]) -> tuple[DiskInfo, ...]:
    """
    Parse the volume free-space table checked before a release is uploaded.

    TAGS: disk, capacity, system, parsing
    """
    return tuple(
        DiskInfo(
            drive=text(entry, "drive", context="system.disks"),
            total_bytes=integer(entry, "totalBytes", context="system.disks"),
            free_bytes=integer(entry, "freeBytes", context="system.disks"),
        )
        for entry in objects(system_raw, "disks", context="system")
    )


def parse_system(
    collector_raw: Mapping[str, Any],
    iis_raw: Mapping[str, Any],
    system_raw: Mapping[str, Any] | None = None,
) -> SystemInfo:
    """
    Assemble the machine's identity from the collector block, the IIS version, and system facts.

    The collector reports one `osVersion` string built as "caption version", so the trailing
    dotted number is split back out; a string that does not end in one leaves `os_version` empty
    rather than guessing.

    `system_raw` is optional so a caller holding only the collector block still gets a usable
    result. Two preflight checks read what it supplies — the PowerShell edition and whether
    tar.exe exists — and both degrade to a warning rather than a wrong answer when it is absent.

    TAGS: system, windows, iis, provenance, parsing, defensive
    """
    os_text = text(collector_raw, "osVersion", context="collector")
    version_match = _OS_VERSION_RE.search(os_text)
    tar_raw = (system_raw or {}).get("tar") or {}
    tar_path = str(tar_raw.get("path") or "") if isinstance(tar_raw, Mapping) else ""
    return SystemInfo(
        hostname=text(collector_raw, "hostName", context="collector"),
        os_caption=os_text,
        os_version=version_match.group(1) if version_match else "",
        architecture="x64"
        if flag(collector_raw, "is64BitProcess", context="collector", default=True)
        else "x86",
        iis_version=text(iis_raw, "version", context="iis"),
        powershell_version=text(collector_raw, "psVersion", context="collector"),
        powershell_edition=text(collector_raw, "psEdition", context="collector"),
        tar_path=tar_path,
    )

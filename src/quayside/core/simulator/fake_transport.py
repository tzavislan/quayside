"""
A `Transport` that answers out of a modelled server instead of a wire.

It is the same contract the SSH and WinRM channels implement, so the inventory runner, every
preflight check and every executor step drive it without a branch anywhere in the calling code. It
is also the reason the suite needs no VPS: preflight, planning, apply, journalling and rollback are
all exercised end to end against `core/simulator/`, and a rollback test genuinely observes the
estate returning to the shape it started in, because the state is real and it persists.

**An unrecognised command raises `UnknownCommandError` rather than exiting zero.** This is the one
decision in the module worth arguing about, and the answer is settled: a simulator that quietly
succeeds on everything makes every green test meaningless. A step could stop issuing its command,
issue a malformed one, or target the wrong object, and the run would still pass. When a new step
family needs a command this does not know, the sanctioned responses are to teach the table below
or to call `register()` — never to add a permissive fallback.

Three fidelity details are deliberate. Every script is put through `encoded_command()` even though
nothing decodes it, so a payload too large for a command line raises `TransportError` here exactly
as it would over SSH. A `ServerRefusal` from the model becomes a non-zero `ExecResult` with the
message on stderr, because a real channel returns a failed command rather than raising one. And a
`ForbiddenCommandError` — `iisreset`, a W3SVC restart, `nvm use` — escapes everything, because
those commands work on a real server and that is precisely why they must never be modelled.

TAGS: transport, test-infrastructure, remoting, powershell, appcmd, netsh, tar, enforcement
LINKS:
- src/quayside/core/transport/base.py — the contract implemented here, method for method
- src/quayside/core/simulator/virtual_server.py — the model every handler mutates or questions
- src/quayside/core/simulator/scenarios.py — supplies the seeded server and the failure rules
- src/quayside/core/simulator/errors.py — the refusal and harness-defect exceptions handled here
- src/quayside/core/simulator/README.md — the command vocabulary, and how to extend it
"""

from __future__ import annotations

import re
import tarfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import ClassVar

from quayside.core.errors import (
    RemoteExecutionError,
    TransferError,
    TransportUnavailableError,
)
from quayside.core.simulator.errors import (
    ForbiddenCommandError,
    ServerRefusal,
    UnknownCommandError,
)
from quayside.core.simulator.iis_objects import STARTED, STOPPED, VirtualBinding
from quayside.core.simulator.scenarios import (
    CHANNEL,
    TIMEOUT,
    FailureInjector,
    FailureRule,
    build_server,
)
from quayside.core.simulator.virtual_server import VirtualServer
from quayside.core.transport.base import (
    DEFAULT_COMMAND_TIMEOUT_SECONDS,
    ExecResult,
    LineCallback,
    ProgressCallback,
    Transport,
)

__all__ = [
    "CommandHandler",
    "SimulatedTransport",
    "split_commands",
]

# A handler receives the command text and returns the lines it wrote to stdout.
CommandHandler = Callable[[str], Sequence[str]]

# Server-global operations. Each one works on a real server, which is exactly why reaching this
# transport with one is a harness failure rather than a refusal: a test that executed an iisreset
# would stay green while the modelled estate took an outage nobody asserted on. This is the second
# net behind core/safety/banned.py, never a replacement for it.
_FORBIDDEN: tuple[tuple[str, str], ...] = (
    (r"\biisreset\b", "iisreset restarts every site on the machine, not only ours"),
    (r"\b(?:Restart|Stop|Start)-Service\s+[\"']?(?:W3SVC|WAS|IISADMIN)\b",
     "cycling W3SVC or WAS takes down every site the server hosts"),
    (r"\bnvm\s+use\b", "nvm use swaps the global Node symlink for every service on the box"),
    # Scoped to a write against the *live* file under inetsrv\config. Reading it is legitimate,
    # and so is writing a backup copy of it somewhere else; going around appcmd on the live one is
    # what loses schema validation and the IIS configuration history.
    (r"(?:Set-Content|Add-Content|Out-File|Set-ItemProperty|WriteAllText|Remove-Item|>)"
     r"[^\n]*inetsrv[\\/]config[\\/]applicationHost\.config",
     "the live applicationHost.config is changed through appcmd or the IIS modules, never by "
     "writing the file"),
    (r"\bnetsh\s+http\s+(?:add|delete|update)\s+sslcert\b",
     "the HTTP.sys certificate binding is machine-wide and is never quayside's to change"),
)

# Statements that legitimately change nothing in the model. Each is listed on purpose: a wildcard
# here would be the permissive fallback this module exists to refuse.
_NO_OP: tuple[str, ...] = (
    r"^\$ErrorActionPreference\s*=",
    r"^\$ProgressPreference\s*=",
    r"^\$OutputEncoding\s*=",
    r"^\[Console\]::OutputEncoding\s*=",
    r"^exit\s+\$LASTEXITCODE$",
    r"^Import-Module\s+(?:WebAdministration|IISAdministration)\b",
)

_SWITCH_TEMPLATE = r"-{name}(?:\s+|:)(?:\"([^\"]*)\"|'([^']*)'|([^\s]+))"
_APPCMD_TEMPLATE = r"/{name}:(?:\"([^\"]*)\"|'([^']*)'|([^\s]*))"
_BINDING_EDIT_RE = re.compile(r"/(?P<sign>[+-])bindings\.\[(?P<body>[^\]]*)\]", re.IGNORECASE)
_BARE_TARGET_RE = re.compile(r"^(?:\"([^\"]*)\"|'([^']*)'|([^\s/]+))")


def split_commands(script: str) -> tuple[str, ...]:
    """
    Split a PowerShell script into the individual commands the transport will dispatch.

    Backtick continuations are joined, blank lines and full-line comments are dropped, and a
    statement separator is honoured only outside quotes so that a semicolon inside a binding
    expression does not cut the command in half.

    Multi-line here-strings are deliberately *not* parsed. A `web.config` crosses the wire as an
    uploaded file rather than as inline script text — which is what the real deploy does — and
    pretending to understand a here-string would let a malformed one look like it worked.

    TAGS: powershell, parsing, command, test-infrastructure
    """
    commands: list[str] = []
    for raw in script.replace("`\n", " ").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        commands.extend(_split_statements(line))
    return tuple(commands)


def _split_statements(line: str) -> list[str]:
    """
    Cut one line on semicolons that are outside quotes.

    TAGS: powershell, parsing, command
    """
    parts: list[str] = []
    buffer: list[str] = []
    quote = ""
    for char in line:
        if quote:
            buffer.append(char)
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
            buffer.append(char)
        elif char == ";":
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
    parts.append("".join(buffer))
    return [part.strip() for part in parts if part.strip()]


def _switch(command: str, name: str) -> str:
    """
    Read the value of a PowerShell parameter such as `-Path C:\\x` or `-Value "some text"`.

    TAGS: powershell, parsing, command-line
    """
    match = re.search(_SWITCH_TEMPLATE.format(name=name), command, re.IGNORECASE)
    return next((group for group in match.groups() if group is not None), "") if match else ""


def _present(command: str, name: str) -> bool:
    """
    Report whether a valueless switch such as `-Force` or `-Recurse` is on the command.

    TAGS: powershell, parsing, command-line
    """
    return re.search(rf"-{name}\b", command, re.IGNORECASE) is not None


def _param(command: str, name: str) -> str:
    """
    Read an `appcmd` parameter such as `/name:"MySite"` or `/site.name:MySite`.

    TAGS: appcmd, parsing, command-line
    """
    match = re.search(_APPCMD_TEMPLATE.format(name=re.escape(name)), command, re.IGNORECASE)
    return next((group for group in match.groups() if group is not None), "") if match else ""


def _target(rest: str, param: str) -> str:
    """
    Read the object an `appcmd` verb applies to, in either spelling it accepts.

    `appcmd delete site "MySite"` and `appcmd delete site /site.name:"MySite"` name the same
    object, and steps written by hand tend to use the first while generated ones use the second.

    TAGS: appcmd, parsing, command-line
    """
    named = _param(rest, param)
    if named:
        return named
    match = _BARE_TARGET_RE.match(rest.strip())
    if match is None:
        return ""
    return next((group for group in match.groups() if group is not None), "")


def _bindings_from(spec: str) -> list[VirtualBinding]:
    """
    Parse the `/bindings:` argument of `appcmd add site` into binding objects.

    The form is `protocol/ip:port:host`, comma-separated for more than one. `sslFlags` is derived
    rather than stated because `appcmd add site` has nowhere to state it — it is set afterwards,
    which is why an HTTPS binding created this way starts as SNI when it carries a host header.

    TAGS: binding, appcmd, parsing, sni
    """
    bindings: list[VirtualBinding] = []
    for entry in spec.split(","):
        text = entry.strip().strip("\"'")
        if not text:
            continue
        protocol, separator, information = text.partition("/")
        if not separator:
            protocol, information = "http", text
        bindings.append(VirtualBinding.from_information(protocol, information))
    return bindings


def _binding_from_edit(body: str) -> VirtualBinding:
    """
    Parse the `[protocol='http',bindingInformation='*:80:host']` form `appcmd set site` uses.

    TAGS: binding, appcmd, parsing, ssl
    """
    fields = dict(re.findall(r"(\w+)\s*=\s*'([^']*)'", body))
    binding = VirtualBinding.from_information(
        fields.get("protocol", "http"), fields.get("bindingInformation", "")
    )
    if "sslFlags" in fields and fields["sslFlags"].strip().isdigit():
        binding.ssl_flags = int(fields["sslFlags"])
    return binding


class SimulatedTransport(Transport):
    """
    The `Transport` contract, answered out of a `VirtualServer` rather than a network channel.

    Construct it around a server — or with `from_scenario("crowded")` — and hand it to anything
    written against `Transport`. State persists between calls, so a mutation one command makes is
    visible to the next and a rollback that undid nothing cannot pass.

    `commands` records every command dispatched, in order, which is what a test asserts on when
    the question is "did the step actually issue this?" rather than "did the state end up right?".

    TAGS: transport, test-infrastructure, remoting, powershell, enforcement
    LINKS:
    - src/quayside/core/transport/base.py — the abstract contract, including the no-PTY rule
    """

    name: ClassVar[str] = "simulated"

    def __init__(self, server: VirtualServer, *, failures: FailureInjector | None = None) -> None:
        self.server = server
        self.failures = failures if failures is not None else FailureInjector()
        self.scripts: list[str] = []
        self.commands: list[str] = []
        self.uploads: list[tuple[str, int]] = []
        self._open = False
        self._handlers: list[tuple[re.Pattern[str], CommandHandler]] = []
        self._register_defaults()

    @classmethod
    def from_scenario(cls, name: str, *, failures: FailureInjector | None = None
                      ) -> SimulatedTransport:
        """
        Build a transport over a named scenario, already connected.

        The convenience form for a demo run and for the majority of tests, which want a crowded
        estate and no ceremony. Already connected because there is nothing to authenticate to and
        a `connect()` that only ever succeeds teaches a reader nothing.

        TAGS: transport, test-infrastructure, fixtures, factory
        """
        transport = cls(build_server(name), failures=failures)
        transport.connect()
        return transport

    # ----------------------------------------------------------------------------------
    # The Transport contract
    # ----------------------------------------------------------------------------------

    def connect(self) -> None:
        """
        Mark the channel open. Idempotent, and never fails — there is nothing to reach.

        TAGS: transport, test-infrastructure
        """
        self._open = True

    def close(self) -> None:
        """
        Mark the channel closed. Safe to call repeatedly and never raises.

        TAGS: transport, test-infrastructure
        """
        self._open = False

    def is_alive(self) -> bool:
        """
        Report whether `connect()` has been called and `close()` has not.

        TAGS: transport, test-infrastructure
        """
        return self._open

    def run_ps(
        self,
        script: str,
        *,
        timeout: float = DEFAULT_COMMAND_TIMEOUT_SECONDS,
        on_line: LineCallback | None = None,
    ) -> ExecResult:
        """
        Run a script against the model, command by command, and return what it produced.

        The script goes through `encoded_command()` first and the result is discarded: nothing
        here needs the payload, but a script too large for a command line must raise
        `TransportError` on this channel exactly as it does on a real one, or the size guard would
        be exercised by no test at all.

        Execution stops at the first command that fails, leaving every mutation before it in
        place. That partial state is the point — it is what a rollback is asked to unwind, and a
        transport that rolled the whole script back would be testing a server that does not exist.

        TAGS: transport, powershell, execution, test-infrastructure, rollback
        """
        self._require_open()
        self.encoded_command(script)
        self.scripts.append(script)
        emitted: list[str] = []

        for command in split_commands(script):
            self.commands.append(command)
            _refuse_forbidden(command)
            rule = self.failures.consider(command)
            if rule is not None:
                return self._injected(rule, command, emitted)
            try:
                produced = self._dispatch(command)
            except ServerRefusal as refusal:
                return ExecResult(refusal.exit_code, "\n".join(emitted), str(refusal))
            for line in produced:
                emitted.append(line)
                if on_line is not None:
                    on_line(line)
        return ExecResult(0, "\n".join(emitted), "")

    def put_file(
        self,
        local: Path,
        remote_path: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        """
        Copy a local file into the virtual filesystem, recording an archive's real member list.

        A file that parses as a tar has its entry names read off the genuine local archive and
        stored with it, so a later `tar.exe -xf` creates the paths the payload actually contains
        rather than a shape somebody imagined. Everything else is stored as bytes.

        The destination directory must already exist, matching the contract: a transport that
        created missing parents would be making a filesystem change no plan step described and no
        journal entry recorded.

        TAGS: transport, transfer, tar, artifact, filesystem
        """
        self._require_open()
        source = Path(local)
        if not source.is_file():
            raise TransferError(f"Cannot upload {source}: it does not exist or is not a file.")
        rule = self.failures.consider(f"put_file {remote_path}")
        if rule is not None:
            raise TransferError(f"Upload of {remote_path} failed. {rule.detail()}")

        data = source.read_bytes()
        if on_progress is not None:
            on_progress(0, len(data))
        members = _archive_members(source)
        try:
            if members:
                self.server.filesystem.write(remote_path, data, members=members)
            else:
                self.server.write_file(remote_path, data)
        except ServerRefusal as refusal:
            raise TransferError(f"Cannot upload to {remote_path}: {refusal}") from refusal
        self.uploads.append((remote_path, len(data)))
        if on_progress is not None:
            on_progress(len(data), len(data))

    def get_file(self, remote_path: str, local: Path) -> None:
        """
        Copy a file out of the virtual filesystem, creating local parents on the way.

        TAGS: transport, transfer, filesystem
        """
        self._require_open()
        try:
            data = self.server.filesystem.read(remote_path)
        except ServerRefusal as refusal:
            raise TransferError(f"Cannot download {remote_path}: {refusal}") from refusal
        target = Path(local)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    # ----------------------------------------------------------------------------------
    # Dispatch
    # ----------------------------------------------------------------------------------

    def register(self, pattern: str, handler: CommandHandler) -> None:
        """
        Teach this transport a command, ahead of every built-in handler.

        The sanctioned response to an `UnknownCommandError` raised by a step family this module
        does not yet cover, alongside extending the table itself. Registered last wins, so a test
        can override a built-in for one run without editing the shared vocabulary.

        TAGS: transport, test-infrastructure, command, enforcement
        """
        self._handlers.insert(0, (re.compile(pattern, re.IGNORECASE), handler))

    def _dispatch(self, command: str) -> Sequence[str]:
        """
        Find the handler for one command, or refuse to guess.

        TAGS: transport, test-infrastructure, enforcement
        """
        for pattern in _NO_OP:
            if re.search(pattern, command, re.IGNORECASE):
                return ()
        for matcher, handler in self._handlers:
            if matcher.search(command):
                return handler(command)
        raise UnknownCommandError(
            f"The simulator has no handler for: {command}\n"
            "It refuses to answer an unrecognised command with success, because a step that "
            "stopped issuing its command — or issued a malformed one — would otherwise still "
            "pass. Add a handler to core/simulator/fake_transport.py, or call "
            "SimulatedTransport.register() for a case that belongs to one test."
        )

    def _register_defaults(self) -> None:
        """
        Build the command vocabulary, most specific pattern first.

        Ordering matters in one place: the collector is matched by its filename, and that pattern
        goes last so a command *about* the script — the `Remove-Item` that tidies the uploaded
        copy away — is not mistaken for an invocation *of* it.

        TAGS: transport, test-infrastructure, appcmd, netsh
        """
        table: tuple[tuple[str, CommandHandler], ...] = (
            (r"^New-Item\b", self._new_item),
            (r"^Remove-Item\b", self._remove_item),
            (r"^(?:Set-Content|Out-File)\b", self._set_content),
            (r"^Get-Content\b", self._get_content),
            (r"^Copy-Item\b", self._copy_item),
            (r"^Test-Path\b", self._test_path),
            (r"^Get-ChildItem\b", self._get_children),
            (r"\btar(?:\.exe)?\s", self._tar),
            (r"\bmsiexec(?:\.exe)?\s", self._msiexec),
            (r"\bappcmd(?:\.exe)?\b", self._appcmd),
            (r"\bnetsh\b", self._netsh),
            (r"inventory\.ps1", self._inventory),
        )
        self._handlers = [(re.compile(p, re.IGNORECASE), h) for p, h in table]

    # ----------------------------------------------------------------------------------
    # Handlers — filesystem
    # ----------------------------------------------------------------------------------

    def _inventory(self, command: str) -> Sequence[str]:
        """
        Answer the collector: one JSON document on stdout, rendered from the model as it stands.

        Rendered fresh every time rather than cached, so an inventory taken after a deployment
        reports the deployment. That is how an apply is verified without a second source of truth.

        TAGS: inventory, json, collector, test-infrastructure
        """
        del command
        return self.server.to_inventory_json().splitlines()

    def _new_item(self, command: str) -> Sequence[str]:
        """
        Create a directory, a junction, or a file, the way `New-Item -ItemType` does.

        An unrecognised `-ItemType` raises rather than defaulting to a directory: a step asking
        for a symbolic link when the layout depends on a junction is a real difference, and
        quietly making the wrong kind of object would hide it until a rollback failed.

        TAGS: filesystem, junction, windows, test-infrastructure
        """
        kind = (_switch(command, "ItemType") or "directory").lower()
        path = _switch(command, "Path")
        if kind == "directory":
            return [self.server.filesystem.mkdir(path)]
        if kind == "junction":
            target = _switch(command, "Target") or _switch(command, "Value")
            self.server.filesystem.junction(path, target, force=_present(command, "Force"))
            return [f"{path} -> {target}"]
        if kind == "file":
            self.server.write_file(path, _switch(command, "Value"))
            return [path]
        raise UnknownCommandError(
            f"New-Item -ItemType {kind!r} is not modelled. The deploy layout uses Directory, "
            "Junction and File; a link type that behaves differently under rollback would need "
            "modelling before a step may rely on it."
        )

    def _remove_item(self, command: str) -> Sequence[str]:
        """
        Delete a path, honouring `-Recurse` exactly as PowerShell does.

        TAGS: filesystem, rollback, windows
        """
        self.server.filesystem.remove(
            _switch(command, "Path"), recurse=_present(command, "Recurse")
        )
        return ()

    def _set_content(self, command: str) -> Sequence[str]:
        """
        Write a file from an inline `-Value`, re-reading a `web.config` the write replaced.

        TAGS: filesystem, web-config, hosting-pattern
        """
        path = _switch(command, "Path") or _switch(command, "FilePath")
        self.server.write_file(path, _switch(command, "Value"))
        return ()

    def _get_content(self, command: str) -> Sequence[str]:
        """
        Read a file back as lines of stdout.

        TAGS: filesystem, stdout
        """
        path = _switch(command, "Path") or _switch(command, "LiteralPath")
        return self.server.filesystem.read(path).decode("utf-8", errors="replace").splitlines()

    def _copy_item(self, command: str) -> Sequence[str]:
        """
        Copy one file to another path on the server.

        TAGS: filesystem, backup
        """
        self.server.filesystem.copy(_switch(command, "Path"), _switch(command, "Destination"))
        return ()

    def _test_path(self, command: str) -> Sequence[str]:
        """
        Answer `True` or `False` for a path, spelled the way PowerShell spells booleans.

        TAGS: filesystem, lookup, skip-conditions
        """
        path = _switch(command, "Path") or _test_path_positional(command)
        return ["True" if self.server.filesystem.exists(path) else "False"]

    def _get_children(self, command: str) -> Sequence[str]:
        """
        List a directory's immediate children.

        TAGS: filesystem, iteration, retention
        """
        path = _switch(command, "Path") or _test_path_positional(command)
        return list(self.server.filesystem.children(path))

    def _tar(self, command: str) -> Sequence[str]:
        """
        Extract an archive with `tar.exe -xf`, creating the paths its real member list names.

        `tar.exe` rather than `Expand-Archive` is the deployment's own choice and the difference
        is large on every deploy, so the simulator models the tool the tool actually uses.

        TAGS: tar, artifact, execution, filesystem
        """
        if not re.search(r"-[a-z]*x[a-z]*f\b", command, re.IGNORECASE):
            raise UnknownCommandError(
                f"Only extraction is modelled for tar: {command}. Archives are built locally by "
                "core/build/, so the server side never creates one."
            )
        archive = _switch(command, "xf") or _tar_archive(command)
        destination = _switch(command, "C") or "."
        return list(self.server.filesystem.extract(archive, destination))

    def _msiexec(self, command: str) -> Sequence[str]:
        """
        Install a native module from an MSI — in practice, HttpPlatformHandler.

        Server-global, and modelled only so the gated step that performs it can be tested. The
        module name is read from the package filename, because that is the only thing a real
        `msiexec` invocation carries that identifies what it is about to register.

        TAGS: msi, install, global-module, httpplatform, server-global, gate
        """
        package = _msi_package(command)
        if "httpplatform" not in package.lower():
            raise UnknownCommandError(
                f"Only the HttpPlatformHandler package is modelled for msiexec: {package!r}. "
                "Any other server-global installer needs its effect modelled before a step may "
                "assume it worked."
            )
        image = "C:\\Program Files\\IIS\\HttpPlatformHandler\\httpplatformhandler.dll"
        self.server.install_global_module("httpPlatformHandler", image)
        return ["Installation completed successfully."]

    # ----------------------------------------------------------------------------------
    # Handlers — IIS and HTTP.sys
    # ----------------------------------------------------------------------------------

    def _appcmd(self, command: str) -> Sequence[str]:
        """
        Route an `appcmd` invocation to the verb and object it names.

        TAGS: appcmd, iis, command-line
        """
        match = re.search(r"appcmd(?:\.exe)?\b[\"']?\s+(?P<verb>\w+)\s+(?P<object>[\w.-]+)"
                          r"(?P<rest>.*)$", command, re.IGNORECASE)
        if match is None:
            raise UnknownCommandError(f"Cannot read an appcmd verb and object out of: {command}")
        verb = match.group("verb").lower()
        obj = match.group("object").lower().rstrip("s") or match.group("object").lower()
        rest = match.group("rest").strip()
        handler = _APPCMD_ROUTES.get((verb, obj))
        if handler is None:
            raise UnknownCommandError(
                f"appcmd {verb} {obj} is not modelled: {command}. Add it beside the other verbs "
                "in fake_transport.py rather than letting the step pass unverified."
            )
        return handler(self, rest)

    def _appcmd_list_site(self, rest: str) -> Sequence[str]:
        """
        List sites the way `appcmd list site` renders them, including stopped ones.

        Stopped sites are included because they still own their bindings; a listing that hid them
        would report a port as free that reclaims itself the moment somebody starts the site.

        TAGS: appcmd, site, stopped-site, iis
        """
        wanted = _target(rest, "site.name").lower()
        sites = sorted(self.server.sites.values(), key=lambda site: site.id)
        return [
            f'SITE "{site.name}" (id:{site.id},bindings:'
            f'{",".join(f"{b.protocol}/{b.information}" for b in site.bindings)},'
            f"state:{site.state})"
            for site in sites
            if not wanted or site.name.lower() == wanted
        ]

    def _appcmd_list_apppool(self, rest: str) -> Sequence[str]:
        """
        List application pools with their runtime and pipeline, as `appcmd list apppool` does.

        TAGS: appcmd, app-pool, no-managed-code, iis
        """
        wanted = _target(rest, "apppool.name").lower()
        return [
            f'APPPOOL "{pool.name}" (MgdVersion:{pool.managed_runtime_version},'
            f"MgdMode:{pool.pipeline_mode},state:{pool.state})"
            for pool in self.server.app_pools.values()
            if not wanted or pool.name.lower() == wanted
        ]

    def _appcmd_list_module(self, rest: str) -> Sequence[str]:
        """
        List the server's native modules — the probe that finds HttpPlatformHandler or does not.

        TAGS: appcmd, global-module, httpplatform, detection
        """
        wanted = _target(rest, "module.name").lower()
        return [
            f'MODULE "{name}" ( native, image:{image} )'
            for name, image in self.server.global_modules.items()
            if not wanted or name.lower() == wanted
        ]

    def _appcmd_list_config(self, rest: str) -> Sequence[str]:
        """
        Answer the ARR probe, including the failure that *is* the answer when ARR is absent.

        `appcmd list config -section:system.webServer/proxy` exits non-zero with "Unknown config
        section" on every server without ARR. That error is the absence signal, so it is modelled
        as a refusal the caller reads rather than as an exception that stops a preflight run.

        TAGS: appcmd, arr, reverse-proxy, detection, error-handling
        """
        section = _param(rest, "section") or _switch(rest, "section")
        if "proxy" not in section.lower():
            raise UnknownCommandError(f"appcmd list config for {section!r} is not modelled.")
        if not self.server.arr_installed:
            raise ServerRefusal(
                f'ERROR ( message:Unknown config section "{section}".  Replace with the correct '
                "section name or register the section using appcmd. )"
            )
        enabled = "true" if self.server.arr_proxy_enabled else "false"
        return [f'<system.webServer-proxy enabled="{enabled}" />']

    def _appcmd_add_site(self, rest: str) -> Sequence[str]:
        """
        Create a site from `/name:`, `/physicalPath:` and `/bindings:`.

        The site is created stopped, as `appcmd add site` leaves it, so the collision a duplicate
        binding causes surfaces at the start step where it really does.

        TAGS: appcmd, site, binding, stopped-site, iis
        """
        name = _param(rest, "name")
        pool = _param(rest, "applicationDefaults.applicationPool") or _param(rest, "appPool")
        site = self.server.add_site(
            name, _param(rest, "physicalPath"), pool,
            _bindings_from(_param(rest, "bindings")), state=STOPPED,
        )
        return [f'SITE object "{site.name}" added', f'APP object "{site.name}/" added',
                f'VDIR object "{site.name}/" added']

    def _appcmd_add_apppool(self, rest: str) -> Sequence[str]:
        """
        Create an application pool, defaulting to No Managed Code.

        `/managedRuntimeVersion:""` is what a Node pool needs, and an absent parameter means the
        same thing here — the model keeps the empty string rather than substituting `v4.0`.

        TAGS: appcmd, app-pool, no-managed-code, iis
        """
        pool = self.server.add_app_pool(
            _param(rest, "name"),
            runtime=_param(rest, "managedRuntimeVersion"),
            pipeline=_param(rest, "managedPipelineMode") or "Integrated",
        )
        return [f'APPPOOL object "{pool.name}" added']

    def _appcmd_delete_site(self, rest: str) -> Sequence[str]:
        """
        Delete a site — the rollback of `add site`.

        TAGS: appcmd, site, rollback, iis
        """
        name = _target(rest, "site.name")
        self.server.delete_site(name)
        return [f'SITE object "{name}" deleted']

    def _appcmd_delete_apppool(self, rest: str) -> Sequence[str]:
        """
        Delete an application pool — the rollback of `add apppool`.

        TAGS: appcmd, app-pool, rollback, iis
        """
        name = _target(rest, "apppool.name")
        self.server.delete_app_pool(name)
        return [f'APPPOOL object "{name}" deleted']

    def _appcmd_start_site(self, rest: str) -> Sequence[str]:
        """
        Start a site, which is where a binding collision finally refuses.

        TAGS: appcmd, site, run-state, port-conflict
        """
        name = _target(rest, "site.name")
        self.server.start_site(name)
        return [f'"{name}" successfully started']

    def _appcmd_stop_site(self, rest: str) -> Sequence[str]:
        """
        Stop a site and release the URL groups it was serving.

        TAGS: appcmd, site, run-state, url-group
        """
        name = _target(rest, "site.name")
        self.server.stop_site(name)
        return [f'"{name}" successfully stopped']

    def _appcmd_start_apppool(self, rest: str) -> Sequence[str]:
        """
        Start an application pool.

        TAGS: appcmd, app-pool, run-state
        """
        name = _target(rest, "apppool.name")
        self.server.set_app_pool_state(name, STARTED)
        return [f'"{name}" successfully started']

    def _appcmd_stop_apppool(self, rest: str) -> Sequence[str]:
        """
        Stop an application pool.

        TAGS: appcmd, app-pool, run-state
        """
        name = _target(rest, "apppool.name")
        self.server.set_app_pool_state(name, STOPPED)
        return [f'"{name}" successfully stopped']

    def _appcmd_set_site(self, rest: str) -> Sequence[str]:
        """
        Add or remove a binding on an existing site.

        `/+bindings.[...]` adds and `/-bindings.[...]` removes, which is the pair a rollback
        depends on. An IP-based binding on 443 is refused by the model, not by this handler —
        there is no path through here that can create one.

        TAGS: appcmd, binding, sni, rollback, iis
        """
        name = _target(rest, "site.name")
        edits = list(_BINDING_EDIT_RE.finditer(rest))
        if not edits:
            raise UnknownCommandError(
                f"appcmd set site with no binding edit is not modelled: {rest}"
            )
        for edit in edits:
            binding = _binding_from_edit(edit.group("body"))
            if edit.group("sign") == "+":
                self.server.add_binding(name, binding)
            else:
                self.server.remove_binding(name, binding.information)
        return [f'SITE object "{name}" changed']

    def _netsh(self, command: str) -> Sequence[str]:
        """
        Answer the `netsh` surface the tool uses: URL reservations, and the read-only show verbs.

        A URL ACL is the right to listen rather than an act of listening, which is why adding one
        changes the reservation table and nothing else. The show verbs read straight out of the
        model so a preflight check sees the same tables an inventory would.

        TAGS: netsh, url-acl, http-sys, stale-reservation, port-conflict
        """
        lowered = command.lower()
        url = _equals_argument(command, "url")
        if "add urlacl" in lowered:
            self.server.http_sys.reserve(
                url, _equals_argument(command, "user") or "NT AUTHORITY\\SYSTEM"
            )
            return ["URL reservation successfully added"]
        if "delete urlacl" in lowered:
            self.server.http_sys.release(url)
            return ["URL reservation successfully deleted"]
        if "show servicestate" in lowered:
            return [f"    HTTP namespace: {group.url}    PID: {group.pid}"
                    for group in self.server.http_sys.url_groups]
        if "show urlacl" in lowered:
            return [f"    Reserved URL: {acl.url}    User: {', '.join(acl.users)}"
                    for acl in self.server.http_sys.url_acls]
        if "excludedportrange" in lowered:
            return [f"{start:>10}{end:>10}" for start, end in self.server.excluded_port_ranges]
        raise UnknownCommandError(
            f"This netsh invocation is not modelled: {command}. The tool's netsh surface is url "
            "reservations plus the show verbs; anything else touches machine-wide state."
        )

    # ----------------------------------------------------------------------------------
    # Internals
    # ----------------------------------------------------------------------------------

    def _require_open(self) -> None:
        """
        Refuse to work on a channel that was never opened or has been closed.

        TAGS: transport, error-handling
        """
        if not self._open:
            raise TransportUnavailableError(
                "The simulated transport is not connected. Call connect(), or use it as a "
                "context manager.",
                {"simulated": "closed"},
            )

    def _injected(self, rule: FailureRule, command: str, emitted: list[str]) -> ExecResult:
        """
        Apply one failure rule to the command it fired on.

        A refusal returns like any other failed command. The other two kinds raise, because a
        dropped channel and a timeout leave the caller with no answer at all — and a timeout says
        nothing about whether the mutation happened, which is exactly the case an executor has to
        handle by verifying state rather than assuming.

        TAGS: test-infrastructure, failure-messages, timeout, error-handling
        """
        detail = f"{rule.detail()} Command: {command}"
        if rule.kind == CHANNEL:
            self._open = False
            raise TransportUnavailableError(detail, {"simulated": "channel dropped"})
        if rule.kind == TIMEOUT:
            raise RemoteExecutionError(detail, exit_code=None, stdout="\n".join(emitted))
        return ExecResult(rule.exit_code, "\n".join(emitted), detail)


def _refuse_forbidden(command: str) -> None:
    """
    Stop a server-global operation before the model is asked to pretend it happened.

    TAGS: safety, server-global, veto, enforcement
    """
    for pattern, reason in _FORBIDDEN:
        if re.search(pattern, command, re.IGNORECASE):
            raise ForbiddenCommandError(
                f"Refused to model a server-global operation: {command}\n{reason}. "
                "core/safety/banned.py should have refused this before it was sent."
            )


def _archive_members(source: Path) -> tuple[str, ...]:
    """
    Read the entry names of a real local archive, or nothing when the file is not one.

    TAGS: tar, artifact, transfer
    """
    if not tarfile.is_tarfile(source):
        return ()
    with tarfile.open(source) as archive:
        return tuple(archive.getnames())


def _equals_argument(command: str, name: str) -> str:
    """
    Read a `name=value` argument, which is how `netsh` spells its parameters.

    TAGS: netsh, parsing, command-line
    """
    match = re.search(rf"\b{name}=(?:\"([^\"]*)\"|'([^']*)'|(\S+))", command, re.IGNORECASE)
    if match is None:
        return ""
    return next((group for group in match.groups() if group is not None), "")


def _msi_package(command: str) -> str:
    """
    Read the package path out of an `msiexec /i <package>` invocation.

    TAGS: msi, install, parsing, command-line
    """
    match = re.search(r"/(?:i|package)\s+(?:\"([^\"]*)\"|'([^']*)'|(\S+))", command, re.IGNORECASE)
    if match is None:
        return ""
    return next((group for group in match.groups() if group is not None), "")


def _tar_archive(command: str) -> str:
    """
    Read the archive path out of a `tar -xf <archive>` invocation with a combined flag.

    TAGS: tar, parsing, command-line
    """
    match = re.search(r"-[a-z]*f\b\s+(?:\"([^\"]*)\"|'([^']*)'|(\S+))", command, re.IGNORECASE)
    if match is None:
        return ""
    return next((group for group in match.groups() if group is not None), "")


def _test_path_positional(command: str) -> str:
    """
    Read the path from a cmdlet called positionally, as in `Test-Path C:\\inetpub`.

    TAGS: powershell, parsing, command-line
    """
    _, _, rest = command.partition(" ")
    match = _BARE_TARGET_RE.match(rest.strip())
    if match is None:
        return ""
    return next((group for group in match.groups() if group is not None), "")


# Verb and object, to the method that models it. The object is matched with a trailing plural
# stripped, so `appcmd list sites` and `appcmd list site` are the same route.
_APPCMD_ROUTES: dict[tuple[str, str], Callable[[SimulatedTransport, str], Sequence[str]]] = {
    ("list", "site"): SimulatedTransport._appcmd_list_site,
    ("list", "apppool"): SimulatedTransport._appcmd_list_apppool,
    ("list", "module"): SimulatedTransport._appcmd_list_module,
    ("list", "config"): SimulatedTransport._appcmd_list_config,
    ("add", "site"): SimulatedTransport._appcmd_add_site,
    ("add", "apppool"): SimulatedTransport._appcmd_add_apppool,
    ("delete", "site"): SimulatedTransport._appcmd_delete_site,
    ("delete", "apppool"): SimulatedTransport._appcmd_delete_apppool,
    ("start", "site"): SimulatedTransport._appcmd_start_site,
    ("stop", "site"): SimulatedTransport._appcmd_stop_site,
    ("start", "apppool"): SimulatedTransport._appcmd_start_apppool,
    ("stop", "apppool"): SimulatedTransport._appcmd_stop_apppool,
    ("set", "site"): SimulatedTransport._appcmd_set_site,
}

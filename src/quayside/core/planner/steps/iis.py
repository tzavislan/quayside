"""
The IIS half of a deployment: the backup, the application pool, the site, its bindings, its config.

Everything here runs against a server that is already hosting other people's production sites, and
the ordering below is what keeps that true.

**The backup comes first.** `appcmd add backup` snapshots `applicationHost.config` before anything
in this module changes it, so an operator who has to reason about what happened has the before
picture. It is taken every time, because the deployment that needs it is the one nobody expected
to go wrong.

**Objects are created, never adopted.** Each creation step probes first and skips when its object
already exists. It does not reconfigure what it finds: a pool or a site that this tool did not
create belongs to someone else until an explicit, journaled adoption says otherwise, and no step
here contains that path.

**A pool exists before the site that names it, and every configuration edit goes through a commit
window.** Two administrators editing IIS at once is ordinary on a shared box — the management
console holds the configuration lock while a dialog is open — so a locked write is retried rather
than failing the deployment.

TAGS: iis, app-pool, site, binding, web-config, backup, appcmd, sni, ownership-registry
LINKS:
- src/quayside/core/planner/steps/base.py — the Step contract, the pinned appcmd path, the batch
- src/quayside/core/safety/banned.py — the lint that refuses any of this aimed at a foreign object
- src/quayside/core/models/deployment.py — BindingRequest, which refuses a non-SNI 443 binding
- src/quayside/core/planner/steps/swap.py — the cutover that happens after this module has run
- docs/hosting-httpplatform.md — the web.config shape this writes into a release
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from quayside.core.models import BindingRequest, StepKind, StepResult
from quayside.core.planner.steps.base import (
    APPCMD,
    IIS_BACKUP_ROOT,
    Step,
    StepContext,
    path_exists,
    run_iis_batch,
    safe_argument,
)

__all__ = [
    "BackupServerConfigStep",
    "ConfigureBindingsStep",
    "CreateAppPoolStep",
    "CreateSiteStep",
    "StartSiteStep",
    "WriteWebConfigStep",
    "binding_specification",
    "site_bindings",
    "site_state",
]

# `appcmd list site` prints one line per site in this shape:
#   SITE "name" (id:3,bindings:http/*:80:host,https/*:443:host,state:Started)
# The bindings field is itself comma-separated, so it is read up to the `,state:` marker rather
# than by splitting the whole parenthesised group.
_BINDINGS_RE = re.compile(r"bindings:(?P<bindings>.*?),state:", re.IGNORECASE)
_STATE_RE = re.compile(r"state:(?P<state>[A-Za-z]+)", re.IGNORECASE)

# An address is `*`, an IPv4 literal, or a bracketed IPv6 literal. Anything else in the IP
# position of a binding is a mistake at best.
_IP_RE = re.compile(r"^(?:\*|[0-9A-Fa-f.:\[\]]+)$")

_ALWAYS_RUNNING = (
    # A Node site pays a multi-second cold start, and the default idle timeout stops the worker
    # after twenty minutes of quiet — which on a low-traffic site means every visitor waits.
    '/startMode:"AlwaysRunning"',
    '/processModel.idleTimeout:"00:00:00"',
    # No Managed Code. The empty string is not a missing value here: it is what every .NET Core
    # and Node pool uses, and "v4.0" would load the managed pipeline into a worker with no use
    # for it.
    '/managedRuntimeVersion:""',
    '/managedPipelineMode:"Integrated"',
)


def safe_address(value: str) -> str:
    """
    Return a binding's IP field after refusing anything that is not an address or a wildcard.

    Separate from `safe_argument` because `*` is both legitimate here and forbidden everywhere
    else — it is a PowerShell wildcard, and a path or a name containing one would match things
    nobody named.

    TAGS: binding, validation, command-injection, sanitization
    """
    text = (value or "*").strip()
    if not _IP_RE.match(text):
        raise ValueError(
            f"{value!r} is not a usable binding address. Use *, an IPv4 literal, or a bracketed "
            "IPv6 literal."
        )
    return text


def binding_specification(binding: BindingRequest) -> str:
    """
    Render one binding the way `appcmd add site /bindings:` expects it: `protocol/ip:port:host`.

    TAGS: binding, appcmd, iis, presentation
    """
    protocol = safe_argument(binding.protocol).lower()
    host = safe_argument(binding.host_header)
    return f"{protocol}/{safe_address(binding.ip)}:{binding.port}:{host}"


def site_bindings(listing: str) -> tuple[str, ...]:
    """
    Read the binding specifications out of `appcmd list site` output.

    TAGS: appcmd, binding, parsing, iis
    """
    match = _BINDINGS_RE.search(listing)
    if match is None:
        return ()
    found = [entry.strip() for entry in match.group("bindings").split(",")]
    return tuple(entry for entry in found if entry)


def site_state(listing: str) -> str:
    """
    Read a site's run state out of `appcmd list site` output, or "" when it says nothing.

    TAGS: appcmd, site, run-state, parsing
    """
    match = _STATE_RE.search(listing)
    return match.group("state") if match else ""


class BackupServerConfigStep(Step):
    """
    Snapshot `applicationHost.config` before anything else in the plan changes it.

    Reading configuration and writing a copy of it into the directory IIS keeps backups in is not
    a mutation anyone else can observe, so this is `SITE_LOCAL` and needs no gate. Restoring one
    is an entirely different act — it reverts server-wide configuration for every site and undoes
    anything another administrator did in the meantime — and that is why `appcmd restore backup`
    is refused by the lint unless an operator is watching and says so explicitly.

    TAGS: backup, iis, appcmd, audit-trail, ordering
    """

    kind = StepKind.CONFIG
    reversible = False
    slug = "iis.backup"

    def __init__(self, *, prefix: str = "quayside", step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self.prefix = safe_argument(prefix)

    def backup_name(self, ctx: StepContext) -> str:
        """
        The backup's name, which carries the release it was taken for.

        TAGS: backup, release-id, audit-trail
        """
        return f"{self.prefix}-{safe_argument(ctx.release_id)}"

    def backup_path(self, ctx: StepContext) -> str:
        """
        Where IIS writes the backup, which is what `verify` looks for.

        TAGS: backup, path, iis
        """
        return f"{IIS_BACKUP_ROOT}\\{self.backup_name(ctx)}"

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Back up the IIS configuration before changing it"

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The single `appcmd add backup` invocation.

        TAGS: command-preview, backup, approval
        """
        return (f'{APPCMD} add backup "{self.backup_name(ctx)}"',)

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Take the backup.

        TAGS: backup, execution, iis
        """
        started = self._started()
        result = ctx.run(self.commands_preview(ctx)[0])
        if result.failed:
            return self._failed(started, "Could not back up the IIS configuration", result)
        ctx.say(f"IIS configuration backed up as {self.backup_name(ctx)}")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Nothing to undo, deliberately: the backup is kept.

        Deleting it would destroy the one artefact that makes the failure investigable, and it is
        the thing a supervised restore would need. A stale backup directory costs a few megabytes;
        a missing one costs an evening.

        TAGS: rollback, backup, audit-trail
        """
        del ctx
        return self._skipped(
            self._started(),
            "the backup is kept: it is the before-picture of this server's configuration and the "
            "only thing a supervised restore could use",
        )

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm the backup directory is on disk.

        TAGS: verification, backup, filesystem
        """
        started = self._started()
        if path_exists(ctx, self.backup_path(ctx)):
            return self._succeeded(started)
        return self._failed(started, f"{self.backup_path(ctx)} was not created")


class CreateAppPoolStep(Step):
    """
    Create the application pool this deployment runs in, if it is not already there.

    No Managed Code, Integrated pipeline, always running, no idle timeout. The first is what a
    Node site needs; the last two exist because HttpPlatformHandler starts the Node process on the
    first request into the pool, and a pool that shuts down after twenty idle minutes makes every
    visitor to a quiet site wait for a cold start.

    A pool that already exists is left exactly as it is. Changing settings on a pool this tool did
    not create would interrupt whatever else runs in it, and there is no way from here to find out
    what that is.

    TAGS: app-pool, iis, appcmd, no-managed-code, idle-timeout, skip-conditions
    """

    kind = StepKind.APP_POOL
    slug = "iis.apppool"

    def __init__(self, *, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self._created_here = False

    def pool_name(self, ctx: StepContext) -> str:
        """
        The pool this deployment asked for.

        TAGS: app-pool, deployment-spec
        """
        return safe_argument(ctx.spec.app_pool_name)

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Create the application pool"

    @property
    def description(self) -> str:
        """
        The settings the pool is created with, and why they are not the defaults.

        TAGS: step, presentation, app-pool
        """
        return (
            "No Managed Code, Integrated pipeline, AlwaysRunning, and no idle timeout, so a "
            "quiet site does not make its next visitor wait for a Node cold start."
        )

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The probe, then the creation with every property set inline.

        TAGS: command-preview, app-pool, approval
        """
        name = self.pool_name(ctx)
        return (
            f'{APPCMD} list apppool /apppool.name:"{name}"',
            " ".join((f'{APPCMD} add apppool /name:"{name}"', *_ALWAYS_RUNNING)),
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Create the pool unless it is already present.

        TAGS: app-pool, execution, iis, skip-conditions
        """
        started = self._started()
        name = self.pool_name(ctx)
        if self._exists(ctx):
            return self._skipped(started, f"application pool {name!r} already exists")
        result = run_iis_batch(
            ctx, [self.commands_preview(ctx)[1]], description=f"creating pool {name!r}"
        )
        if result.failed:
            return self._failed(started, f"Could not create application pool {name!r}", result)
        self._created_here = True
        ctx.say(f"Application pool {name!r} created")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Delete the pool, but only when this run created it.

        A pool that was already there is either another deployment's or somebody else's, and IIS
        itself refuses to delete one a site still points at — which is why the site is torn down
        before this runs.

        TAGS: rollback, app-pool, iis, safety
        """
        started = self._started()
        name = self.pool_name(ctx)
        if not self._created_here:
            return self._skipped(started, f"{name!r} existed before this run and is left alone")
        result = ctx.run(f'{APPCMD} delete apppool /apppool.name:"{name}"')
        if result.failed:
            return self._failed(started, f"Could not delete application pool {name!r}", result)
        self._created_here = False
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm the pool exists.

        TAGS: verification, app-pool, appcmd
        """
        started = self._started()
        if self._exists(ctx):
            return self._succeeded(started)
        return self._failed(started, f"application pool {self.pool_name(ctx)!r} does not exist")

    def _exists(self, ctx: StepContext) -> bool:
        """
        Ask IIS whether the pool is there, treating a failed probe as "not there".

        TAGS: app-pool, appcmd, detection
        """
        name = self.pool_name(ctx)
        result = ctx.run(f'{APPCMD} list apppool /apppool.name:"{name}"')
        return result.ok and f'"{name.lower()}"' in result.stdout.lower()


class CreateSiteStep(Step):
    """
    Create the site, pointed at the `current` junction rather than at any one release.

    The physical path is the junction on purpose: that indirection is what makes a release swap a
    pointer change instead of a reconfiguration, and it is why a rollback does not have to touch
    IIS at all.

    The site is created with the bindings the request asked for. `appcmd add site` leaves a new
    site stopped, and it is started by a later step — which is where a binding collision with a
    stopped site finally surfaces, exactly as it does on a real server.

    TAGS: site, iis, appcmd, binding, junction, stopped-site
    """

    kind = StepKind.SITE
    slug = "iis.site"

    def __init__(self, *, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self._created_here = False

    def site_name(self, ctx: StepContext) -> str:
        """
        The site this deployment asked for.

        TAGS: site, deployment-spec
        """
        return safe_argument(ctx.spec.site_name)

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Create the IIS site"

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The probe, then the creation naming the pool, the junction, and every binding.

        TAGS: command-preview, site, binding, approval
        """
        name = self.site_name(ctx)
        bindings = ",".join(binding_specification(b) for b in ctx.spec.bindings)
        create = (
            f'{APPCMD} add site /name:"{name}" /physicalPath:"{ctx.current_path}" '
            f'/bindings:"{bindings}" '
            f'/applicationDefaults.applicationPool:"{safe_argument(ctx.spec.app_pool_name)}"'
        )
        return (f'{APPCMD} list site /site.name:"{name}"', create)

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Create the site unless it is already present.

        TAGS: site, execution, iis, skip-conditions
        """
        started = self._started()
        name = self.site_name(ctx)
        if self._listing(ctx):
            return self._skipped(started, f"site {name!r} already exists")
        if not ctx.spec.bindings:
            return self._failed(
                started, f"site {name!r} was requested with no bindings, so nothing could reach it"
            )
        result = run_iis_batch(
            ctx, [self.commands_preview(ctx)[1]], description=f"creating site {name!r}"
        )
        if result.failed:
            return self._failed(started, f"Could not create site {name!r}", result)
        self._created_here = True
        ctx.say(f"Site {name!r} created, pointing at {ctx.current_path}")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Delete the site, but only when this run created it.

        TAGS: rollback, site, iis, safety
        """
        started = self._started()
        name = self.site_name(ctx)
        if not self._created_here:
            return self._skipped(started, f"site {name!r} existed before this run")
        result = ctx.run(f'{APPCMD} delete site /site.name:"{name}"')
        if result.failed:
            return self._failed(started, f"Could not delete site {name!r}", result)
        self._created_here = False
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm the site exists and carries every binding that was requested.

        TAGS: verification, site, binding, appcmd
        """
        started = self._started()
        listing = self._listing(ctx)
        if not listing:
            return self._failed(started, f"site {self.site_name(ctx)!r} does not exist")
        present = {entry.lower() for entry in site_bindings(listing)}
        missing = [
            binding_specification(b)
            for b in ctx.spec.bindings
            if binding_specification(b).lower() not in present
        ]
        if missing:
            return self._failed(started, "bindings missing from the site: " + ", ".join(missing))
        return self._succeeded(started)

    def _listing(self, ctx: StepContext) -> str:
        """
        The `appcmd list site` line for this site, or "" when there is no such site.

        TAGS: site, appcmd, detection, parsing
        """
        name = self.site_name(ctx)
        result = ctx.run(f'{APPCMD} list site /site.name:"{name}"')
        if result.failed:
            return ""
        for line in result.stdout.splitlines():
            if f'"{name.lower()}"' in line.lower():
                return line
        return ""


class ConfigureBindingsStep(Step):
    """
    Reconcile a site's bindings with the request, adding whatever is missing.

    On a first deployment this finds everything already present — `CreateSiteStep` created the
    site with its bindings — and skips. It earns its place on the redeployment where somebody
    added a hostname, and its rollback removes exactly the bindings it added and nothing else.

    An HTTPS binding is always SNI. A binding with `sslFlags=0` on port 443 claims the shared TLS
    endpoint for the whole address and serves this site's certificate to every other HTTPS site on
    the machine; `BindingRequest` refuses to represent one and the lint refuses to send one.

    TAGS: binding, sni, ssl, iis, appcmd, rollback
    """

    kind = StepKind.BINDING
    slug = "iis.bindings"

    def __init__(self, *, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self._added: list[BindingRequest] = []

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Add any binding the site is missing"

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        One `set site` edit per requested binding.

        The preview lists them all: which of them turn out to be needed depends on what the site
        already carries, and an operator approving a plan should see the widest thing it may do.

        TAGS: command-preview, binding, approval
        """
        name = safe_argument(ctx.spec.site_name)
        return tuple(self._add_command(name, binding) for binding in ctx.spec.bindings)

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Add every requested binding the site does not already have.

        TAGS: binding, execution, iis
        """
        started = self._started()
        name = safe_argument(ctx.spec.site_name)
        listing = self._listing(ctx, name)
        if not listing:
            return self._failed(started, f"site {name!r} does not exist")

        present = {entry.lower() for entry in site_bindings(listing)}
        wanted = [
            binding
            for binding in ctx.spec.bindings
            if binding_specification(binding).lower() not in present
        ]
        if not wanted:
            return self._skipped(started, f"site {name!r} already carries every binding requested")

        result = run_iis_batch(
            ctx,
            [self._add_command(name, binding) for binding in wanted],
            description=f"adding {len(wanted)} binding(s) to {name!r}",
        )
        if result.failed:
            return self._failed(started, f"Could not add bindings to site {name!r}", result)
        self._added = wanted
        ctx.say(f"Added {len(wanted)} binding(s) to {name!r}")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Remove exactly the bindings this run added.

        Never more. A binding that was on the site before this deployment is somebody's live
        entry point, and removing one to tidy up after a failed apply would take a working site
        off the air.

        TAGS: rollback, binding, iis, safety
        """
        started = self._started()
        if not self._added:
            return self._skipped(started, "this run added no bindings")
        name = safe_argument(ctx.spec.site_name)
        result = run_iis_batch(
            ctx,
            [self._remove_command(name, binding) for binding in self._added],
            description=f"removing {len(self._added)} binding(s) from {name!r}",
        )
        if result.failed:
            return self._failed(started, f"Could not remove bindings from site {name!r}", result)
        self._added = []
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm every requested binding is on the site.

        TAGS: verification, binding, appcmd
        """
        started = self._started()
        name = safe_argument(ctx.spec.site_name)
        listing = self._listing(ctx, name)
        if not listing:
            return self._failed(started, f"site {name!r} does not exist")
        present = {entry.lower() for entry in site_bindings(listing)}
        missing = [
            binding_specification(b)
            for b in ctx.spec.bindings
            if binding_specification(b).lower() not in present
        ]
        if missing:
            return self._failed(started, "bindings missing from the site: " + ", ".join(missing))
        return self._succeeded(started)

    def _add_command(self, site: str, binding: BindingRequest) -> str:
        """
        The `appcmd set site` edit that adds one binding, carrying its SNI flags and certificate.

        The certificate is named by thumbprint in the site's own configuration rather than by a
        `netsh http add sslcert` call. That command writes the machine-wide HTTP.sys certificate
        table, which is not this tool's to change on a server it shares.

        TAGS: binding, sni, ssl, certificate, appcmd
        """
        fields = [
            f"protocol='{safe_argument(binding.protocol).lower()}'",
            f"bindingInformation='{safe_address(binding.ip)}:{binding.port}"
            f":{safe_argument(binding.host_header)}'",
        ]
        if binding.is_https:
            fields.append(f"sslFlags='{binding.ssl_flags.value}'")
            if binding.certificate_thumbprint:
                fields.append(
                    f"certificateHash='{safe_argument(binding.certificate_thumbprint)}'"
                )
                fields.append("certificateStoreName='MY'")
        return f'{APPCMD} set site /site.name:"{site}" /+bindings.[{",".join(fields)}]'

    def _remove_command(self, site: str, binding: BindingRequest) -> str:
        """
        The `appcmd set site` edit that removes one binding again.

        TAGS: binding, rollback, appcmd
        """
        information = (
            f"{safe_address(binding.ip)}:{binding.port}:{safe_argument(binding.host_header)}"
        )
        return (
            f'{APPCMD} set site /site.name:"{site}" '
            f"/-bindings.[bindingInformation='{information}']"
        )

    def _listing(self, ctx: StepContext, name: str) -> str:
        """
        The `appcmd list site` line for this site, or "" when there is no such site.

        TAGS: site, appcmd, parsing
        """
        result = ctx.run(f'{APPCMD} list site /site.name:"{name}"')
        if result.failed:
            return ""
        for line in result.stdout.splitlines():
            if f'"{name.lower()}"' in line.lower():
                return line
        return ""


class WriteWebConfigStep(Step):
    """
    Put the site's `web.config` inside the release it belongs to.

    Inside the release, not into the site's physical path, and the difference matters: the site
    points at the `current` junction, so a config written into the release travels with it. The
    version that was serving a minute ago keeps its own, which is what makes a rollback a junction
    swap rather than a re-render.

    The file is uploaded rather than written with `Set-Content -Value`. A `web.config` is full of
    double quotes and a here-string that has to survive an `-EncodedCommand` round trip is a
    quoting bug waiting to happen; the content is generated elsewhere and this step only places it.

    TAGS: web-config, httpplatform, handler, transfer, release-id
    """

    kind = StepKind.CONFIG
    slug = "iis.webconfig"

    def __init__(self, content: str, *, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self.content = content

    def config_path(self, ctx: StepContext) -> str:
        """
        Where the file lands: beside the standalone server inside this release.

        TAGS: web-config, path, release-id
        """
        return f"{ctx.release_path}\\web.config"

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Write the site's web.config into the release"

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The upload, and the read-back that verifies it.

        TAGS: command-preview, web-config, approval
        """
        return (
            f"(upload) generated web.config -> {self.config_path(ctx)}",
            f'Get-Content -Path "{self.config_path(ctx)}"',
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Upload the rendered configuration into the release directory.

        The content is staged through a local temporary file because the transport contract moves
        files, not strings, and that is the same path the artifact takes.

        TAGS: web-config, transfer, execution
        """
        started = self._started()
        if not self.content.strip():
            return self._failed(started, "The generated web.config is empty")
        handle, name = tempfile.mkstemp(prefix="quayside-webconfig-", suffix=".xml")
        os.close(handle)
        local = Path(name)
        try:
            local.write_text(self.content, encoding="utf-8")
            ctx.channel.put_file(local, self.config_path(ctx))
        finally:
            local.unlink(missing_ok=True)
        ctx.say(f"web.config written to {self.config_path(ctx)}")
        return self._succeeded(started)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Delete the file again.

        Safe unconditionally: it lives inside this run's own release directory, which nothing is
        serving until the cutover step points the junction at it.

        TAGS: rollback, web-config, filesystem
        """
        started = self._started()
        target = self.config_path(ctx)
        if not path_exists(ctx, target):
            return self._skipped(started, f"{target} is already gone")
        result = ctx.run(f'Remove-Item -Path "{target}" -Force')
        if result.failed:
            return self._failed(started, f"Could not remove {target}", result)
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Read the file back and confirm it is the configuration that was generated.

        Compared line by line with surrounding whitespace dropped, because the round trip through
        a text stream normalises line endings and nothing about a `web.config` depends on them.

        TAGS: verification, web-config, transfer
        """
        started = self._started()
        target = self.config_path(ctx)
        result = ctx.run(f'Get-Content -Path "{target}"')
        if result.failed:
            return self._failed(started, f"Could not read {target}", result)
        if _collapse(result.stdout) != _collapse(self.content):
            return self._failed(
                started, f"{target} does not match the configuration that was generated"
            )
        return self._succeeded(started, result)


class StartSiteStep(Step):
    """
    Start the site, which is where a binding collision finally announces itself.

    A port can read as free in every live table and still be claimed in configuration by a stopped
    site, and IIS only notices when somebody starts the second one. The crowded estate this
    project is tested against contains exactly that situation, so this step's failure is a case
    the executor is expected to meet rather than an unlikely one.

    TAGS: site, run-state, port-conflict, stopped-site, appcmd
    """

    kind = StepKind.SITE
    slug = "iis.start"

    def __init__(self, *, step_id: str = "") -> None:
        super().__init__(step_id=step_id)
        self._started_here = False

    @property
    def title(self) -> str:
        """
        The plan-table heading for this step.

        TAGS: step, presentation
        """
        return "Start the site"

    def commands_preview(self, ctx: StepContext) -> tuple[str, ...]:
        """
        The state probe, then the start.

        TAGS: command-preview, site, approval
        """
        name = safe_argument(ctx.spec.site_name)
        return (
            f'{APPCMD} list site /site.name:"{name}"',
            f'{APPCMD} start site /site.name:"{name}"',
        )

    def execute(self, ctx: StepContext) -> StepResult:
        """
        Start the site unless it is already running.

        TAGS: site, run-state, execution, skip-conditions
        """
        started = self._started()
        name = safe_argument(ctx.spec.site_name)
        if self._state(ctx, name).lower() == "started":
            return self._skipped(started, f"site {name!r} is already started")
        result = ctx.run(f'{APPCMD} start site /site.name:"{name}"')
        if result.failed:
            return self._failed(started, f"Could not start site {name!r}", result)
        self._started_here = True
        ctx.say(f"Site {name!r} started")
        return self._succeeded(started, result)

    def rollback(self, ctx: StepContext) -> StepResult:
        """
        Stop the site, but only when this run started it.

        A site that was already serving stays serving. Stopping one because a later step of our
        deployment failed would take a working site off the air to tidy up after ourselves.

        TAGS: rollback, site, run-state, safety
        """
        started = self._started()
        name = safe_argument(ctx.spec.site_name)
        if not self._started_here:
            return self._skipped(started, f"site {name!r} was already running before this run")
        result = ctx.run(f'{APPCMD} stop site /site.name:"{name}"')
        if result.failed:
            return self._failed(started, f"Could not stop site {name!r}", result)
        self._started_here = False
        return self._rolled_back(started, result)

    def verify(self, ctx: StepContext) -> StepResult:
        """
        Confirm IIS reports the site as started.

        TAGS: verification, site, run-state
        """
        started = self._started()
        name = safe_argument(ctx.spec.site_name)
        state = self._state(ctx, name)
        if state.lower() == "started":
            return self._succeeded(started)
        return self._failed(started, f"site {name!r} reports state {state or 'unknown'!r}")

    def _state(self, ctx: StepContext, name: str) -> str:
        """
        Read the site's run state, or "" when IIS does not report one.

        TAGS: site, run-state, appcmd, parsing
        """
        result = ctx.run(f'{APPCMD} list site /site.name:"{name}"')
        if result.failed:
            return ""
        for line in result.stdout.splitlines():
            if f'"{name.lower()}"' in line.lower():
                return site_state(line)
        return ""


def _collapse(text: str) -> str:
    """
    Reduce text to its non-blank lines with surrounding whitespace removed.

    TAGS: normalization, verification, web-config
    """
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())

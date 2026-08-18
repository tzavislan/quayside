# Hosting Next.js with HttpPlatformHandler

Why quayside puts Node behind HttpPlatformHandler rather than ARR or iisnode, what the generated
`web.config` looks like, what Next.js has to produce for it to work, and what the arrangement
cannot do.

TAGS: httpplatform, iis, hosting, nextjs, standalone-build, web-config, arr, iisnode, deployment
LINKS:
- [safety-model.md](safety-model.md) — the server-global hazards that rule ARR out
- [architecture.md](architecture.md) — where `core/webconfig/` and `core/build/` sit in the pipeline
- [server-prep.md](server-prep.md) — the IIS prerequisites this assumes

---

## 1. Three ways to host Node on IIS; two of them are wrong here

### ARR (Application Request Routing) — rejected

ARR is the usual answer: run Node on some port, install ARR + URL Rewrite, and reverse-proxy to it.
It is the wrong answer for a box with other people's sites on it.

- **"Enable proxy" is a server-global switch.** It lives in
  `system.webServer/proxy` in `applicationHost.config`, not in your site's `web.config`. Turning it
  on affects the whole web server.
- **Turning it on silently activates dormant rules.** URL Rewrite rules with an absolute-URL action
  (`<action type="Rewrite" url="http://…" />`) do nothing while the proxy is disabled. The instant
  it is enabled, every such rule on **every site on the machine** starts proxying. These rules
  accumulate on long-lived servers — a half-finished migration, a staging experiment, a vendor's
  installer. You will not know they are there, and neither will the person who put them there.
- **The tuning knobs are shared.** `timeout`, `responseBufferLimit`, `preserveHostHeader`, and the
  rest are properties of the server-wide proxy section. Setting `preserveHostHeader` because your
  app needs the original `Host` changes it for every other proxied site on the box too.
- **You still have to run and supervise Node yourself** — a Windows service via nssm/WinSW, or a
  scheduled task, or pm2 — and pick a fixed backend port that nothing else will ever take.

quayside *detects* ARR (see §8) so it can warn you about dormant rules, and it never enables or
configures it.

### iisnode — rejected

iisnode was the purpose-built answer and is unmaintained. quayside detects an `iisnode` handler on
existing sites and reports it, so you know what is on the box, but it will never deploy one.

### HttpPlatformHandler — chosen

HttpPlatformHandler is a Microsoft IIS module that starts an arbitrary process, hands it a port,
and forwards HTTP requests to it. It is the same mechanism ASP.NET Core's module uses, generalised
to any executable.

| Property | Consequence |
|---|---|
| Configured entirely in the site's own `web.config` | Nothing quayside writes for this site can affect another site. This is the whole argument. |
| Supervises the child process itself | Starts it with the app pool, restarts it on crash, kills it on recycle or stop. No nssm, no pm2, no scheduled task, no orphaned `node.exe`. |
| Allocates a free loopback port and injects it as `%HTTP_PLATFORM_PORT%` | No fixed backend port to reserve, document, collide with, or leave behind. The port is chosen fresh each start. |
| Process identity is the app pool identity | Filesystem permissions are the ordinary IIS ones you already reason about. |

The single server-global act it requires is installing the module itself — one MSI, once per
machine — which is why that step is gated behind typed confirmation (§7).

## 2. How the port injection works

```
        request                    forward to 127.0.0.1:<chosen port>
client ──────────► IIS ──► HttpPlatformHandler ──────────────────────► node.exe server.js
                                    │                                        ▲
                                    │  picks a free port at process start    │
                                    └──► sets %HTTP_PLATFORM_PORT% ──────────┘
                                         (substituted into arguments and
                                          into <environmentVariables>)
```

The handler picks the port, so nothing needs to agree on one in advance. quayside passes it to the
app through `PORT`, which is what the Next.js standalone server reads. `HOSTNAME` is pinned to
`127.0.0.1` so the Node process is reachable only through IIS and never directly from the network.

## 3. The generated `web.config`

This is what `core/webconfig/` emits into each release directory. Every attribute is here on
purpose.

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.webServer>

    <!-- One wildcard handler. Everything - pages, API routes, and the /_next/static
         assets - goes to Node; the Next.js standalone server serves its own statics.
         Handler entries defined at site level take precedence over the inherited ones,
         which is why no <remove> is needed. quayside rewrites this file wholesale on
         every deploy, so entries cannot accumulate. -->
    <handlers>
      <add name="httpPlatformHandler"
           path="*"
           verb="*"
           modules="httpPlatformHandler"
           resourceType="Unspecified"
           requireAccess="Script" />
    </handlers>

    <httpPlatform
        <!-- Absolute path to the tool-owned, side-by-side Node. Never a bare "node.exe":
             that resolves through PATH, so the app's runtime would change whenever
             anything else on the machine touched PATH. A bare interpreter name is a
             lint error in this repo. -->
        processPath="C:\quayside\runtimes\node-22.14.0-x64\node.exe"

        <!-- The release's own absolute path, deliberately not routed through the
             "current" junction, so a running process is unambiguously attributable to
             one release. -->
        arguments="&quot;C:\quayside\sites\zavventures\releases\2026-08-10T18-22-31Z\server.js&quot;"

        <!-- Log outside the release directory so logs survive release swaps and
             rollbacks. The handler does not rotate this file - see §6. -->
        stdoutLogEnabled="true"
        stdoutLogFile="C:\quayside\sites\zavventures\logs\stdout"

        <!-- A cold Next.js start on a modest VPS can exceed the 10s default and get
             killed mid-boot, which surfaces as an unexplained 502.3. -->
        startupTimeLimit="120"
        startupRetryCount="3"

        <!-- Cap on how long the handler waits for a response before returning 502. -->
        requestTimeout="00:04:00"

        <!-- The Next.js standalone server is a single Node process; more than one
             instance here means two processes fighting over the same port. -->
        processesPerApplication="1"

        <!-- No Windows authentication in play; do not hand the child a token. -->
        forwardWindowsAuthToken="false">

      <!-- Requires HttpPlatformHandler 1.2 or newer. On 1.1 the port can only be
           injected by substituting %HTTP_PLATFORM_PORT% into `arguments`. -->
      <environmentVariables>
        <environmentVariable name="PORT" value="%HTTP_PLATFORM_PORT%" />
        <!-- Bind to loopback only: the Node process must be unreachable except
             through IIS. -->
        <environmentVariable name="HOSTNAME" value="127.0.0.1" />
        <environmentVariable name="NODE_ENV" value="production" />
      </environmentVariables>
    </httpPlatform>

    <!-- Without this, IIS discards the body of any 4xx/5xx Node returns and
         substitutes its own error page - so a custom Next.js 404 or error page
         silently stops appearing in production. -->
    <httpErrors existingResponse="PassThrough" />

    <!-- HttpPlatformHandler does not proxy WebSocket upgrades. Leaving the IIS
         WebSocket module enabled produces a connection that half-works and fails
         confusingly; refusing the upgrade outright is the honest behaviour. -->
    <webSocket enabled="false" />

  </system.webServer>
</configuration>
```

> XML comments cannot appear between attributes in a real file. The annotations above are for
> reading; the emitted `web.config` carries them as a single leading comment block naming the
> deployment id, the release, and the tool version.

### App pool requirements

| Setting | Value | Why |
|---|---|---|
| `managedRuntimeVersion` | `""` (**No Managed Code**) | There is no .NET in this pipeline. `"v4.0"` loads the CLR for nothing. |
| `enable32BitAppOnWin64` | `False` | |
| Identity | `ApplicationPoolIdentity` | The Node process inherits it; grant that identity read+execute on the release tree and modify on the logs directory |
| `startMode` | `AlwaysRunning` (optional) | Avoids a cold Next.js start on the first request after a recycle |
| Idle timeout | `0` (optional) | Otherwise the pool shuts down after 20 idle minutes and the next visitor pays the cold start |

The pool is dedicated to this site and is tool-owned. Recycling it restarts only our Node process —
which is exactly why quayside never needs `iisreset`.

## 4. What Next.js must produce

`output: "standalone"` is mandatory. A default `next build` never emits `server.js`, so there is
nothing for `processPath` to run. The `standalone-build` preflight check FAILs rather than letting
you deploy a build that cannot start.

```ts
// next.config.ts
import path from "node:path";
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "standalone",
  // Pins the dependency trace to this directory so the copied node_modules subset stays
  // inside the project instead of walking up into the user profile. Essential in a
  // monorepo or under pnpm.
  outputFileTracingRoot: path.join(__dirname),
  poweredByHeader: false,
  reactStrictMode: true,
};

export default nextConfig;
```

**Next does not copy everything you need.** `.next/standalone` contains `server.js`, a traced
`node_modules` subset, `package.json`, and the server build — but not the static assets. Three
things must be assembled:

| Source | Destination in the deployed tree |
|---|---|
| `.next/standalone/**` | the release root |
| `.next/static` | `<release>/.next/static` |
| `public` | `<release>/public` |

Miss the second and every page renders unstyled with a console full of 404s for `/_next/static/…`.

**Assemble with `robocopy`, not `shutil.copytree`.** pnpm's standalone output contains junctions,
which `copytree` follows or fails on depending on the layout. Also: **robocopy exit codes 0–7 mean
success**; anything below 8 is informational. Treating a non-zero exit as failure will make every
deploy look broken.

```powershell
robocopy "<proj>\.next\standalone" "<stage>"                /E /R:2 /W:2 /NFL /NDL /NJH /NJS /NP
robocopy "<proj>\.next\static"     "<stage>\.next\static"   /E /R:2 /W:2 /NFL /NDL /NJH /NJS /NP
robocopy "<proj>\public"           "<stage>\public"         /E /R:2 /W:2 /NFL /NDL /NJH /NJS /NP
```

**Start it with `node server.js`. Never `next start`.** `next start` expects the full development
dependency tree, ignores the standalone layout, and defeats the entire point of tracing.

**`NEXT_PUBLIC_*` variables are baked into the client bundle at build time.** Changing one on the
server does nothing at all — the old value is already compiled into the JavaScript. quayside's
environment-variable editor labels these **"requires rebuild"** for exactly this reason.

## 5. On-server layout

```
C:\quayside\
├─ runtimes\
│  └─ node-22.14.0-x64\node.exe          side-by-side, absolute path pinned in web.config
└─ sites\zavventures\
   ├─ payload\                            upload staging for the tar archive
   ├─ releases\
   │  ├─ 2026-08-03T09-14-02Z\            previous release, retained for rollback
   │  └─ 2026-08-10T18-22-31Z\            server.js, .next\, public\, web.config
   ├─ current  ──►  releases\2026-08-10T18-22-31Z     (junction; the site's physicalPath)
   └─ logs\
      └─ stdout*.log
```

Release activation is a junction repoint followed by an app-pool recycle. The repoint is atomic and
does not disturb the running process's open handles; the recycle is what moves traffic to the new
release. Rollback is the same two operations with the previous target — which is why it is fast and
why the previous release is kept.

The archive is extracted server-side with **`tar.exe -xf`**, not `Expand-Archive`. On a standalone
`node_modules` tree, with its many thousands of small files, the difference is large enough to
change how a deploy feels.

## 6. Known limitations

| Limitation | Consequence and mitigation |
|---|---|
| **No WebSocket proxying.** HttpPlatformHandler forwards HTTP; it does not relay upgrade handshakes. | Anything needing WebSockets (a live-reload dev feature, a socket.io channel) will not work through this handler. The generated config disables the IIS WebSocket module for the site so the failure is immediate and legible rather than intermittent. If you need WebSockets, this hosting model is the wrong one — and ARR's server-global cost is the price. |
| **No stdout log rotation.** The handler appends to `stdoutLogFile` forever. | On a busy site this becomes a multi-gigabyte file that eventually fills the volume and takes down every site on the machine — a server-global outage caused by a logging default. **quayside prunes the log directory on every deploy** (roll the active file, keep a bounded number of aged files). That step is not optional and must not be removed. |
| **No `X-Forwarded-*` headers are synthesised.** | The original `Host` is forwarded, but anything expecting `X-Forwarded-Proto` to distinguish HTTP from HTTPS will not see it. Terminate TLS at IIS and let the app trust `Host`, or add the headers with an inbound rewrite rule scoped to this site. |
| **IIS request limits apply before Node sees the request.** | The default `maxAllowedContentLength` is 30,000,000 bytes; larger uploads are rejected by IIS with a 404.13 that never reaches the app. Raise it in this site's own `web.config` if you need to — it is per-site, so it is safe. |
| **HTTP/1.1 to the backend.** | The loopback hop is HTTP/1.1 regardless of what the client negotiated with IIS. Irrelevant for correctness, occasionally relevant for benchmarks. |
| **One process per application.** | The Next.js standalone server is single-process by design; `processesPerApplication` above 1 gives you two processes contending for one injected port. Scale with more app-pool worker processes only if you have first made the app genuinely stateless. |

## 7. The one-time module install, and why it is gated

If `module-httpplatform` reports the module absent, it must be installed once per machine:

- **HttpPlatformHandler 1.2 (x64):** <https://go.microsoft.com/fwlink/?LinkId=690721>

The installer registers a **global** IIS module and **restarts IIS** to load it. That is a
server-global action with a brief outage for every site on the box, so quayside treats it as one:

- It is a distinct, clearly labelled plan step, never a silent prerequisite.
- It trips `gate.server-global`, which requires typing the machine's hostname to proceed.
- The gate text states plainly that IIS will restart and every site on the machine will drop
  connections for a few seconds.
- It is skipped entirely when the module is already present, which is the common case on any box
  that has hosted a Python or Java application before.

If you would rather do it during your own maintenance window, install it by hand first; the check
will pass and the step will not appear in the plan.

## 8. Recognising the other patterns

The inventory classifies every existing site by reading its `web.config`, because you cannot avoid
disturbing something you have not identified.

| Signal in a site's `web.config` | Classified as | quayside's posture |
|---|---|---|
| `AspNetCoreModule` / `AspNetCoreModuleV2` handler | .NET Core | Leave alone. Note the pool is No Managed Code, same as ours. |
| `httpPlatformHandler` handler | HttpPlatformHandler-hosted | Ours if the ownership registry says so; otherwise someone else's — leave alone |
| `iisnode` handler | Legacy iisnode | Report it. Unmaintained. Never deploy one. |
| `<action type="Rewrite" url="http://…" />` with an absolute URL | ARR reverse proxy | Harvest the loopback port it targets and treat it as **reserved** in `port-conflict-union`; list the rule in `arr-dormant-rules` |
| App pool `managedRuntimeVersion` of `v4.0` / `v2.0` | Classic .NET | Leave alone |

ARR's presence is probed with `appcmd list config -section:system.webServer/proxy`. When ARR is not
installed this returns **`Unknown config section`**. That error *is* the absence signal — code that
treats it as a failure will report a healthy server as broken.

## 9. Troubleshooting

| Symptom | Cause |
|---|---|
| **502.3** Bad Gateway | Node did not start, or did not bind `%HTTP_PLATFORM_PORT%` within `startupTimeLimit`. Read `stdoutLogFile`; raise the limit for slow cold starts. |
| **500.19** Internal Server Error | `web.config` is invalid, or it references `modules="httpPlatformHandler"` on a machine where the module is not installed. |
| **502.5** Process Failure | `processPath` is wrong, or the app pool identity cannot execute it. |
| Site comes up, then dies repeatedly | `rapidFailsPerMinute` has tripped the pool. The real error is in the stdout log; the crash is upstream of IIS. |
| Pages render unstyled, `/_next/static/…` 404s | `.next/static` was not copied into the release. |
| Custom 404 or error page replaced by an IIS page | `<httpErrors existingResponse="PassThrough" />` is missing. |
| App generates `http://` links behind HTTPS | No `X-Forwarded-Proto`; see §6. |
| Changing an env var has no effect on the browser bundle | It is a `NEXT_PUBLIC_*` variable, baked at build time. Rebuild. |
| Volume slowly fills with no obvious cause | The unrotated stdout log. Check `logs\`. |

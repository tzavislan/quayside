# TAGS vocabulary

The controlled vocabulary for the `TAGS:` line that every source file, every folder README, and
every document in this repository carries.

TAGS: tags, taxonomy, vocabulary, conventions, documentation, cross-links
LINKS:
- [../CODING_RULES.md](../CODING_RULES.md) — rules 2 and 3 make the tag line mandatory; this file supplies the words
- [architecture.md](architecture.md) — the module structure the domain groups mirror
- [codemap.md](codemap.md) — the module index that surfaces these tags per file
- [../tests/meta/conventions.py](../tests/meta/conventions.py) — the parser that extracts and validates these lines

---

## Why this file exists

Tags let someone who knows *what a file is about* find it without knowing what it is *called*.
`grep -rn "TAGS.*port-conflict" src/ scripts/` reaches the collector, the model, the checks, and
the tests in one command — across four directories whose filenames share nothing.

That only works if the words are stable. A vocabulary where one file says `powershell`, another says
`ps`, and a third says `pwsh-remoting` finds nothing. Hence:

> **The rule: reuse an existing tag before inventing one. If you must invent one, add it to this
> file in the same commit that introduces it.**

A tag in a header block with no entry here is documentation drift, and it is treated the same as a
missing docstring.

## How to choose tags

Three to seven tags. Aim for the set that would let someone find this file when they know the
problem but not the filename.

1. **A domain tag** — which part of the system this is: `transport`, `inventory`, `safety`,
   `planning`, `execution`, `gui`, `testing`, `documentation`.
2. **A role or shape tag** — what the file *is*: `value-object`, `enum`, `collector`, `meta-tests`,
   `package-map`, `runbook`.
3. **The specifics** — the concepts a searcher would actually type: `sni`, `wow64`,
   `stale-reservation`, `content-hash`.

Tags are lowercase, hyphenated, comma-separated. They name *concepts*, never filenames, never
versions, never the language a file happens to be written in. `utils`, `helper`, `misc`, `common`,
and `code` are not tags — they match everything and therefore locate nothing.

A tag's group below is organisational only. Tags cross domains freely: `tests/meta/test_layering.py`
carries `layering` even though `layering` is filed under Documentation and architecture.

## Canonical forms

Where two spellings could both seem natural, one is canonical. These are settled; do not
reintroduce the variant.

| Use | Not | Because |
|---|---|---|
| `port-conflict` | `ports`, `port-conflicts` | The concept is the conflict, not the number |
| `meta-tests`, `unit-tests`, `integration-tests`, `gui-tests` | singular forms | Test-suite tags name a suite, which is plural |
| `binding`, `certificate`, `ticket` | `bindings`, `certificates`, `tickets` | Domain nouns are singular — except where a file is *about* the collection, where the plural is allowed |
| `ownership-registry` | `ownership` | The registry is the artefact; bare `ownership` is ambiguous with file ACLs |
| `safety-check` | `check`, `checks` | Distinguishes a preflight check from `verification` at apply time |
| `gate` | `gates`, `approval-gate` | Matches `GateId` in the model |
| `headless-qt` | `headless` | `headless` alone reads as server-side rendering |
| `content-hash` | `hash`, `plan-hash` | Matches the field name on `DeploymentPlan` |
| `ui-primitive` | `primitive` | Bare `primitive` reads as a scalar type |
| `canonical` | `canonical-url` | The concept is canonicality; the URL is what it is expressed as |

---

## Cross-cutting shapes

Tags that describe what a piece of code *is*, independent of domain.

| Tag | Meaning |
|---|---|
| `value-object` | An immutable dataclass carrying data and no behaviour beyond derived properties |
| `enum` | Defines an enumeration of a closed set of states |
| `immutability` | Frozen state, or a method returning a modified copy rather than mutating |
| `factory` | A constructor helper that builds a valid instance from looser inputs |
| `lookup` | Indexed retrieval from a collection |
| `presentation` | Renders a value for a human — a label, a summary line, a formatted size |
| `normalization` | Canonicalises input so equal things compare equal |
| `comparison` | Decides whether two normalised values are the same thing, and reports how they differ |
| `aggregation` | Combines many results into one |
| `summary` | A one-line or counted overview of a larger structure |
| `data-layer` | Defines shared types the rest of the system is written against |
| `re-export` | Surfaces names from submodules at package level |
| `package` | A package `__init__` |
| `package-map` | A folder README that maps a package's contents |
| `invariant` | Enforces a condition that must always hold |
| `defaults` | Supplies fallback values when a source omits them |
| `defensive` | Tolerates malformed or absent input rather than raising |
| `source-of-truth` | The authoritative record for a fact other code must not guess at |
| `side-effect-free` | Guaranteed to change nothing — important on anything touching a live server |
| `diff` | Compares two states and reports the difference |
| `request` | Describes something asked for, as opposed to something observed |
| `result` | Describes an outcome after the fact |
| `record` | A durable entry written for later reading |
| `error`, `errors`, `error-handling` | Exception types, and code that classifies or recovers from failure |
| `exceptions`, `base-class` | The exception hierarchy itself, and the root every engine error inherits from |
| `configuration` | Settings, profiles, and requests, and the validation that rejects a malformed one |
| `connectivity` | Whether a host can be reached at all, as distinct from whether it accepts credentials |
| `exit-code` | Propagating a remote command's exit status back to the caller |
| `failure-messages` | Composes the text a human reads when something fails |
| `reporting` | Assembles findings for output |
| `validation` | Checks input against a contract |
| `serialization` | Converts between objects and JSON/XML/text |
| `json`, `xml` | The specific format being produced or parsed |
| `encoding` | Character-set handling — UTF-8 preambles, UTF-16LE payloads, BOM traps |
| `hashing`, `sha256`, `digest` | Content fingerprinting |
| `timestamp`, `datetime`, `timezone`, `timing` | Time values, their normalisation, and duration measurement |
| `path`, `filesystem`, `traversal` | Filesystem locations and walking them |
| `cache` | Memoised expensive lookups |
| `threading` | Work moved off the calling thread, and the deadline that abandons it |
| `iteration` | Walks a collection as its main job |
| `command` | Builds a command string for something else to run |
| `windows` | Behaviour that exists only because the target is Windows |
| `security`, `secrets` | Trust decisions, credentials, and anything that must not be logged |
| `command-injection` | Guards against untrusted input reaching a command line |
| `sanitization` | Strips identifying or sensitive material from data |
| `version` | Version discovery, comparison, or reporting |
| `file-version` | A binary's own version resource, read from the file because the configuration referencing it records no version |
| `detection` | Determines which of several possible things is present |

## Transport

| Tag | Meaning |
|---|---|
| `transport` | Implements or consumes the remote-command contract |
| `remoting` | Executing commands on another machine, transport-agnostic |
| `ssh` | The SSH transport |
| `openssh` | Specific to Microsoft's Windows OpenSSH — `administrators_authorized_keys`, the PTY exit-status trap |
| `winrm` | The WinRM/PSRP transport |
| `powershell` | Constructs, encodes, or reasons about PowerShell that runs remotely |
| `powershell-quirk` | A documented PowerShell behaviour that breaks the obvious approach — single-element array collapsing, `$LASTEXITCODE` semantics, PS7 module shims |
| `native-command` | Invoking a non-PowerShell executable and handling its streams |
| `here-strings` | PowerShell here-string quoting rules |
| `stdout`, `stderr` | Stream capture and separation |
| `command-line` | Process command lines, as data or as a length constraint |
| `server-profile` | A saved target: address, ports, transport preference |
| `connection-settings` | Timeouts, retries, and backoff for reaching a server |
| `timeout`, `retry`, `backoff` | The individual settings and the logic that applies them |
| `credentials` | Obtaining or handling secrets at connect time |
| `keyring` | Windows Credential Manager storage specifically — passwords only, ~1280-character blob cap |
| `transfer` | Moving a file to or from the server |

## Inventory

| Tag | Meaning |
|---|---|
| `inventory` | Collecting or representing a server's current state |
| `collector` | The server-side script or a section of it that gathers one category of facts |
| `read-only` | Guarantees, or is constrained to, causing no change |
| `read-only-scan` | The static analysis that proves the collector mutates nothing |
| `provenance` | Records where a snapshot came from, when, and under what identity |
| `partial-data` | Handles a section failing without losing the rest of the snapshot |
| `snapshot` | The immutable server picture as a whole |
| `parsing` | Turns raw output into typed objects |
| `discovery` | Finds the items to operate on before operating on them |
| `filtering` | Excludes items from a discovered set |
| `system` | Machine-level facts: OS, edition, PowerShell version |
| `iis-version`, `elevation` | The IIS version, and administrator-token verification |
| `appcmd` | Invokes or parses `appcmd.exe`, including `/xml` output |
| `webadministration` | Uses the `WebAdministration` / `IISAdministration` modules |
| `wow64` | 32-bit redirection of `System32`, and the `Sysnative` workaround |
| `cim` | `Get-CimInstance` queries — `Win32_Process`, `Win32_Service` |
| `process` | Running processes and their command lines |
| `service` | Windows services and their configuration |
| `registry` | Reads from `HKLM` |
| `netsh`, `netstat` | Invokes or parses those tools |
| `disk`, `capacity` | Volume free space and the headroom calculation |

### IIS objects

| Tag | Meaning |
|---|---|
| `iis` | IIS concepts generally |
| `site` | An IIS site |
| `application` | An IIS application within a site |
| `virtual-directory` | A virtual directory and its physical path |
| `app-pool` | An application pool |
| `no-managed-code` | The empty `managedRuntimeVersion` that .NET Core and Node sites use |
| `pipeline-mode` | Integrated versus Classic |
| `identity` | The app pool identity a worker process runs as |
| `idle-timeout`, `start-mode` | Pool lifecycle settings that affect cold starts |
| `run-state` | Started, stopped, or transitioning |
| `stopped-site` | A stopped site specifically — it still owns its bindings and reclaims them on start |
| `global-module` | A server-level IIS module registration |
| `application-host-config` | `applicationHost.config` — read, never written directly |
| `web-config` | A site's own `web.config` |
| `handler` | A handler mapping within a `web.config` |
| `hosting-pattern` | Classifying how an existing site is hosted |
| `httpplatform` | HttpPlatformHandler specifically |
| `iisnode` | The legacy iisnode handler — detected, never deployed |
| `arr` | Application Request Routing |
| `reverse-proxy`, `rewrite`, `proxy-target` | Proxy behaviour, URL Rewrite rules, and the loopback port a rule points at |

### Bindings, TLS, and ports

| Tag | Meaning |
|---|---|
| `binding` | An IIS site binding and its `IP:port:hostHeader` form |
| `host-header` | The host header component of a binding |
| `ssl` | TLS configuration generally |
| `sni` | Server Name Indication and `sslFlags` semantics |
| `central-certificate-store` | The CCS `sslFlags` variants |
| `catch-all` | The `0.0.0.0:443` machine-wide certificate binding |
| `certificate`, `certificates` | Certificate store contents and selection |
| `expiry` | Certificate validity windows |
| `http-sys` | HTTP.sys state: URL groups, URL ACLs, certificate bindings |
| `port-conflict` | Port ownership and collision detection |
| `iis-binding`, `tcp-listener`, `url-acl`, `url-group` | The four conflict sources, named individually |
| `stale-reservation` | A URL ACL with nothing behind it — reported as WARN, never FAIL |
| `excluded-port-range`, `hyper-v` | Ranges Hyper-V reserves, which refuse binds with no useful message |
| `union` | Combining the four port sources, none of which is sufficient alone |

### Node discovery

| Tag | Meaning |
|---|---|
| `node` | Node.js installations or processes on the server |
| `runtime` | The pinned side-by-side interpreter quayside owns |
| `nvm`, `symlink` | nvm-managed installs and the global symlink `nvm use` would swap |
| `npm`, `pnpm`, `yarn` | Package managers |
| `package-manager`, `lockfile` | Package-manager selection and the lockfile that reveals it |
| `nssm`, `winsw`, `pm2` | Process supervisors that may already be running Node on the box |
| `msi` | Installer packages, including the HttpPlatformHandler one |
| `install` | Installing a runtime or module |
| `dump` | Reading a supervisor's state without disturbing it |

## DNS

The one fact about a deployment that does not live on the server. See
[`src/quayside/core/dns/README.md`](../src/quayside/core/dns/README.md).

| Tag | Meaning |
|---|---|
| `dns` | Where a hostname points, as opposed to what the server is doing |
| `resolution` | Performing a lookup and reporting the three outcomes it can have: addresses, no address record, or a lookup that did not complete |
| `a-record` | An address record — `A` for IPv4, `AAAA` for IPv6 |
| `cname` | An alias record, and the rule that `www` follows the apex through one rather than repeating its address |

## Safety

| Tag | Meaning |
|---|---|
| `safety` | Exists to prevent harm to the server |
| `safety-rule` | Implements one of the numbered rules in `CODING_RULES.md` §6 |
| `safety-check` | An individual preflight check |
| `preflight` | The check-running phase as a whole |
| `severity` | The `PASS` / `WARN` / `FAIL` scale |
| `evidence` | The structured facts behind a verdict, kept unrendered so tests can assert on them |
| `remediation` | The action text telling an operator how to clear a finding |
| `report` | The aggregate of all check results |
| `approval` | Whether a human may proceed, and what they are agreeing to |
| `gate` | An action requiring explicit confirmation before it can run |
| `risk` | Blast radius as a value |
| `server-global` | Affects every site on the machine |
| `site-local` | Affects only the site being deployed |
| `ownership-registry` | The record of what quayside created and manages |
| `drift-detection` | Divergence between recorded and actual state |
| `staleness` | Whether a snapshot still describes the server, by age or by content |
| `change-token` | `InventorySnapshot.change_token` — the configuration fingerprint a plan is bound to, and the comparison that discards a plan whose server moved |
| `maintenance-window` | An arranged outage, and the gate that authorises the one server-global install quayside needs |
| `path-overlap` | Nested or shared physical paths between sites |
| `dry-run` | Executes a plan against nothing, to prove it is well formed |
| `audit-trail` | A durable, append-only record of what was done |
| `veto` | A refusal that no other part of the system can override |
| `enforcement` | A rule made mechanical rather than advisory |

## Planning

| Tag | Meaning |
|---|---|
| `planning` | Turning a request plus a snapshot into an ordered plan |
| `plan` | The `DeploymentPlan` object |
| `plan-step` | A single described step |
| `step` | A step in the abstract, including its executable counterpart |
| `step-status` | The lifecycle state of a step during apply |
| `command-preview` | The exact command text a step shows before anyone approves it |
| `content-hash` | The plan fingerprint that makes approval non-transferable to a rebuilt plan |
| `ordering` | Why steps must run in a particular sequence |
| `taxonomy` | Classifies into a closed set of kinds |
| `deployment` | The end-to-end act of putting a site on a server |
| `deployment-spec` | The validated request |
| `deployment-engine` | Core as a whole, from a caller's point of view |
| `project` | The local Next.js project on disk |
| `nextjs` | Next.js-specific behaviour |
| `build` | Producing the local build output |
| `standalone` | The `output: "standalone"` requirement and its artefacts |
| `environment` | Application environment variables |
| `build-time` | Baked at build time — `NEXT_PUBLIC_*`, which a server-side change cannot affect |

## Execution

| Tag | Meaning |
|---|---|
| `execution` | Applying a plan against a real server |
| `apply` | The apply phase and its result |
| `verification` | Confirming a step did what it claimed |
| `rollback` | Undoing applied steps |
| `artifact` | The packaged payload that crosses the wire |
| `release`, `release-id` | A deployed version on the server, and its identifier |
| `retention` | How many previous releases are kept, and why rollback depends on it |
| `tar` | Archiving and `tar.exe -xf` extraction |
| `junction` | A Windows directory junction — the `current` pointer a release swap and its rollback move |
| `backup` | Capturing prior state so it can be restored |
| `health`, `monitoring` | Post-deploy state of a deployed site |
| `skip-conditions` | Deciding a step is already satisfied and need not run |

## GUI

| Tag | Meaning |
|---|---|
| `gui` | Part of the user interface |
| `pyside6` | PySide6-specific concerns, including licensing |
| `controllers` | The adaptation layer between core and the UI |
| `ux` | Whether a human can actually use the thing |
| `visual-review` | Judgement passed on rendered output rather than source |
| `layout`, `contrast`, `accessibility` | Spacing and hierarchy, colour legibility, and usability for impaired users |
| `design` | Deliberate visual or interaction decisions |

## Testing

| Tag | Meaning |
|---|---|
| `testing` | Any test or test-support code |
| `pytest`, `pytest-qt` | The frameworks in use |
| `test-infrastructure` | Machinery tests depend on rather than a test itself |
| `test-layout` | How the suite is organised |
| `unit-tests` | One unit in isolation — no Qt, no network, no server |
| `integration-tests` | Several units together against recorded fixtures |
| `gui-tests` | Real widgets, rendered offscreen |
| `meta-tests` | Enforces a rule from `CODING_RULES.md` |
| `rule-1` … `rule-7` | Names the specific rule a meta test enforces |
| `fixtures` | Shared pytest fixtures, or the sanitized data files under `tests/fixtures/` |
| `test-data` | Sample data a test reads |
| `scenario` | One named simulated estate the suite or the demo mode runs against |
| `headless-qt`, `offscreen` | Running Qt with no display |
| `screenshots`, `artifacts` | Images and run output under `tests/_artifacts/<ticket-id>/` |
| `quality-assurance` | Verification activity as a whole |
| `regression` | Reproduces a specific past failure |
| `self-check` | A test that validates its own checking machinery |
| `static-analysis`, `ast`, `tokenize` | Reading source without executing it |
| `line-counting`, `file-length` | The 600-line cap and how lines are counted |
| `header-blocks`, `docstrings`, `folder-readmes`, `documentation-rules` | The documentation rules and their checks |
| `imports`, `relative-imports`, `importlib`, `layering`, `dependency-direction` | Import analysis and the `ui → controllers → core` rule |
| `exemptions`, `scope` | Which nodes a rule applies to, and which are excused |
| `naming`, `stubs`, `decorators`, `properties`, `comments` | Source features a convention check inspects |
| `case-sensitivity` | Filesystem case behaviour that a naive check gets wrong on Windows |
| `packaging`, `wheel` | Distribution build concerns |
| `repository-layout` | Locating the repository root and its directories |

## Process

| Tag | Meaning |
|---|---|
| `workflow`, `process` | How work moves, and the surrounding procedure |
| `build-plan`, `phases`, `phase-gates` | The delivery plan and the checkpoints between phases |
| `qa`, `sign-off` | Verification, and the approval that closes a change |
| `triage`, `analysis`, `audit`, `code-review` | Assessment activity that produces findings rather than code |
| `tech-debt`, `refactoring`, `maintainability`, `performance` | Categories of finding |
| `dependency-audit` | Reviewing third-party packages |

## Documentation

| Tag | Meaning |
|---|---|
| `documentation` | The file's purpose is to explain, not to execute |
| `readme` | A folder README |
| `cross-links` | The `LINKS:` relationships between files |
| `tags`, `vocabulary`, `taxonomy` | This vocabulary and its curation |
| `conventions`, `coding`, `project-standards` | How work in this repo must be done |
| `project-overview` | Introduces the project to someone who has never seen it |
| `navigation` | Maps a directory or a document set |
| `architecture` | Structure and the reasoning behind it |
| `data-flow` | Traces how information moves through the system |
| `core`, `engine` | The deployment engine as a subject |
| `entry-point` | Where execution begins |
| `runbook`, `server-prep` | Step-by-step operator instructions, and server preparation specifically |
| `threat-model` | States what is protected and from what |
| `licensing`, `lgpl`, `distribution` | Licence obligations and how the project ships |
| `codemap`, `module-index` | The per-module index in `codemap.md` |

---

## Website

The `zavventures` marketing site is a separate repository with a separate technology
stack, so its vocabulary is grouped here rather than scattered through the engine
sections above. Cross-cutting tags — `validation`, `error-handling`, `presentation`,
`security`, `types` — are shared with the rest of this file and are not repeated.

### Framework and rendering

| Tag | Meaning |
|---|---|
| `app-router` | Next.js App Router conventions — the file-based route tree, not the pages router |
| `root-layout` | The document shell every route renders inside |
| `routing` | Which URLs exist and how a request reaches a component |
| `dynamic-route` | A segment with a parameter, and the request-time resolution that makes it more than a static file |
| `static-generation` | Pre-rendering a route at build time, including `generateStaticParams` |
| `standalone-output` | The `output: "standalone"` build and the self-contained `server.js` it emits |
| `build-config` | Build-time configuration that changes what the deploy receives |
| `client-component` | A component that must run in the browser, with the reason it must |
| `state` | Component state and the interaction that changes it |
| `submit-handler` | What happens when a form is submitted |
| `metadata-routes` | The file conventions Next turns into `sitemap.xml`, `robots.txt`, and image endpoints |
| `error-boundary` | The component that renders in place of a subtree that threw |
| `not-found` | The 404 response and the page that renders it |

### SEO and structured data

| Tag | Meaning |
|---|---|
| `seo` | Anything whose purpose is how the page appears to a search engine |
| `metadata` | Title, description, and the tags derived from them |
| `canonical` | The single authoritative address for a page, and the origin it resolves against |
| `url` | Constructing or normalising an address |
| `sitemap` | The generated list of indexable URLs |
| `robots-txt` | Crawler directives at the site root |
| `crawling` | What a crawler is permitted or asked to do |
| `open-graph` | Open Graph tags and the card they produce |
| `social-preview` | The rendered image a social client shows for a link |
| `twitter-card` | The Twitter/X card variant of the same |
| `image-generation` | Drawing an image at build or request time rather than shipping a file |
| `next-og`, `satori` | The `next/og` renderer, and the CSS subset it actually supports |
| `structured-data` | Machine-readable description of the page's subject |
| `json-ld` | The `application/ld+json` serialisation of it |
| `schema-org` | The schema.org vocabulary the documents are written in |
| `organization`, `website`, `breadcrumb` | The specific schema.org types published |
| `escaping` | Neutralising characters that would otherwise break out of their context |

### Content and copy

| Tag | Meaning |
|---|---|
| `content` | The copy layer — strings kept out of the components that render them |
| `copy` | Prose written for a reader, as opposed to structured data |
| `site-data` | A module holding the site's own content collections |
| `site-constants` | Brand facts: name, domain, address, social profiles |
| `branding` | The visible identity — wordmark, logo, name |
| `marketing` | Written to persuade rather than to inform |
| `services` | The consulting offerings, as a subject |
| `portfolio`, `case-study`, `case-studies` | Delivered engagements, one record, and the collection |
| `about`, `contact`, `home` | The subject areas, as distinct from the routes that display them |
| `biography`, `principles`, `capabilities`, `tech-stack` | The about-page content groups |
| `engagement`, `terms` | How work is bought, and the commercial conditions |
| `qualification` | Copy whose job is to filter enquiries before they arrive |
| `conversion` | Copy or layout aimed at getting the reader to act |
| `faq` | Questions answered before they are asked |
| `related` | Selecting other entries to offer alongside the current one |
| `result` | A measured outcome attached to a case study (shared with the engine's `result`) |

### Routes

| Tag | Meaning |
|---|---|
| `home-page`, `services-page`, `portfolio-page`, `about-page`, `contact-page` | One tag per route file, so a search reaches the page rather than everything about its subject |

### Components and layout

| Tag | Meaning |
|---|---|
| `ui-component` | A composed, content-aware component |
| `ui-primitive` | A layout or presentation building block with no content knowledge |
| `container`, `section`, `hero`, `card` | The named layout pieces |
| `typography`, `headings` | Type scale and measure, and heading rank as document structure |
| `responsive` | Behaviour that changes with viewport width |
| `header`, `footer` | The site chrome above and below every page |
| `logo`, `svg` | The mark, and inline vector graphics generally |
| `call-to-action` | An element whose purpose is to prompt the next step |
| `links`, `lists` | Anchors and their semantics; list markup chosen for what it announces |
| `forms`, `contact-form` | Form markup and validation, and the enquiry form specifically |
| `contact-details`, `social`, `social-links` | The address block and the profile links |

### Accessibility

| Tag | Meaning |
|---|---|
| `landmarks` | `header`, `main`, `footer`, `nav` and the structure a screen reader navigates by |
| `skip-link` | The first focusable element, jumping past the chrome |
| `aria` | ARIA attributes generally |
| `aria-current` | Marking the active navigation destination |
| `aria-live` | A region announced when its contents change |


---

## Adding a tag

1. **Search first.** `grep -rhn "TAGS:" --include=*.py --include=*.ps1 --include=*.md . | sed 's/.*TAGS: *//' | tr ',' '\n' | sort -u`
   lists everything in use. Most new concepts turn out to be an existing tag plus one specific one.
2. **Check the canonical-forms table** before adding a plural, a synonym, or a near-miss.
3. **Add a row** to the right group with a real meaning — not a restatement of the tag. `retry` means
   "the retry policy and the code applying it", not "retrying".
4. **Same commit.** A vocabulary that lags the code is worse than none, because it looks
   authoritative and is not.
5. **Prefer the concept over the tool** when both fit. `port-conflict` outlives `netsh`; tag both
   only when the file genuinely does both.

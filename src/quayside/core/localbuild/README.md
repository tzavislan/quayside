# `core/localbuild/` — from a repository to one archive

The only part of the engine that runs entirely on the operator's machine. It inspects a Next.js
project, builds it with the project's own package manager, assembles what the build produced into
a deployable tree, and packs that tree into one zip with a SHA-256 attached.

Nothing here opens a transport or knows a server exists. The output is a `ReleaseArtifact`, and
that object is the whole interface to the rest of the pipeline.

TAGS: documentation, readme, package-map, build, nextjs, standalone, artifact
LINKS:
- [../README.md](../README.md) — the engine this package feeds
- [../models/project.py](../models/project.py) — `NextProject`, `BuildResult` and `ReleaseArtifact`
- [../safety/checks/currency.py](../safety/checks/currency.py) — the `standalone-build` check that consumes `verify_standalone`
- [../../../../docs/hosting-httpplatform.md](../../../../docs/hosting-httpplatform.md) — how the packed tree is served once it lands

---

## What lives here

| File | Purpose |
| --- | --- |
| [`nextjs.py`](nextjs.py) | Detects the project — package manager, Next version, build script, whether the config sets `output: "standalone"` — and runs the build as a child process whose every output line is streamed to an injected callback |
| [`package.py`](package.py) | Copies the three trees a standalone build produces into one staging directory, verifies the result, and zips it into a digest-carrying `ReleaseArtifact` |
| [`__init__.py`](__init__.py) | The package surface. Import from here, not from the modules |

## The three trees, and why this package exists

`next build` with `output: "standalone"` writes a self-contained server under `.next/standalone`,
and leaves two things out of it on purpose:

| Tree | What is in it | What happens if it is missing |
| --- | --- | --- |
| `.next/standalone` | `server.js`, the traced `node_modules`, the compiled server | Nothing starts — there is no entry point |
| `.next/static` | Every hashed JS and CSS chunk the browser requests | The site starts, serves HTML, and 404s every script and stylesheet |
| `public/` | Images, fonts, icons, `robots.txt` | Assets 404 individually |

Next omits the latter two because it assumes a CDN might serve them. On IIS nothing does, so the
copy is **three separate operations**, and `verify_standalone` runs over the assembled tree
afterwards. This is the single most common way a Next site is broken on IIS, and it survives
casual testing because the HTML is fine — the page renders unstyled, which reads as a CSS bug
rather than a deployment one.

`verify_standalone(build_root)` returns the missing names instead of raising, because it has two
callers with different needs: packaging turns a non-empty result into a `BuildError`, while the
`standalone-build` preflight check turns it into one FAIL line with the names as evidence. A check
that raised would abort the report it was supposed to contribute to.

`public/` is deliberately not in the required list. A project with no images legitimately has no
such directory, so its absence is reported through the progress callback rather than treated as
a defect.

## Why robocopy

`shutil.copytree` is not an equivalent. A pnpm standalone tree contains directory junctions into
the pnpm store; Python walks those as ordinary directories and mishandles them, while robocopy
resolves them into the real files the deployed server needs. Junctions are therefore **not**
excluded from the copy (`/XJ` is absent on purpose) — the deployed tree has to be self-contained.

`copytree` remains as a fallback where robocopy does not exist, so this package is testable on any
machine. Two robocopy details are encoded here rather than rediscovered:

- **A non-zero exit code is normal.** robocopy returns a bit field — 1 copied, 2 extra, 4
  mismatched — and only 8 and above are failures. Treating any non-zero code as an error would
  fail every successful copy.
- **Long paths are why this is not optional even without junctions.** A traced `node_modules`
  tree routinely exceeds the 260-character path limit, which stops several other copy tools dead.

## Errors versus results

The split follows `core/errors.py`: an exception means the tool could not determine an answer, and
a value means it could.

| Situation | What comes back |
| --- | --- |
| Build ran, exited non-zero | `BuildResult(succeeded=False)` with the exit code and the tail of both streams |
| Build ran, produced no `server.js` | `BuildResult` whose `is_usable` is false and whose `failure_summary` says why |
| No package manager on PATH, no build script, project directory gone | `BuildError` |
| Child process outlived its timeout | `BuildError`, after the child is killed |
| Assembled release missing a required tree | `BuildError` |

`run_build` is the reporting entry point and `build_standalone` is the strict one: it raises
unless the build is usable, which is what the packaging path wants.

## Reading the config without running it

`declares_standalone_output` scans the Next config as text, after stripping comments. It never
executes it. Two consequences are deliberate:

- `// output: "standalone"` left as a reminder reads as *not configured*, which is the correct
  answer and the reason comments are stripped at all.
- `output: process.env.STANDALONE ? "standalone" : undefined` also reads as not configured. The
  tool cannot prove that build emits a standalone server, and reporting it as configured would
  move the discovery to the deployed machine.

## Monorepos

A workspace build puts the entry point at `.next/standalone/apps/web/server.js` with
`node_modules` hoisted above it, and the whole tree has to travel together with the entry point
addressed inside it. That layout is detected and refused by name in `find_server_entry` rather
than packaged as though it were flat, which would produce an archive that unpacks with no
`server.js` where the deployment expects one.

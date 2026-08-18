# `core/dns/` — the one fact about a deployment that is not on the server

Every other check in this project reads the target machine. This package reads the world's opinion
of where that machine is, which is the one thing a perfectly successful deployment can still get
wrong.

TAGS: dns, a-record, cname, resolution, host-header, package-map, readme
LINKS:
- [records.py](records.py) — what DNS must say, derived from the spec; performs no I/O
- [resolver.py](resolver.py) — what DNS currently says; the only module here that touches the network
- [../safety/checks/dns.py](../safety/checks/dns.py) — the `dns-resolves` verdict, a pure function of what resolver.py found
- [../../controllers/dns_controller.py](../../controllers/dns_controller.py) — performs the lookup off the GUI thread
- [../../ui/pages/dns_page.py](../../ui/pages/dns_page.py) — the stage an operator reads this on
- [../safety/checks/base.py](../safety/checks/base.py) — `CheckContext.dns_resolution`, the seam the result arrives through

---

## The failure this exists to catch

A deploy can pass all eighteen preflight checks, apply cleanly, verify, and leave the operator
with a site nobody can reach. The site is running; the binding is correct; the certificate is
valid. The hostname simply does not point at this server. Preflight cannot see it, because
preflight reads the server and this fact lives with a registrar.

The way an operator finds out today is by loading the site and getting somebody else's page, or a
timeout — and then spending an hour looking for the fault in the deployment, which is the one
place it is not.

## What lives here

| File | Purpose |
| --- | --- |
| [`records.py`](records.py) | `required_records(spec, server)` — an A record per host header, an AAAA where the server has IPv6, a CNAME where `www` should follow the apex, rendered as a table to type into a registrar |
| [`resolver.py`](resolver.py) | `resolve_host` and `resolve_required` — the system resolver, with a timeout, returning `HostResolution` |

## Three distinctions the code keeps

**"Does not resolve" is an answer, not an error.** A name with no address record is the ordinary
state of a hostname nobody has cut over yet. `resolve_host` never raises for one; it returns
`unresolved=True`. If it raised, every caller would need a try/except whose except branch meant
"fine, actually", and the first one written as `except Exception: pass` would also swallow the
case that matters.

**A failed lookup is not a negative answer.** A resolver that is unreachable, or a query that
times out, leaves the question unanswered. That is `error`, and it is kept apart from `unresolved`
all the way to the table, because reporting a broken resolver as "your DNS is wrong" sends the
operator to edit a zone that was already correct.

**`www` gets a CNAME, not a copy of the address.** When a deployment binds both `example.com` and
`www.example.com`, an alias means the address is written in exactly one place. Two A records means
that the next time the server moves, one of them is forgotten. The pair is detected from the host
headers in the spec, so no public-suffix list is involved.

## Why resolution is not done inside the check

A preflight check is a pure function of its `CheckContext` and performs no I/O — that is what lets
the whole suite run against the simulator and lets a plan be reviewed offline from a cached
snapshot. DNS resolution is I/O.

So the split is the same one `transport-health` already uses: the controller performs the lookup
on a worker thread and passes the result in through `CheckContext.dns_resolution`, and
[`checks/dns.py`](../safety/checks/dns.py) reads it and returns a verdict. Nothing in `checks/`
imports this package's resolver, and a check that reached for one would be a defect however
convenient it looked.

## Why the verdict is a warning and never a refusal

Staging a site, verifying it on the server, and only then moving the record is a completely normal
order of operations — arguably the correct one, since it means the cutover happens when the site
is known to work. A FAIL here would block that workflow.

And a check that blocks correct work gets switched off. The eighteen preflight checks are credible
precisely because a FAIL has no override; adding one that fires during a routine, correct sequence
would be the first argument for inventing one.

So the verdict says plainly what is true — the site will not be reachable at that hostname until
the record is changed — and leaves the decision where it belongs.

## The propagation caveat

A record that was correct thirty seconds ago can still resolve to the old address, for minutes or
for hours, depending on the TTL the previous record carried and on which caches are between the
operator and the authority. Nothing in this package can tell the difference between "not changed
yet" and "changed and not propagated".

That is why the records table suggests a short TTL *before* a cutover rather than after, and why
the page says so in as many words. An operator who concludes from one stale lookup that the
deployment failed will go looking for a fault that is not there.

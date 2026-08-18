# `core/config/` — saved targets, in a file that is safe to read aloud

The list of servers this installation deploys to. Where each one is, who connects, over which
channel, and with what timeouts — and **nothing that would be a problem to paste into a support
thread**.

TAGS: configuration, server-profile, security, json, package-map, readme
LINKS:
- [profiles.py](profiles.py) — `ProfileStore` and the serialization either side of it
- [../credentials/README.md](../credentials/README.md) — where the secrets this file refuses to hold live
- [../models/server.py](../models/server.py) — `ServerProfile` and `ConnectionSettings`, the shapes stored
- [../inventory/cache.py](../inventory/cache.py) — the sibling per-user store, and the `%LOCALAPPDATA%` rule
- [../errors.py](../errors.py) — `ConfigurationError`, raised for every malformed document

---

## What lives here

| File | Purpose |
| --- | --- |
| [`profiles.py`](profiles.py) | `ProfileStore` over one JSON file, the explicit field-by-field serialization, and the id derivation that keeps ids filename-safe |

## The file

`%LOCALAPPDATA%\quayside\profiles.json` — local, not roaming. The roaming profile follows a domain
user onto every machine they sign into, and the hostnames of somebody else's production servers
are not something to spread around a network by default. That is the same rule the snapshot cache
follows, for the same reason.

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "web-01",
      "displayName": "web-01 (production)",
      "host": "web-01.example.com",
      "username": "deploy",
      "sshPort": 22,
      "winrmPort": 5986,
      "transport": "auto",
      "sshKeyPath": "C:\\Users\\me\\.ssh\\id_ed25519",
      "useStoredCredential": true,
      "credentialKey": "",
      "connection": { "connectTimeoutSeconds": 15.0, "commandTimeoutSeconds": 600.0 }
    }
  ]
}
```

Note what is *not* there. No password, no passphrase, no key material. `sshKeyPath` is a filename
and `credentialKey` is a lookup key into Windows Credential Manager — an empty one means "derive
it from the id".

## The no-secrets rule, enforced in both directions

**Writing.** `profile_to_dict` lists its fields explicitly. Serializing the dataclass generically
would mean that adding a field to `ServerProfile` silently starts writing it here, which is
exactly how a secret ends up in a cleartext file nobody thought to re-check.

**Reading.** `_refuse_secret_fields` rejects any key whose name flattens to one of
`SECRET_FIELD_NAMES` — `password`, `passphrase`, `secret`, `privatekey`, `token`, and friends —
comparing without case or separators, so `ssh_password` and `sshPassword` are both caught.

That second half is not paranoia about our own code. This file is hand-editable and somebody will
eventually write `"password": "..."` into it, because that is what most tools want. Reading past it
would leave the secret on disk indefinitely with nothing to say so.

`profile_from_dict` builds through the `ServerProfile` constructor rather than around it, so a
hand-edited file is held to the same invariants as one the interface wrote: no empty id or host,
ports in range, and no PEM header where a filename belongs.

## A malformed entry is an error, not a skip

`load` raises `ConfigurationError` naming the file and the entry's position. Dropping the entry
instead would leave the operator looking at a list with a target missing and the *neighbouring*
target selected — which, on a box shared with nine live production sites, is the wrong server
rather than merely a missing one.

A missing file is not an error. That is what a first run looks like, and it returns `()`.

## Writes are atomic

Temporary file in the same directory, then `os.replace` — atomic on Windows and POSIX alike. The
interface saves on every edit, and a half-written list read at the next launch would leave the
operator with no targets and no explanation.

`load` re-reads the file every time rather than caching. It is small, hand-editable, and may have
been changed by a second instance of the application while this one was open.

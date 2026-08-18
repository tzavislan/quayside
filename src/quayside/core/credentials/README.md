# `core/credentials/` — secrets, and the line they never cross

A `ServerProfile` is cleartext JSON on disk. This package is the other half of that arrangement:
the profile holds a *reference* to a secret, and the secret itself lives in Windows Credential
Manager, resolved at connect time and held in memory for as long as one connection takes.

TAGS: credentials, keyring, security, secrets, package-map, readme
LINKS:
- [store.py](store.py) — `CredentialStore`, the only class here
- [../config/README.md](../config/README.md) — the profile file this package keeps secrets out of
- [../models/server.py](../models/server.py) — `credential_lookup_key`, the key every entry is filed under
- [../errors.py](../errors.py) — `CredentialError`, the single failure type raised here
- [../../../../docs/server-prep.md](../../../../docs/server-prep.md) — the key-based sshd setup that makes stored passwords optional

---

## What lives here

| File | Purpose |
| --- | --- |
| [`store.py`](store.py) | `CredentialStore`: get, set, delete and probe one password per profile, against a backend that is injected for tests and resolved lazily otherwise |

## Passwords only — and the error you get for ignoring that

A DPAPI-protected Credential Manager blob tops out near 2560 bytes, which is **1280 UTF-16
characters**. An SSH private key is several times that. Writing one does not fail with "too long";
it fails with

```
The stub received bad data
```

which names neither the field nor the limit and sends the reader into the RPC layer. So:

- **SSH keys are referenced by path.** `ServerProfile.ssh_key_path` is a filename, and its own
  constructor rejects a value that looks like inlined key material.
- **`validate_secret` refuses key material before the backend sees it**, by header marker, so the
  refusal names the real problem.
- **The length ceiling is enforced here**, so the message carries both the limit and the actual
  length.

## No secret in a message, ever

Not an exception, not a log line, not a repr. Two mechanisms hold that:

- Nothing this module raises interpolates the secret. Messages name the *key*, never the value.
- `set_password` scrubs the secret out of any backend text it propagates and raises `from None`.
  A controller writes `format_traceback` of a failed operation into the log pane, and a chained
  backend error would carry its own text — potentially quoting what it was handed — along with it.

`scrub` leaves secrets shorter than four characters alone. Blanking every occurrence of a
one-character secret would destroy the message and protect nothing that was not already lost.

## The backend is injected and resolved late

`import keyring` probes the platform's credential backends as a side effect of the import. The
engine has no business doing that merely because a module was loaded, and the test suite must
never touch a real credential store, so:

```python
CredentialStore()                 # resolves keyring.get_keyring() on first use
CredentialStore(backend=fake)     # never imports keyring at all
```

`is_usable` reports whether the platform supplied a real store or keyring's failing stub — the
latter is what a headless Linux box with no keyring daemon gets. An interface that asks first can
say so, rather than offering a "store password" button that cannot work.

## Failures

Every failure leaves as `CredentialError`. Callers above `core/` have no reason to know that
`keyring` exists, let alone which of its several error types a given platform raises.

`delete_password` reads before it deletes so that "there was nothing there" is a return value of
`False` rather than an exception whose type varies by backend.

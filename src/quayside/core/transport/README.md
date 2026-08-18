# `core/transport/` — running PowerShell on someone else's server

One contract, several channels. Everything above this package — the inventory runner, every
preflight check, every executor step — is written against `Transport` and against nothing else,
so the choice of channel is a fact about the customer's environment rather than a branch in the
deployment logic.

TAGS: documentation, readme, package-map, transport, remoting, powershell
LINKS:
- [../README.md](../README.md) — the engine this package is the outermost edge of
- [../../../../docs/architecture.md](../../../../docs/architecture.md) — section 4, why there is more than one implementation
- [../../../../docs/server-prep.md](../../../../docs/server-prep.md) — what an operator must set up before any of this connects
- [../../../../CODING_RULES.md](../../../../CODING_RULES.md) — rule 4, which keeps this package free of Qt

## What lives here

| File | Purpose |
| --- | --- |
| [`base.py`](base.py) | The `Transport` ABC and `ExecResult`. The contract, and the constraints every implementation must honour |
| [`encoded.py`](encoded.py) | Builds the `powershell.exe -EncodedCommand` command line, guards its size, and decodes what comes back |
| [`ssh_paramiko.py`](ssh_paramiko.py) | `ParamikoSshTransport` — the default channel: OpenSSH exec channels, SFTP for payload upload |
| [`ssh_native.py`](ssh_native.py) | `NativeSshTransport` — the system `ssh`/`scp` client as a subprocess. Faster for one large archive, and the fallback where an agent or key only works through the real client |
| [`winrm_pypsrp.py`](winrm_pypsrp.py) | `PsrpWinRmTransport` — PSRP over WinRM HTTPS on 5986, for estates that will not permit SSH |
| [`detect.py`](detect.py) | `detect_transport` — resolves `TransportKind.AUTO` by probing SSH then WinRM, and reports what it tried when nothing answers |
| [`__init__.py`](__init__.py) | The package surface. Resolves each channel lazily, so importing the package does not require paramiko or pypsrp to be installed |

Two things about that lazy resolution are worth knowing before you touch `__init__.py`. It is what
lets the unit suite run with neither `paramiko` nor `pypsrp` present, because nothing imports a
third-party library until a channel is actually constructed. And the module names in
`_LAZY_EXPORTS` are the contract — `PsrpWinRmTransport` resolves from `winrm_pypsrp.py`, named for
the library rather than the protocol, so renaming the file silently breaks a public export that
still appears to exist.

The simulated transport is a separate concern and is not in this table; it implements the same
`Transport` contract against the modelled server in [`../simulator/`](../simulator/).

## The three constraints

These are not preferences. Each is a way for a deployment to produce wrong results rather than
errors, which on a server hosting other people's sites is the worse outcome by a wide margin.

**Windows PowerShell 5.1 — `powershell.exe`, never `pwsh`.** Under PowerShell 7 the
`WebAdministration` and `IISAdministration` modules load through the `WinPSCompatSession` shim
and return deserialized objects with a broken `IIS:` drive. Nothing raises. Properties are there,
methods are missing, and the site inventory is quietly wrong.

**Never request a PTY.** Windows OpenSSH plus paramiko reports exit status `0` for every command
when a PTY is allocated. A failed mutation then looks like a success, the executor proceeds, and
the journal records something that did not happen.

**One command shape, built in one place.** `encoded.py` produces

```
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <base64>
```

where the base64 is **UTF-16LE**, the script is preceded by a UTF-8 console preamble and followed
by `exit $LASTEXITCODE`. `Transport.encoded_command` is `@final` for this reason: the bytes that
run on the server must be identical whichever channel carried them, so that a command captured in
the journal can be pasted into a session by hand and behave the same way.

## Sizes, and when to upload instead

`-EncodedCommand` travels on the command line, so the payload is bounded. UTF-16LE plus base64
expands a script by roughly 2.7 times, and `build_encoded_command` raises `TransportError` naming
both the size and the limit rather than letting Windows truncate the command — a truncated
payload is still valid PowerShell, just a prefix of what was approved.

Two limits are defined. `MAX_COMMAND_LINE_CHARS` (32,767) is the `CreateProcess` ceiling and the
default. `CMD_SHELL_COMMAND_LINE_CHARS` (8,191) applies when the command line passes through
`cmd.exe` on its way to PowerShell, which is what happens over SSH while the server's OpenSSH
`DefaultShell` is at its factory value; a transport in that position passes it as `limit`.

Anything substantial — the inventory collector above all — is uploaded with `put_file` and
invoked with `-File`, which has no such ceiling.

## Errors, and the line between a failure and an answer

A non-zero exit code is data. `run_ps` returns it in `ExecResult` and raises nothing, because
several probes the tool relies on answer by failing: `appcmd list config
-section:system.webServer/proxy` exits non-zero with "Unknown config section" on every server
where ARR is not installed, and that *is* the finding. Callers that cannot continue on a failure
say so with `ExecResult.raise_for_status()`.

The transport raises only when there is no answer to return:

| Situation | Raised |
| --- | --- |
| Host unreachable, or nothing accepted a connection | `TransportUnavailableError`, carrying what was tried |
| Reached the host, credentials rejected | `AuthenticationError` |
| Command outlived its timeout, or the channel died mid-command | `RemoteExecutionError` with the partial output |
| A file could not be pushed or pulled, including a partial write | `TransferError` |
| A script is too large to encode onto a command line | `TransportError` |

A timeout deserves its own note: it says nothing about whether the mutation happened. The command
may still be running on the server. Callers verify state afterwards rather than assuming a
timed-out step did nothing.

## Encoding, in both directions

`decode_stream` decodes captured output as UTF-8 with replacement. The preamble makes the far
side speak UTF-8, but only from the moment PowerShell is running — anything the shell, sshd, or a
crashing native command emits before that arrives in the machine's OEM code page, and refusing to
decode it would discard the most useful diagnostic the tool ever sees.

`decode_file_bytes` reads a byte-order mark first. PowerShell 5.1 makes that necessary rather
than tidy: `Set-Content` writes UTF-8 with a BOM while `Out-File` and `>` default to UTF-16LE
with one, so two lines of the same script that both "write a text file" produce files that do not
decode the same way.

## Writing another implementation

1. Subclass `Transport`, set `name` to the short identifier a `ServerProfile` uses for the same
   channel, and implement `connect`, `close`, `is_alive`, `run_ps`, `put_file`, `get_file`.
2. Build every command with `self.encoded_command(script)`. Do not assemble a command line.
3. Allocate no PTY, ever.
4. Return non-zero exit codes; raise only when there is no result to return.
5. Add the class to `_LAZY_EXPORTS` in `__init__.py` if it is part of the public surface.

`tests/unit/test_transport_base.py` covers the contract itself — that the ABC cannot be
instantiated, that an incomplete subclass is rejected, and that the context manager closes the
channel even when the body raises.

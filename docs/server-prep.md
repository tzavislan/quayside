# Preparing a server

What a Windows Server box needs before quayside can talk to it, in the order you should do it.
Every command here is run **by you, on the server**. quayside does none of this for you: it is all
either a security-posture change or a service installation, and both belong to the person who owns
the machine.

TAGS: server-prep, ssh, openssh, winrm, elevation, transport, runbook, security
LINKS:
- [safety-model.md](safety-model.md) — the `elevation`, `ps-edition`, and `transport-health` checks verify this work
- [architecture.md](architecture.md) — the transport abstraction these prerequisites serve
- [hosting-httpplatform.md](hosting-httpplatform.md) — the one server-global install quayside can perform, and how it is gated
- [../scripts/inventory.ps1](../scripts/inventory.ps1) — the read-only script described in section 8

---

## 0. What quayside actually needs

| Requirement | Why |
|---|---|
| A transport: OpenSSH Server (preferred) **or** WinRM over HTTPS on 5986 | quayside runs PowerShell remotely and pushes a payload file |
| An account in the local **Administrators** group, resolving to an **elevated** token remotely | Every IIS configuration write requires it |
| **Windows PowerShell 5.1** available at `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Not PowerShell 7 — see section 7 |
| IIS installed, with `%windir%\system32\inetsrv\appcmd.exe` present | The inventory and every configuration change go through it |
| `tar.exe` in `System32` (Windows Server 2019+ / Windows 10 1803+) | Payload extraction. Optional, but `Expand-Archive` is dramatically slower on a standalone `node_modules` tree |

Everything else — the HttpPlatformHandler module, the Node runtime, the site, the pool, the
directories — quayside installs or creates itself, under gated confirmation where it is
server-global.

## 1. Install and verify OpenSSH Server

On Windows Server 2019+ and Windows 10/11, OpenSSH Server is an optional Windows capability:

```powershell
# Is it available / already installed?
Get-WindowsCapability -Online -Name OpenSSH.Server*

Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0

Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
```

On older builds and some Server Core images the capability is absent; install the MSI from the
[PowerShell/Win32-OpenSSH](https://github.com/PowerShell/Win32-OpenSSH) releases instead.

Confirm the service and the firewall:

```powershell
Get-Service sshd
ssh -V
Get-NetFirewallRule -Name *OpenSSH-Server* | Select-Object Name, Enabled, Direction, Action
```

The capability installer normally creates the inbound rule. If it did not:

```powershell
New-NetFirewallRule -Name sshd -DisplayName 'OpenSSH Server (sshd)' `
    -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
```

Starting `sshd` for the first time generates the host keys and writes the default
`C:\ProgramData\ssh\sshd_config`.

## 2. The `administrators_authorized_keys` file — and its ACL

This is the step that wastes everyone's afternoon. Read all of it before typing anything.

### Why this file and not `~/.ssh/authorized_keys`

The stock Windows `sshd_config` ends with:

```
Match Group administrators
       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
```

For **any account in the local Administrators group** — which is every account quayside can use —
`~/.ssh/authorized_keys` is not consulted at all. Putting your key there and watching it be
ignored is the first half of the classic failure.

### The ACL requirement

sshd refuses to read the file if any principal beyond `Administrators` and `SYSTEM` has access, and
it **does so silently**. The client sees a bare `Permission denied (publickey)`. Nothing on the
console explains why. The file is simply skipped as untrusted.

Create the file and fix its ACL:

```powershell
$keyPath = 'C:\ProgramData\ssh\administrators_authorized_keys'
$pubKey  = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... you@workstation'

# Write it as UTF-8 with no BOM. PowerShell 5.1's `>` and Out-File default to UTF-16LE,
# which sshd cannot parse — another silent skip.
[IO.File]::WriteAllText($keyPath, $pubKey + "`n", (New-Object Text.UTF8Encoding $false))

icacls.exe $keyPath /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F"
```

`/inheritance:r` is the load-bearing flag. Granting the two principals without removing inherited
entries leaves `Users` and `Authenticated Users` on the file, and sshd will still ignore it.

Verify — the output must list **only** those two entries:

```powershell
icacls.exe C:\ProgramData\ssh\administrators_authorized_keys
```

```
C:\ProgramData\ssh\administrators_authorized_keys BUILTIN\Administrators:(F)
                                                  NT AUTHORITY\SYSTEM:(F)
```

### Confirm public key auth is on

```powershell
Select-String -Path C:\ProgramData\ssh\sshd_config -Pattern '^\s*PubkeyAuthentication'
```

It should be `yes` (the default). After you have confirmed key authentication works end to end,
consider setting `PasswordAuthentication no` — but confirm first, or you will lock yourself out.

```powershell
Restart-Service sshd
```

### If it still fails

Turn on verbose logging and read the server's own account of the decision:

```powershell
# In sshd_config:  LogLevel DEBUG3
Restart-Service sshd
Get-Content C:\ProgramData\ssh\logs\sshd.log -Tail 80
```

Look for a line about bad permissions or ownership on the authorized keys file. That message is
the ACL problem stating itself, and it appears **only** in the server log — never on the client.

## 3. Optional: `DefaultShell` for interactive convenience

By default an SSH session on Windows lands in `cmd.exe`. If you would rather get PowerShell when
you log in by hand:

```powershell
New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell `
    -Value "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -PropertyType String -Force
```

Two notes:

- **quayside does not need this and does not care what it is set to.** Every remote command is an
  explicit `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand …`
  invocation, so the default shell never enters the picture.
- **Do not point it at `pwsh`.** If you later run a command by hand expecting the same environment
  quayside gets, PowerShell 7 will give you deserialized IIS objects and a broken `IIS:` drive, and
  you will spend an hour debugging a difference that is not there.

## 4. Alternative transport: WinRM over HTTPS (5986)

Use this when OpenSSH Server cannot be installed — a managed estate, a change-control policy, or a
box where WinRM is already configured and audited.

**HTTPS only.** Port 5985 is unencrypted HTTP, and quayside will not use it.

```powershell
# A server-authentication certificate whose CN/SAN matches the name you will connect to.
$cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq 'CN=host.example.com' } |
        Select-Object -First 1

New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * `
    -CertificateThumbPrint $cert.Thumbprint -Force

New-NetFirewallRule -Name winrm-https -DisplayName 'WinRM over HTTPS' `
    -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 5986

# Basic auth sends credentials in a recoverable form; use Negotiate/Kerberos instead.
Set-Item WSMan:\localhost\Service\Auth\Basic -Value $false

Get-ChildItem WSMan:\localhost\Listener
```

The account must be in **Administrators** or **Remote Management Users**. If large payload uploads
fail with envelope-size errors, `WSMan:\localhost\MaxEnvelopeSizekb` and
`WSMan:\localhost\Shell\MaxMemoryPerShellMB` are the knobs — but they are machine-wide settings on
a production box, so raise them deliberately, not reflexively.

quayside uses **pypsrp**, not pywinrm: pywinrm caps scripts near 2700 characters and cannot stream
output, both of which are disqualifying for a tool that ships a multi-kilobyte inventory script and
wants live progress.

## 5. Why CredSSP is not used

CredSSP exists to solve the second-hop problem: it delegates your credentials to the server so the
server can authenticate onward as you. quayside does not have a second hop. The payload travels
over the same channel that runs the commands — SFTP for SSH, the PSRP channel for WinRM — and never
from a UNC share or a network drive.

Enabling it would cost real security for nothing:

- The delegated credential is recoverable from a compromised or malicious server. This is a
  well-documented credential-theft vector, not a theoretical one.
- `Enable-WSManCredSSP` is a **persistent machine-wide** change on both client and server. Making a
  permanent security-posture change to someone's production box in order to deploy a website is
  precisely the category of action this tool exists to avoid.

So: no CredSSP, no unconstrained delegation, and no stored domain-administrator credential.
Certificate-based or Kerberos authentication over TLS, or SSH public key.

## 6. Elevation

Every IIS configuration write needs an elevated token. Verify from a remote session, not a local
console — the whole question is what the *remote* logon produces:

```powershell
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
```

| Transport | Expected behaviour |
|---|---|
| **SSH** | An Administrators-group account authenticating via `administrators_authorized_keys` gets the full administrator token. Nothing further to configure. |
| **WinRM** | Domain accounts and the built-in `Administrator` get an elevated token. **Other local accounts do not** — remote UAC token filtering hands back a filtered token, and the `elevation` preflight check will FAIL. |

The registry value that changes the WinRM behaviour is `LocalAccountTokenFilterPolicy` under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`. **quayside will not set it, and
this document does not recommend it** — it weakens remote-administration protection machine-wide,
for every tool and every account, forever. Use a domain account, use the built-in Administrator, or
use SSH.

Also confirm the remote session is 64-bit:

```powershell
[Environment]::Is64BitProcess    # must be True
```

A 32-bit process is subject to WOW64 redirection and cannot see `%windir%\System32\inetsrv`, so
`appcmd.exe` appears not to exist. (The 32-bit escape hatch is `%windir%\Sysnative\inetsrv\`, but
the right fix is not to be 32-bit.)

## 7. Windows PowerShell 5.1, not PowerShell 7

quayside always invokes `powershell.exe` explicitly, and the `ps-edition` preflight check FAILs if
the far end reports anything other than Desktop 5.x.

Under PowerShell 7, the `WebAdministration` and `IISAdministration` modules are not native. They
load through the **WinPSCompatSession** shim, which runs them in a background Windows PowerShell
process and marshals the results back. What comes back are *deserialized* property bags: the
properties are there, the methods are gone, and the `IIS:` drive does not work. The symptoms look
like data corruption rather than a version mismatch, which is why it costs so much time to
diagnose.

Installing PowerShell 7 on the server is fine. quayside will simply not use it.

## 8. Running `inventory.ps1` by hand

`scripts/inventory.ps1` is strictly read-only — a meta test scans it for every mutating verb and
fails the build if one appears — so it is safe to run on a live production server. Running it by
hand is useful when you want to audit what quayside would see before granting it access at all, or
when no remote transport can be enabled on this box.

From an **elevated, 64-bit Windows PowerShell 5.1** prompt on the server:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\inventory.ps1 -OutFile C:\Temp\inventory.json
```

Copy the JSON to your workstation and load it in quayside via **File → Import snapshot**. The
snapshot supports the full preflight and planning pipeline; only the apply phase needs a live
transport.

Handle the output as sensitive. It contains hostnames, certificate subjects, physical paths, and
process command lines from a production machine. The repository's `.gitignore` already excludes
`inventory-output/` and `*.local.json` for this reason — only sanitized fixtures under
`tests/fixtures/` belong in git.

## 9. Verification checklist

Work down this list before pointing quayside at the box. Each row corresponds to a preflight check
that will otherwise tell you the same thing later, more expensively.

| # | Check on the server | Corresponding preflight |
|---|---|---|
| 1 | `Get-Service sshd` is Running, or a WinRM HTTPS listener exists on 5986 | `transport-health` |
| 2 | `icacls` on `administrators_authorized_keys` shows **only** `Administrators:(F)` and `SYSTEM:(F)` | `transport-health` |
| 3 | A remote command returning a non-zero exit code actually reports non-zero | `transport-health` |
| 4 | `IsInRole(Administrator)` is `True` **in a remote session** | `elevation` |
| 5 | `$PSVersionTable` shows Desktop 5.1 | `ps-edition` |
| 6 | `[Environment]::Is64BitProcess` is `True` | `elevation` / `iis-present` |
| 7 | `%windir%\system32\inetsrv\appcmd.exe` exists and runs | `iis-present` |
| 8 | `%windir%\system32\tar.exe` exists | `tar-present` |
| 9 | `appcmd list module` includes `httpPlatformHandler` (or accept the gated install) | `module-httpplatform` |
| 10 | The target hostname's certificate is in `LocalMachine\My` with a private key | `cert-available` |

Item 3 is not redundant with item 1. It is the PTY trap: Windows OpenSSH plus paramiko reports exit
status `0` for every command when a PTY is allocated, so a broken transport looks like a perfectly
healthy one right up until a failed deployment step is recorded as a success. quayside never
requests a PTY, and `transport-health` verifies the property rather than trusting it.

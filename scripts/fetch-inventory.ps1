<#
Push the inventory collector to a server over SSH, run it, and bring the JSON back.

Runs on YOUR machine, not the server - the one script here that does. It exists because the
collector is 66 KB, which is past the point where pasting into a console is reliable: the
Windows console truncates long pastes and RDP's clipboard has its own limit, and both fail by
silently dropping the tail rather than by erroring. Copying a file and running it removes that
whole class of problem.

It performs three remote actions: an scp of the collector into the remote temp directory, one
ssh invocation of it, and a delete of the copy it made. It reads no other remote state and
changes nothing else. The collector itself is strictly read-only.

No PTY is requested. Windows OpenSSH plus a PTY reports exit status 0 for every command
regardless of what happened, so a failed collection would look like a success - the single most
dangerous footgun in this transport.

TAGS: inventory, operator, ssh, scp, transport, read-only, runbook
LINKS:
- scripts/inventory.ps1 - the collector this uploads and runs
- scripts/README.md - the guarantees the collector makes and how to run it by hand
- docs/server-prep.md - SSH prerequisites, including the administrators_authorized_keys ACL
- docs/inventory-schema.md - the shape of the JSON this brings back
#>

[CmdletBinding()]
param(
    # Hostname or IP of the target server.
    [Parameter(Mandatory)] [string] $Server,

    # Account to connect as. Must be an administrator on the target.
    [string] $User = 'Administrator',

    # Where to write the collected JSON on this machine.
    [string] $OutFile = './inventory.json',

    # SSH private key. Omit to be prompted for a password instead.
    [string] $KeyFile,

    # SSH port, if the server does not listen on 22.
    [int] $Port = 22
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$collector = Join-Path $scriptDir 'inventory.ps1'
if (-not (Test-Path -LiteralPath $collector)) {
    throw "Collector not found next to this script: $collector"
}

foreach ($tool in @('ssh', 'scp')) {
    if (-not (Get-Command -Name $tool -CommandType Application -ErrorAction SilentlyContinue)) {
        throw "$tool not found. Install the Windows OpenSSH client: " +
            'Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0'
    }
}

# BatchMode is deliberately NOT set: without a key the user is meant to be prompted.
$sshArgs = @('-p', "$Port", '-o', 'StrictHostKeyChecking=accept-new')
$scpArgs = @('-P', "$Port", '-o', 'StrictHostKeyChecking=accept-new')
if ($KeyFile) {
    if (-not (Test-Path -LiteralPath $KeyFile)) { throw "Key file not found: $KeyFile" }
    $sshArgs += @('-i', $KeyFile)
    $scpArgs += @('-i', $KeyFile)
}

$target = "$User@$Server"
$remotePath = 'C:/Windows/Temp/quayside-inventory.ps1'

Write-Host "Uploading collector to $Server ..." -ForegroundColor Cyan
& scp @scpArgs $collector "${target}:$remotePath"
if ($LASTEXITCODE -ne 0) { throw "scp failed with exit code $LASTEXITCODE. Check credentials and that sshd is running." }

Write-Host 'Running inventory (this takes a few seconds) ...' -ForegroundColor Cyan
# powershell.exe, never pwsh: under PowerShell 7 the IIS modules load through a compatibility
# shim that returns deserialized objects and a broken IIS: drive - quietly wrong data, not an error.
$remoteCommand = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $remotePath"
$json = & ssh @sshArgs $target $remoteCommand
$collectorExit = $LASTEXITCODE

Write-Host 'Removing the uploaded copy ...' -ForegroundColor Cyan
$cleanup = "powershell.exe -NoProfile -Command `"Remove-Item -LiteralPath '$remotePath' -Force -ErrorAction SilentlyContinue`""
& ssh @sshArgs $target $cleanup | Out-Null

$text = ($json -join "`n").Trim()
if (-not $text) { throw "No output returned. Collector exit code was $collectorExit." }

$parsed = $null
try { $parsed = $text | ConvertFrom-Json }
catch {
    $stray = Join-Path ([System.IO.Path]::GetTempPath()) 'quayside-inventory-raw.txt'
    [System.IO.File]::WriteAllText($stray, $text, [System.Text.UTF8Encoding]::new($false))
    throw "Output was not valid JSON. Raw text saved to $stray for inspection."
}

# The refusal envelope is the collector reporting that it could not see enough to be trusted.
# Writing it out as though it were an inventory is exactly the mistake the exit code guards.
if (-not $parsed.collector.elevated) {
    Write-Host ''
    Write-Host 'REFUSED: the SSH session was not elevated.' -ForegroundColor Red
    Write-Host 'Without administrator rights the collector cannot read applicationHost.config,'
    Write-Host 'the HTTP.sys tables, or the certificate store - and a partial snapshot is'
    Write-Host 'indistinguishable from an empty server, so it refuses rather than guessing.'
    Write-Host ''
    Write-Host "Connect as an administrator account (you used '$User'), or run the collector"
    Write-Host 'directly on the server from an elevated prompt.'
    exit 2
}

$resolved = $OutFile
if (-not [System.IO.Path]::IsPathRooted($resolved)) { $resolved = Join-Path (Get-Location).ProviderPath $resolved }
# UTF-8 with no BOM: a BOM is not valid JSON to a strict parser.
[System.IO.File]::WriteAllText($resolved, $text, [System.Text.UTF8Encoding]::new($false))

$siteCount = @($parsed.iis.sites).Count
$poolCount = @($parsed.iis.appPools).Count
$listenerCount = @($parsed.ports.tcpListeners).Count
$errorCount = @($parsed.errors).Count

Write-Host ''
Write-Host "Wrote $resolved" -ForegroundColor Green
Write-Host "  host        : $($parsed.collector.hostName)  ($($parsed.collector.osVersion))"
Write-Host "  powershell  : $($parsed.collector.psVersion) $($parsed.collector.psEdition)"
Write-Host "  iis         : $siteCount sites, $poolCount app pools"
Write-Host "  ports       : $listenerCount TCP listeners"
if ($errorCount -gt 0) {
    Write-Host "  sections that failed: $errorCount (recorded in errors[], the rest still collected)" -ForegroundColor Yellow
    foreach ($failure in @($parsed.errors)) { Write-Host "    - $($failure.section)" -ForegroundColor Yellow }
}
Write-Host ''
Write-Host 'Environment variable values are redacted in this file. Send it over.' -ForegroundColor Cyan
exit 0

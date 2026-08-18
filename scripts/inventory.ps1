<#
Read-only inventory of a live Windows web host: IIS sites and pools, TLS bindings, every
source of TCP port ownership, Node.js installations and processes, and the handful of system
facts a deployment planner needs before it touches anything.

READ-ONLY GUARANTEE. This script is safe to run against production. It reads configuration
files, the registry, CIM/WMI, the machine certificate stores, and the "show"-only faces of
netsh and appcmd. It changes no server state: no service is touched, no site or pool is
started or recycled, no configuration is written, nothing is deleted. The only write it can
ever perform is the optional -OutFile copy of its own JSON output, which the operator asks
for by name on the command line.

It writes exactly one thing to stdout: one JSON document. Progress notes and per-section
failures go to stderr via [Console]::Error, because stdout is piped straight into a parser
when this runs over SSH and a single stray line would make the JSON unparseable. Write-Warning
and Write-Verbose are deliberately not used: they write to host streams, and powershell.exe
-File with stdout redirected folds those onto stdout.

Elevation is required. Without it applicationHost.config, the HTTP.sys tables, and the
machine certificate store are all invisible, and a snapshot missing those sections reads as
"this server is empty" — the most dangerous possible false negative, because an empty
inventory is indistinguishable from "no conflicts". An unelevated run therefore emits a
refusal envelope carrying collector.elevated = false, omits every collection section so no
parser can mistake absence for emptiness, and exits 2.

This file is generated. The source lives in scripts/collect/, split by concern, and
tools/bundle_inventory.py concatenates the parts into the single script you are reading.
That split exists because an operator has to be able to copy one file onto a server and run
it — the transport uploads one file and invokes it with -File, and the wheel force-includes
this exact path — while no hand-maintained file in this repository may exceed 600 executable
lines. Edit the part that owns the function you need, never this file.

Record literals are written flat, several fields to a line, and single-statement blocks sit on
one line. That is denser than this repo's Python because a collector is mostly shape-building,
and vertical record literals would triple its length without making any of it clearer.

TAGS: inventory, read-only, collector, iis, http-sys, ssl, certificate, port-conflict,
node, json-contract, elevation, powershell
LINKS:
- docs/inventory-schema.md — the field-by-field contract for the JSON emitted here
- scripts/README.md — how this file is invoked and what else lives beside it
- src/quayside/core/models/inventory.py — the typed shapes the parser builds from this JSON
- CODING_RULES.md — rule 7, the read-only guarantee this file exists to honour
#>

# =================================================================================================
# GENERATED FILE — do not edit.
#
# Assembled from scripts/collect/*.ps1 by tools/bundle_inventory.py.
# Edit the part that owns the function you care about, then run:
#
#     python tools/bundle_inventory.py --write
#
# tests/meta/test_inventory_bundle.py fails if this file and its parts disagree.
# =================================================================================================
[CmdletBinding()]
param(
    # Also write the JSON document to this path. The only write this script performs.
    [string] $OutFile,

    # Indent the JSON for a human reader. The default is one compressed line, which is what
    # the transport layer wants.
    [switch] $Pretty
)

# Windows PowerShell 5.1 hands the OEM codepage to a pipe unless told otherwise, which turns
# every non-ASCII certificate subject and site name into mojibake by the time it reaches the
# far end of an SSH channel. Both variables matter: one governs what the console encodes, the
# other what the pipeline encodes.
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

# Native command stderr must stay a non-terminating condition: netsh and appcmd routinely
# write to stderr in situations that are informative rather than fatal.
$ErrorActionPreference = 'Continue'
# A progress bar drawn over a remoting channel is host output that can corrupt the stream.
$ProgressPreference = 'SilentlyContinue'

$script:SchemaVersion = '1.0'
$script:ScriptVersion = '1.0.0'
$script:CollectionErrors = @()
$script:ProcessMap = $null
$script:ServiceList = $null

# ---- from scripts/collect/10-helpers.ps1 ----------------------------------------------
function Write-InventoryError {
    <#
    .SYNOPSIS
    Record that one section failed and let collection continue.

    .DESCRIPTION
    A snapshot with three holes and three recorded errors is useful; an aborted run is not.
    Every entry lands in errors[] so a downstream check can say "could not verify" instead of
    the far more dangerous "passed". The stderr copy lets an operator watching an interactive
    run see the failure as it happens.

    Console.Error is used rather than Write-Warning. The warning stream belongs to the host, and
    powershell.exe -File with stdout redirected writes host streams onto stdout - which would put
    "WARNING: ..." in front of the JSON document and make the whole thing unparseable. That is
    not hypothetical: it is the first thing this script did when it was run end to end. Only
    Console.Error is guaranteed to reach file descriptor 2 no matter how the host is invoked.

    TAGS: inventory, error, partial-data, collector, stderr, stream-separation
    #>
    param([Parameter(Mandatory)] [string] $Section,
          [Parameter(Mandatory)] [AllowEmptyString()] [string] $Message)
    $script:CollectionErrors += , ([ordered]@{ section = $Section; message = $Message })
    [Console]::Error.WriteLine("WARNING: [$Section] $Message")
}


function Write-InventoryProgress {
    <#
    .SYNOPSIS
    Emit a progress note on stderr, where it cannot corrupt the JSON on stdout.

    .DESCRIPTION
    Write-Verbose has the same hazard as Write-Warning: it is a host stream, and a redirected
    host writes it to stdout. Progress is only emitted when -Verbose was requested, so a normal
    run stays silent on both descriptors until the JSON appears.

    TAGS: inventory, collector, stderr, stream-separation, progress
    #>
    param([Parameter(Mandatory)] [string] $Message)
    if ($VerbosePreference -ne 'SilentlyContinue') {
        [Console]::Error.WriteLine("VERBOSE: $Message")
    }
}


function ConvertTo-JsonArray {
    <#
    .SYNOPSIS
    Force a value into an array that survives ConvertTo-Json as a JSON array.

    .DESCRIPTION
    ConvertTo-Json renders a bare object as an object and $null as null, so a server with
    exactly one site would emit sites as a dictionary and a server with none would emit null.
    Both shapes break a parser written against a list. The unary comma wraps the array once so
    PowerShell's return-value unrolling hands the caller the array itself, not its contents.

    THE CONVENTION, and it matters: normalizing to an array happens HERE and at @() call sites,
    never inside a collector. Collectors return their results plainly. A collector that also
    wrapped its return in a unary comma would be normalized twice, and @(Get-Thing) would yield
    a one-element array holding the real array - which serializes as [[...]] and makes every
    per-item property read back as an array. That bug shipped once already: it made the port
    table look like a single listener and broke the WinRM check with a type error.

    TAGS: json, powershell-quirk, array, serialization, convention
    #>
    param($InputObject)
    if ($null -eq $InputObject) { return , @() }
    return , @($InputObject)
}


function Protect-EnvironmentEntry {
    <#
    .SYNOPSIS
    Keep an environment variable's name, redact its value unless the name is known-harmless.

    .DESCRIPTION
    Service wrappers store their environment in plaintext, and that environment is where
    production credentials live. A real run of this collector against a live host emitted a
    database password, a JWT signing secret, an API key, and an OAuth client secret onto the
    console and into its own JSON file - a file destined to be committed as a test fixture.
    An inventory tool that leaks the credentials of the server it is surveying is worse than no
    inventory tool.

    The list is an allowlist, not a denylist, because denylists lose. Guessing which names look
    secret fails on the first CONNECTION_STRING nobody thought of, whereas an allowlist fails
    closed: an unrecognized name is redacted, and the cost of a false positive is one field a
    human has to go read on the server themselves.

    Only names the planner genuinely needs survive. PORT and its relatives drive port-conflict
    detection, which is the whole reason this section is collected. Note what is NOT here:
    anything ending in _URL is redacted, because DATABASE_URL carries a password in its query
    string - the exact case that made this function necessary.

    TAGS: security, redaction, secrets, environment, node, service, allowlist
    #>
    param([string] $Entry)
    if ([string]::IsNullOrWhiteSpace($Entry)) { return $Entry }

    $split = $Entry.IndexOf('=')
    if ($split -lt 1) { return $Entry }
    $name = $Entry.Substring(0, $split)

    $safe = @('PORT', 'HOSTNAME', 'HOST', 'NODE_ENV', 'ASPNETCORE_ENVIRONMENT', 'ASPNETCORE_URLS',
        'ASPNETCORE_FORWARDEDHEADERS_ENABLED', 'RUST_LOG', 'DOTNET_ENVIRONMENT', 'HTTP_PLATFORM_PORT')
    if ($safe -contains $name.ToUpperInvariant()) { return $Entry }
    return "$name=[redacted]"
}


function Protect-SensitiveText {
    <#
    .SYNOPSIS
    Blank out credential-looking assignments inside a free-text string.

    .DESCRIPTION
    Applied to command lines and service binary paths, where a password can arrive as a switch
    (--password x) or inside a connection string (Password=x;). This is a denylist and therefore
    imperfect by nature - it is a second layer behind Protect-EnvironmentEntry, not a substitute
    for it, because command lines have no name/value structure to allowlist against.

    TAGS: security, redaction, secrets, command-line, defense-in-depth
    #>
    param([string] $Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Text }

    # Separators are matched as [-_]? so api-key, api_key and apikey are all one pattern; the
    # hyphenated spelling is the common one on a command line and was missed on the first pass.
    $secretish = 'password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|auth[-_]?token|' +
        'client[-_]?secret|credential|connection[-_]?string'
    $out = $Text -replace "(?i)\b($secretish)\s*=\s*[^;""'\s]+", '$1=[redacted]'
    $out = $out -replace "(?i)(--?(?:$secretish))(\s+|=)[^\s""']+", '$1$2[redacted]'
    return $out
}


function ConvertTo-IntOrNull {
    <#
    .SYNOPSIS
    Parse a value as an integer, yielding $null rather than throwing on anything else.

    TAGS: parsing, defensive, json
    #>
    param($Value)
    $parsed = 0
    if ([int]::TryParse([string]$Value, [ref] $parsed)) { return $parsed }
    return $null
}


function Invoke-Guarded {
    <#
    .SYNOPSIS
    Run one collection block; on failure record the error and yield nothing.

    .DESCRIPTION
    The block must emit only its result, so guarded blocks assign every intermediate value — a
    stray value from an uncaptured method call would be indistinguishable from the return.

    TAGS: error-handling, partial-data, collector
    #>
    param([Parameter(Mandatory)] [string] $Section, [Parameter(Mandatory)] [scriptblock] $Body)
    try { return & $Body } catch { Write-InventoryError -Section $Section -Message $_.Exception.Message }
}


function Test-IsElevated {
    <#
    .SYNOPSIS
    True when this process holds the local Administrators role.

    TAGS: elevation, security, collector
    #>
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}


function Get-InetsrvDirectory {
    <#
    .SYNOPSIS
    The real path to the IIS tooling directory, correct under WOW64.

    .DESCRIPTION
    A 32-bit process asking for %windir%\system32 is silently redirected to SysWOW64, where
    inetsrv does not exist, so appcmd.exe and applicationHost.config both appear to be missing.
    Sysnative is the escape hatch, and it exists only for 32-bit processes.

    TAGS: iis, appcmd, wow64, path
    #>
    $sysnative = Join-Path $env:windir 'Sysnative\inetsrv'
    if (-not [Environment]::Is64BitProcess -and (Test-Path -LiteralPath $sysnative)) { return $sysnative }
    return (Join-Path $env:windir 'system32\inetsrv')
}


function Expand-ConfigPath {
    <#
    .SYNOPSIS
    Expand the environment variables IIS stores literally inside physical paths.

    TAGS: iis, path, environment
    #>
    param([string] $Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    return [Environment]::ExpandEnvironmentVariables($Path)
}


function Get-XmlAttr {
    <#
    .SYNOPSIS
    Read one attribute, distinguishing "absent" from "present and empty".

    .DESCRIPTION
    The distinction is load-bearing for application pools: IIS omits attributes holding their
    default value, so a missing managedRuntimeVersion means "v4.0" while a present but empty
    one means No Managed Code. Collapsing the two would mislabel every .NET Core and Node pool
    on the server as classic .NET.

    TAGS: xml, iis, app-pool, defaults
    #>
    param($Node, [string] $Name, $Default = $null)
    if ($Node -isnot [System.Xml.XmlElement] -or -not $Node.HasAttribute($Name)) { return $Default }
    return $Node.GetAttribute($Name)
}


function Invoke-NativeCapture {
    <#
    .SYNOPSIS
    Run a console tool and return its combined output as an array of plain strings.

    .DESCRIPTION
    stderr is merged deliberately: appcmd reports a missing configuration section there, and
    that message is the answer to a question rather than a failure. ErrorRecords are flattened
    to their text so callers pattern-match one uniform stream.

    TAGS: native-command, process, appcmd, netsh, stderr
    #>
    param([Parameter(Mandatory)] [string] $FilePath, [string[]] $Arguments = @())
    $found = (Test-Path -LiteralPath $FilePath -ErrorAction SilentlyContinue) -or
        [bool](Get-Command -Name $FilePath -CommandType Application -ErrorAction SilentlyContinue)
    if (-not $found) { return @() }
    return @((& $FilePath @Arguments 2>&1) | ForEach-Object { [string]$_ })
}


function Invoke-AppcmdText {
    <#
    .SYNOPSIS
    Run a read-only appcmd query and return its output as one string.

    TAGS: iis, appcmd, native-command, read-only
    #>
    param([Parameter(Mandatory)] [string[]] $Arguments)
    $exe = Join-Path (Get-InetsrvDirectory) 'appcmd.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return '' }
    return (@(Invoke-NativeCapture -FilePath $exe -Arguments $Arguments) -join "`n")
}


function Invoke-AppcmdXml {
    <#
    .SYNOPSIS
    Run a read-only appcmd query with /xml and return the parsed document, or $null.

    .DESCRIPTION
    Every failure mode collapses to $null — appcmd absent, IIS not configured, an error message
    where a document was expected — because callers treat them the same way: fall back to
    another source rather than abort.

    TAGS: iis, appcmd, xml, read-only
    #>
    param([Parameter(Mandatory)] [string[]] $Arguments)
    $text = (Invoke-AppcmdText -Arguments (@($Arguments) + '/xml')).Trim()
    if (-not $text -or $text -notmatch '^\s*<') { return $null }
    try { return [xml]$text } catch { return $null }
}


function Get-ProcessMap {
    <#
    .SYNOPSIS
    Every running process keyed by PID, with its image path and command line.

    .DESCRIPTION
    Queried once and cached. Three sections need it — TCP listeners, Node processes, HTTP.sys
    URL groups — and Win32_Process is expensive enough on a busy host to show up in run time.

    TAGS: process, cim, command-line, cache
    #>
    if ($null -ne $script:ProcessMap) { return $script:ProcessMap }
    $script:ProcessMap = @{}
    try {
        foreach ($proc in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
            # Redacted at the source rather than at each consumer: this cache is the single
            # place a command line enters the collector, so scrubbing here means no downstream
            # section can leak one by forgetting to.
            $script:ProcessMap[[int]$proc.ProcessId] = [ordered]@{ name = [string]$proc.Name
                path = [string]$proc.ExecutablePath
                commandLine = Protect-SensitiveText ([string]$proc.CommandLine) }
        }
    }
    catch { Write-InventoryError -Section 'processes' -Message $_.Exception.Message }
    return $script:ProcessMap
}


function Get-ServiceList {
    <#
    .SYNOPSIS
    Every Windows service, queried once and cached.

    TAGS: service, cim, cache
    #>
    if ($null -ne $script:ServiceList) { return $script:ServiceList }
    $script:ServiceList = @()
    try { $script:ServiceList = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop) }
    catch { Write-InventoryError -Section 'services' -Message $_.Exception.Message }
    return $script:ServiceList
}


function Get-CollectorInfo {
    <#
    .SYNOPSIS
    Provenance for this run: script version, privilege, host, and interpreter.

    .DESCRIPTION
    psVersion and psEdition are recorded because the IIS modules behave differently under
    PowerShell 7's compatibility shim, so a snapshot that looks wrong can prove which
    interpreter produced it.

    TAGS: collector, provenance, elevation, powershell
    #>
    param([bool] $Elevated)
    $osText = [Environment]::OSVersion.VersionString
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os) { $osText = "$($os.Caption) $($os.Version)".Trim() }
    }
    catch { $osText = [Environment]::OSVersion.VersionString }
    return [ordered]@{ scriptVersion = $script:ScriptVersion; elevated = [bool]$Elevated
        psVersion = [string]$PSVersionTable.PSVersion; psEdition = [string]$PSVersionTable.PSEdition
        hostName = [Environment]::MachineName; osVersion = $osText
        is64BitProcess = [Environment]::Is64BitProcess }
}

# ---- from scripts/collect/20-ssl.ps1 --------------------------------------------------
function Get-SslInventory {
    <#
    .SYNOPSIS
    HTTP.sys certificate bindings plus the machine certificates they can refer to.

    .DESCRIPTION
    netsh http show sslcert is authoritative: IIS keeps an HTTPS binding's certificate in
    HTTP.sys, not in applicationHost.config, so this table is the only place the mapping lives.
    The kind field preserves the distinction netsh draws between an IP-based binding (ipport,
    owning the whole address and port) and an SNI binding (hostnameport, scoped to one name) —
    replacing the former hijacks TLS for every site on the box.

    Both LocalMachine\My and LocalMachine\WebHosting are enumerated and deduplicated by
    thumbprint, because Central Certificate Store deployments keep certificates in the latter.

    Label parsing assumes an English Windows install; a localised host yields an empty binding
    list rather than silent nonsense.

    TAGS: ssl, http-sys, certificate, sni, netsh, read-only
    #>
    $out = [ordered]@{ httpSysBindings = @(); certificates = @() }

    $out.httpSysBindings = ConvertTo-JsonArray (Invoke-Guarded 'ssl.httpSysBindings' {
        $kinds = @{ 'IP:port' = 'ipport'; 'Hostname:port' = 'hostnameport'
                    'Scoped Hostname:port' = 'scopedhostnameport'; 'Central Certificate Store' = 'ccs' }
        $records = @(); $current = $null
        foreach ($line in @(Invoke-NativeCapture -FilePath 'netsh' -Arguments @('http', 'show', 'sslcert'))) {
            # netsh pads each label out to a fixed column, so the separator is "whitespace, then
            # a colon". Splitting on the first colon instead would tear "IP:port" in half.
            if ($line -notmatch '^\s*(\S.*?)\s+:\s*(.*?)\s*$') { continue }
            $key = $Matches[1].Trim(); $value = $Matches[2].Trim()
            if ($kinds.ContainsKey($key)) {
                if ($null -ne $current) { $records += , $current }
                $current = [ordered]@{ kind = $kinds[$key]; value = $value; certHash = $null
                    appId = $null; storeName = $null }
                continue
            }
            if ($null -eq $current) { continue }
            if ($value -eq '(null)' -or $value -eq '') { $value = $null }
            switch ($key) {
                'Certificate Hash' { if ($value) { $current.certHash = ($value -replace '\s', '').ToLowerInvariant() } }
                'Application ID' { $current.appId = $value }
                'Certificate Store Name' { $current.storeName = $value }
            }
        }
        if ($null -ne $current) { $records += , $current }
        $records
    })

    $out.certificates = ConvertTo-JsonArray (Invoke-Guarded 'ssl.certificates' {
        $seen = @{}; $certs = @()
        foreach ($store in @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\WebHosting')) {
            if (-not (Test-Path -LiteralPath $store -ErrorAction SilentlyContinue)) { continue }
            foreach ($cert in @(Get-ChildItem -LiteralPath $store -ErrorAction SilentlyContinue)) {
                $thumb = [string]$cert.Thumbprint
                if (-not $thumb -or $seen.ContainsKey($thumb)) { continue }
                $seen[$thumb] = $true
                $names = @()
                try { $names = @($cert.DnsNameList | ForEach-Object { [string]$_.Unicode }) } catch { $names = @() }
                $certs += , ([ordered]@{ thumbprint = $thumb.ToLowerInvariant(); subject = [string]$cert.Subject
                    dnsNames = ConvertTo-JsonArray @($names | Where-Object { $_ })
                    notAfter = $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    hasPrivateKey = [bool]$cert.HasPrivateKey })
            }
        }
        $certs
    })
    return $out
}


function Resolve-BindingCertificate {
    <#
    .SYNOPSIS
    Find the certificate thumbprint HTTP.sys would serve for one IIS HTTPS binding.

    .DESCRIPTION
    An SNI binding is registered under its host header, an IP-based one under its address, and
    IIS writes "*" where HTTP.sys writes 0.0.0.0. The catch-all entry is tried last so a
    hostname-specific certificate always wins over the default one.

    TAGS: ssl, sni, http-sys, binding, certificate
    #>
    param([hashtable] $SslMap, [string] $IpAddress, $Port, [string] $HostHeader, [int] $SslFlags)
    if ($null -eq $SslMap -or $null -eq $Port) { return $null }
    $address = if ([string]::IsNullOrWhiteSpace($IpAddress) -or $IpAddress -eq '*') { '0.0.0.0' } else { $IpAddress }
    $candidates = @()
    if (($SslFlags -band 1) -and $HostHeader) {
        $name = $HostHeader.ToLowerInvariant()
        $candidates += @("hostnameport|${name}:$Port", "scopedhostnameport|${name}:$Port")
    }
    $candidates += @("ipport|${address}:$Port", "ipport|0.0.0.0:$Port")
    foreach ($key in $candidates) { if ($SslMap.ContainsKey($key)) { return $SslMap[$key] } }
    return $null
}

# ---- from scripts/collect/30-iis.ps1 --------------------------------------------------
function Get-SiteWebConfig {
    <#
    .SYNOPSIS
    Classify one site's hosting pattern from its web.config and harvest the loopback ports it
    forwards to.

    .DESCRIPTION
    The classification decides whether the tool may adopt a site at all, so it is ordered
    rather than scored: an ASP.NET Core handler outranks everything because such a site is
    unmistakably someone else's application, and arr-proxy is reached only when no handler
    identified the site and a rewrite rule points at an absolute URL.

    proxyTargets exists so the planner can reserve a port nothing is listening on yet. A
    reverse-proxied site that happens to be stopped still owns its loopback port the moment it
    starts, and no socket table shows it in the meantime. A httpPlatform site using
    %HTTP_PLATFORM_PORT% contributes no target on purpose: that port is assigned dynamically
    per worker and cannot be reserved.

    TAGS: iis, web-config, hosting-pattern, httpplatform, iisnode, arr, proxy-target, port-conflict
    #>
    param([string] $PhysicalPath)

    $out = [ordered]@{ present = $false; parseError = $null; hostingPattern = 'unknown'
        handlers = @(); proxyTargets = @()
        httpPlatform = [ordered]@{ processPath = $null; arguments = $null; envPort = $null } }
    if ([string]::IsNullOrWhiteSpace($PhysicalPath)) { return $out }
    $configPath = Join-Path $PhysicalPath 'web.config'
    if (-not (Test-Path -LiteralPath $configPath -ErrorAction SilentlyContinue)) { return $out }
    $out.present = $true
    $xml = $null
    try { $xml = [xml](Get-Content -LiteralPath $configPath -Raw -ErrorAction Stop) }
    catch { $out.parseError = $_.Exception.Message; return $out }

    $handlers = @($xml.SelectNodes('//system.webServer/handlers/add') | ForEach-Object {
        [ordered]@{ name = [string](Get-XmlAttr $_ 'name' ''); path = [string](Get-XmlAttr $_ 'path' '')
            verb = [string](Get-XmlAttr $_ 'verb' ''); modules = [string](Get-XmlAttr $_ 'modules' '')
            scriptProcessor = [string](Get-XmlAttr $_ 'scriptProcessor' '') } })
    $out.handlers = ConvertTo-JsonArray $handlers
    $fingerprint = (@($handlers | ForEach-Object { "$($_.name) $($_.modules) $($_.scriptProcessor)" }) -join ' ')

    $targets = @()
    foreach ($action in @($xml.SelectNodes('//rewrite/rules/rule/action'))) {
        if ([string](Get-XmlAttr $action 'type' '') -ne 'Rewrite') { continue }
        $url = [string](Get-XmlAttr $action 'url' '')
        # Rewrite targets carry back-reference tokens such as {R:1}; only the origin is parsed.
        if ($url -notmatch '^(?i)(https?)://([^/:{}\s]+)(?::(\d+))?') { continue }
        $scheme = $Matches[1].ToLowerInvariant(); $targetHost = $Matches[2]
        $targetPort = ConvertTo-IntOrNull $Matches[3]
        if ($null -eq $targetPort) { $targetPort = if ($scheme -eq 'https') { 443 } else { 80 } }
        $targets += , ([ordered]@{ url = $url; host = $targetHost; port = $targetPort; source = 'rewrite' })
    }

    $platform = $xml.SelectSingleNode('//system.webServer/httpPlatform')
    if ($platform) {
        $out.httpPlatform.processPath = [string](Get-XmlAttr $platform 'processPath' '')
        $out.httpPlatform.arguments = [string](Get-XmlAttr $platform 'arguments' '')
        foreach ($variable in @($platform.SelectNodes('environmentVariables/environmentVariable'))) {
            if ([string](Get-XmlAttr $variable 'name' '') -notmatch '^(?i)port$') { continue }
            $port = ConvertTo-IntOrNull (Get-XmlAttr $variable 'value' '')
            if ($null -eq $port) { continue }
            $out.httpPlatform.envPort = $port
            $targets += , ([ordered]@{ url = "http://localhost:$port/"; host = 'localhost'; port = $port
                source = 'httpPlatform' })
        }
    }
    $out.proxyTargets = ConvertTo-JsonArray $targets

    $out.hostingPattern =
        if ($fingerprint -match '(?i)aspnetcore' -or $xml.SelectSingleNode('//system.webServer/aspNetCore')) { 'aspnetcore' }
        elseif ($fingerprint -match '(?i)httpplatform' -or $platform) { 'httpplatform' }
        elseif ($fingerprint -match '(?i)iisnode' -or $xml.SelectSingleNode('//system.webServer/iisnode')) { 'iisnode' }
        elseif (@($targets | Where-Object { $_.source -eq 'rewrite' }).Count -gt 0) { 'arr-proxy' }
        else { 'static-managed' }
    return $out
}


function Get-ModuleFileVersion {
    <#
    .SYNOPSIS
    The version resource of a native module's DLL, or $null when it cannot be read.

    .DESCRIPTION
    applicationHost.config records a global module's name and image path and nothing else, so
    the only place a version exists is the file itself. HttpPlatformHandler's is the one that
    matters downstream: releases before 1.2 have no <environmentVariables> element, so the port
    has to be passed through `arguments` instead, and preflight says so.

    An unreadable or missing image yields $null rather than a guess, because "version unknown"
    and "version is old" must stay distinguishable. Guessing new would make the warning
    unreachable; guessing old would make it permanent.

    FileVersion is preferred over ProductVersion: Microsoft's IIS modules ship a four-part
    FileVersion (1.2.1073.0) and frequently leave ProductVersion as a marketing string.

    TAGS: global-module, iis, httpplatform, version, file-version, read-only
    #>
    param([string] $ImagePath)

    if ([string]::IsNullOrWhiteSpace($ImagePath)) { return $null }
    if (-not (Test-Path -LiteralPath $ImagePath -ErrorAction SilentlyContinue)) { return $null }
    try {
        $info = (Get-Item -LiteralPath $ImagePath -ErrorAction Stop).VersionInfo
        $reported = [string]$info.FileVersion
        if ([string]::IsNullOrWhiteSpace($reported)) { $reported = [string]$info.ProductVersion }
        if ([string]::IsNullOrWhiteSpace($reported)) { return $null }
        return $reported.Trim()
    }
    catch { return $null }
}


function Get-IisRuntimeState {
    <#
    .SYNOPSIS
    Current run state for every site and application pool, keyed by name.

    .DESCRIPTION
    applicationHost.config describes configuration, not what is running, so state has to come
    from the live server. appcmd is preferred because it needs no module; WebAdministration is
    the fallback. Anything still unresolved is reported as "unknown" rather than guessed —
    guessing "Stopped" would make a running site look like a free port.

    TAGS: iis, appcmd, run-state, webadministration, port-conflict
    #>
    $state = @{ sites = @{}; pools = @{} }
    $queries = @(
        @{ args = @('list', 'sites'); node = '/appcmd/SITE'; key = 'SITE.NAME'; bucket = $state.sites }
        @{ args = @('list', 'apppools'); node = '/appcmd/APPPOOL'; key = 'APPPOOL.NAME'; bucket = $state.pools }
    )
    foreach ($query in $queries) {
        $xml = Invoke-AppcmdXml -Arguments $query.args
        if (-not $xml) { continue }
        foreach ($node in @($xml.SelectNodes($query.node))) {
            $name = [string](Get-XmlAttr $node $query.key '')
            if ($name) { $query.bucket[$name] = [string](Get-XmlAttr $node 'state' 'unknown') }
        }
    }
    if ($state.sites.Count -gt 0 -or $state.pools.Count -gt 0) { return $state }

    try {
        if (-not (Get-Module -ListAvailable -Name WebAdministration -ErrorAction SilentlyContinue)) { return $state }
        Import-Module WebAdministration -ErrorAction Stop
        foreach ($site in @(Get-Website -ErrorAction SilentlyContinue)) { $state.sites[[string]$site.Name] = [string]$site.State }
        foreach ($pool in @(Get-ChildItem -LiteralPath 'IIS:\AppPools' -ErrorAction SilentlyContinue)) {
            $state.pools[[string]$pool.Name] = [string]$pool.State
        }
    }
    catch { Write-InventoryError -Section 'iis.state' -Message $_.Exception.Message }
    return $state
}


function Get-IisAppPoolList {
    <#
    .SYNOPSIS
    Every application pool with the settings that decide whether it can host a Node process.

    .DESCRIPTION
    Attribute defaults resolve through applicationPoolDefaults before falling back to the IIS
    schema defaults, because a server whose defaults were changed would otherwise be described
    wrongly for every pool that inherits them.

    TAGS: iis, app-pool, no-managed-code, identity, defaults
    #>
    param([xml] $Config, [hashtable] $PoolStates, [hashtable] $PoolUse)

    $root = '/configuration/system.applicationHost/applicationPools'
    $defaults = $Config.SelectSingleNode("$root/applicationPoolDefaults")
    $processDefaults = if ($defaults) { $defaults.SelectSingleNode('processModel') } else { $null }
    $defaultRuntime = [string](Get-XmlAttr $defaults 'managedRuntimeVersion' 'v4.0')
    $defaultPipeline = [string](Get-XmlAttr $defaults 'managedPipelineMode' 'Integrated')
    $default32Bit = [string](Get-XmlAttr $defaults 'enable32BitAppOnWin64' 'false')
    $defaultIdentity = [string](Get-XmlAttr $processDefaults 'identityType' 'ApplicationPoolIdentity')

    $pools = @()
    foreach ($node in @($Config.SelectNodes("$root/add"))) {
        $name = [string](Get-XmlAttr $node 'name' '')
        $model = $node.SelectSingleNode('processModel')
        $pools += , ([ordered]@{ name = $name
            state = if ($PoolStates.ContainsKey($name)) { [string]$PoolStates[$name] } else { 'unknown' }
            managedRuntimeVersion = [string](Get-XmlAttr $node 'managedRuntimeVersion' $defaultRuntime)
            managedPipelineMode = [string](Get-XmlAttr $node 'managedPipelineMode' $defaultPipeline)
            identityType = [string](Get-XmlAttr $model 'identityType' $defaultIdentity)
            userName = [string](Get-XmlAttr $model 'userName' '')
            enable32BitAppOnWin64 = ([string](Get-XmlAttr $node 'enable32BitAppOnWin64' $default32Bit) -eq 'true')
            siteCount = if ($PoolUse.ContainsKey($name)) { [int]$PoolUse[$name] } else { 0 } })
    }
    return $pools
}


function Get-IisSiteList {
    <#
    .SYNOPSIS
    Every site — running and stopped alike — with bindings, applications, and web.config facts.

    .DESCRIPTION
    Stopped sites are included on purpose, and are the reason this reads configuration rather
    than the running server: a stopped site has released its sockets but still owns its ports,
    and reclaims them the instant somebody starts it. Treating it as absent is how a deployment
    quietly steals a port from a site that is merely down for maintenance.

    Bindings split with a greedy leading group so an IPv6 literal such as [::1] survives; a
    plain three-way split on ':' would tear it apart. Non-HTTP bindings (net.tcp, net.msmq) do
    not use the ip:port:host form at all, so their port stays null and the raw
    bindingInformation is preserved for a human to read.

    TAGS: iis, site, binding, stopped-site, port-conflict, ssl, sni, virtual-directory
    #>
    param([xml] $Config, [hashtable] $SiteStates, [hashtable] $SslMap)

    $sitesRoot = '/configuration/system.applicationHost/sites'
    $defaultPool = [string](Get-XmlAttr $Config.SelectSingleNode("$sitesRoot/applicationDefaults") 'applicationPool' '')

    $sites = @()
    foreach ($node in @($Config.SelectNodes("$sitesRoot/site"))) {
        $name = [string](Get-XmlAttr $node 'name' '')
        $bindings = @()
        foreach ($binding in @($node.SelectNodes('bindings/binding'))) {
            $info = [string](Get-XmlAttr $binding 'bindingInformation' '')
            $address = ''; $port = $null; $header = ''
            if ($info -match '^(.*):(\d+):(.*)$') { $address = $Matches[1]; $port = [int]$Matches[2]; $header = $Matches[3] }
            $flags = ConvertTo-IntOrNull (Get-XmlAttr $binding 'sslFlags' '0')
            if ($null -eq $flags) { $flags = 0 }
            $protocol = [string](Get-XmlAttr $binding 'protocol' '')
            $thumb = [string](Get-XmlAttr $binding 'certificateHash' '')
            if (-not $thumb -and $protocol -eq 'https') {
                $thumb = Resolve-BindingCertificate -SslMap $SslMap -IpAddress $address -Port $port `
                    -HostHeader $header -SslFlags $flags
            }
            $bindings += , ([ordered]@{ protocol = $protocol; bindingInformation = $info; ip = $address
                port = $port; hostHeader = $header; sslFlags = $flags
                certThumbprint = if ($thumb) { ([string]$thumb -replace '\s', '').ToLowerInvariant() } else { $null } })
        }

        $applications = @(); $vdirs = @(); $rootPhysical = ''; $rootPool = ''
        foreach ($application in @($node.SelectNodes('application'))) {
            $appPath = [string](Get-XmlAttr $application 'path' '/')
            $appPool = [string](Get-XmlAttr $application 'applicationPool' $defaultPool)
            $appRoot = $application.SelectSingleNode("virtualDirectory[@path='/']")
            $appPhysical = Expand-ConfigPath ([string](Get-XmlAttr $appRoot 'physicalPath' ''))
            $applications += , ([ordered]@{ path = $appPath; appPool = $appPool; physicalPath = $appPhysical })
            if ($appPath -eq '/') { $rootPhysical = $appPhysical; $rootPool = $appPool }
            foreach ($vdir in @($application.SelectNodes('virtualDirectory'))) {
                $vdirPath = [string](Get-XmlAttr $vdir 'path' '/')
                $combined = ($appPath.TrimEnd('/') + '/' + $vdirPath.TrimStart('/')) -replace '/{2,}', '/'
                if ($combined.Length -gt 1) { $combined = $combined.TrimEnd('/') }
                if (-not $combined) { $combined = '/' }
                $vdirs += , ([ordered]@{ path = $combined
                    physicalPath = Expand-ConfigPath ([string](Get-XmlAttr $vdir 'physicalPath' '')) })
            }
        }

        $sites += , ([ordered]@{ id = ConvertTo-IntOrNull (Get-XmlAttr $node 'id' ''); name = $name
            state = if ($SiteStates.ContainsKey($name)) { [string]$SiteStates[$name] } else { 'unknown' }
            physicalPath = $rootPhysical; appPool = $rootPool
            bindings = ConvertTo-JsonArray $bindings; applications = ConvertTo-JsonArray $applications
            vdirs = ConvertTo-JsonArray $vdirs; webConfig = Get-SiteWebConfig -PhysicalPath $rootPhysical })
    }
    return $sites
}


function Get-IisInventory {
    <#
    .SYNOPSIS
    The whole IIS picture: sites, pools, global modules, ARR state, server-level rewrite, and
    configuration backups.

    .DESCRIPTION
    applicationHost.config is read as a file rather than queried through appcmd because one
    parse yields sites, pools, modules, and the server-level rewrite section together, and
    because reading it cannot alter it. appcmd is still consulted for run state and for the ARR
    probe, whose "Unknown config section" reply is the documented way to learn ARR is absent.

    TAGS: iis, application-host-config, app-pool, global-module, arr, rewrite, backup, read-only
    #>
    param([hashtable] $SslMap)

    $out = [ordered]@{ installed = $false; version = $null; sites = @(); appPools = @(); globalModules = @()
        arr = [ordered]@{ installed = $false; proxyEnabled = $false }
        serverLevelRewrite = [ordered]@{ allowedServerVariables = @(); globalRules = @() }
        configBackups = @() }

    $inetsrv = Get-InetsrvDirectory
    $hostConfigPath = Join-Path $inetsrv 'config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $hostConfigPath -ErrorAction SilentlyContinue)) { return $out }
    $out.installed = $true

    $out.version = Invoke-Guarded 'iis.version' {
        $key = 'HKLM:\SOFTWARE\Microsoft\InetStp'
        if (-not (Test-Path -LiteralPath $key)) { return $null }
        $values = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
        if ($values.VersionString) { [string]$values.VersionString } else { "$($values.MajorVersion).$($values.MinorVersion)" }
    }

    $config = $null
    try { $config = [xml](Get-Content -LiteralPath $hostConfigPath -Raw -ErrorAction Stop) }
    catch { Write-InventoryError -Section 'iis.config' -Message $_.Exception.Message; return $out }
    $state = Get-IisRuntimeState

    # siteCount counts distinct sites, not applications: two applications of one site sharing a
    # pool must not read as two sites depending on it.
    $poolUse = @{}
    foreach ($site in @($config.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
        $used = @{}
        foreach ($application in @($site.SelectNodes('application'))) {
            $pool = [string](Get-XmlAttr $application 'applicationPool' '')
            if ($pool) { $used[$pool] = $true }
        }
        foreach ($pool in $used.Keys) { $poolUse[$pool] = 1 + [int]$poolUse[$pool] }
    }

    $out.appPools = ConvertTo-JsonArray (Invoke-Guarded 'iis.appPools' {
        Get-IisAppPoolList -Config $config -PoolStates $state.pools -PoolUse $poolUse })
    $out.sites = ConvertTo-JsonArray (Invoke-Guarded 'iis.sites' {
        Get-IisSiteList -Config $config -SiteStates $state.sites -SslMap $SslMap })
    $out.globalModules = ConvertTo-JsonArray (Invoke-Guarded 'iis.globalModules' {
        @($config.SelectNodes('/configuration/system.webServer/globalModules/add') | ForEach-Object {
            $image = Expand-ConfigPath ([string](Get-XmlAttr $_ 'image' ''))
            [ordered]@{ name = [string](Get-XmlAttr $_ 'name' ''); image = $image
                version = Get-ModuleFileVersion -ImagePath $image } }) })

    $null = Invoke-Guarded 'iis.arr' {
        $arrModule = @(@($out.globalModules | ForEach-Object { [string]$_.name }) |
            Where-Object { $_ -match '(?i)applicationrequestrouting' }).Count -gt 0
        $proxy = $config.SelectSingleNode('/configuration/system.webServer/proxy')
        $probe = Invoke-AppcmdText -Arguments @('list', 'config', '-section:system.webServer/proxy')
        # An "Unknown config section" reply is ARR reporting its own absence, not a failure.
        $sectionKnown = $probe -and ($probe -notmatch '(?i)unknown config section')
        $out.arr.installed = [bool]($arrModule -or $proxy -or $sectionKnown)
        $out.arr.proxyEnabled = [bool](([string](Get-XmlAttr $proxy 'enabled' 'false') -eq 'true') -or
            ($probe -match '(?i)<proxy[^>]*enabled\s*=\s*"true"'))
    }

    $null = Invoke-Guarded 'iis.serverLevelRewrite' {
        $rewriteRoot = '/configuration/system.webServer/rewrite'
        $out.serverLevelRewrite.allowedServerVariables = ConvertTo-JsonArray @(
            $config.SelectNodes("$rewriteRoot/allowedServerVariables/add") |
                ForEach-Object { [string](Get-XmlAttr $_ 'name' '') } | Where-Object { $_ })
        $out.serverLevelRewrite.globalRules = ConvertTo-JsonArray @(
            $config.SelectNodes("$rewriteRoot/globalRules/rule") | ForEach-Object {
                $action = $_.SelectSingleNode('action'); $match = $_.SelectSingleNode('match')
                [ordered]@{ name = [string](Get-XmlAttr $_ 'name' '')
                    enabled = ([string](Get-XmlAttr $_ 'enabled' 'true') -eq 'true')
                    stopProcessing = ([string](Get-XmlAttr $_ 'stopProcessing' 'false') -eq 'true')
                    matchUrl = [string](Get-XmlAttr $match 'url' '')
                    actionType = [string](Get-XmlAttr $action 'type' '')
                    actionUrl = [string](Get-XmlAttr $action 'url' '') } })
    }

    $out.configBackups = ConvertTo-JsonArray (Invoke-Guarded 'iis.configBackups' {
        $sources = @(@{ path = (Join-Path $inetsrv 'backup'); kind = 'appcmd-backup' },
                     @{ path = (Join-Path $env:SystemDrive 'inetpub\history'); kind = 'config-history' })
        $backups = @()
        foreach ($source in $sources) {
            if (-not (Test-Path -LiteralPath $source.path -ErrorAction SilentlyContinue)) { continue }
            $backups += @(Get-ChildItem -LiteralPath $source.path -Directory -ErrorAction SilentlyContinue |
                ForEach-Object { [ordered]@{ name = $_.Name; kind = $source.kind; path = $_.FullName
                    created = $_.CreationTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') } })
        }
        $backups
    })
    return $out
}

# ---- from scripts/collect/40-ports.ps1 ------------------------------------------------
function Get-TcpListenerTable {
    <#
    .SYNOPSIS
    Every listening TCP socket, joined to the command line of the process holding it.

    .DESCRIPTION
    The command line is what makes this actionable: "PID 8412 holds 3000" identifies nothing,
    while "node.exe C:\sites\shop\server.js" names the site. Get-NetTCPConnection is preferred;
    netstat is the fallback for hosts without the NetTCPIP module.

    Everything fronted by HTTP.sys — every IIS site, WinRM, anything using HttpListener —
    appears here as PID 4, which is why the URL group table is collected separately and cannot
    be replaced by this one.

    TAGS: port-conflict, tcp-listener, netstat, process, command-line
    #>
    $listeners = @()
    $processes = Get-ProcessMap
    if (Get-Command -Name 'Get-NetTCPConnection' -ErrorAction SilentlyContinue) {
        $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
            [ordered]@{ address = [string]$_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess } })
    }
    else {
        foreach ($line in @(Invoke-NativeCapture -FilePath 'netstat' -Arguments @('-ano', '-p', 'TCP'))) {
            if ($line -notmatch '^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)\s*$') { continue }
            $listeners += , ([ordered]@{ address = $Matches[1]; port = [int]$Matches[2]; pid = [int]$Matches[3] })
        }
    }
    foreach ($listener in $listeners) {
        $owner = $processes[[int]$listener.pid]
        $listener.processName = if ($owner) { [string]$owner.name } else { $null }
        $listener.commandLine = if ($owner) { Protect-SensitiveText ([string]$owner.commandLine) } else { $null }
    }
    return $listeners
}


function Get-HttpSysUrlGroups {
    <#
    .SYNOPSIS
    HTTP.sys URL groups and the processes that registered them.

    .DESCRIPTION
    This is the only table that attributes an HTTP.sys-fronted port to a real process, because
    the kernel driver owns the socket and netstat credits it to PID 4. netsh presents the PID
    two ways depending on Windows build — inline on the "Request queue name" line, or in a
    "Process IDs" block under a named queue — so both are parsed, and named queues backfill any
    group whose PID was not stated inline.

    TAGS: port-conflict, http-sys, url-group, netsh, process
    #>
    $processes = Get-ProcessMap
    $groups = @(); $queuePids = @{}; $current = $null; $queueName = ''; $mode = ''

    foreach ($raw in @(Invoke-NativeCapture -FilePath 'netsh' -Arguments @('http', 'show', 'servicestate'))) {
        $line = $raw.Trim()
        if ($line -match '^URL group ID:') {
            if ($null -ne $current) { $groups += , $current }
            $current = @{ urls = @(); procId = 0; queue = '' }; $mode = ''
        }
        elseif ($line -match '^Request queue name:\s*(.*)$') {
            $name = $Matches[1].Trim(); $inline = 0
            if ($name -match 'Process ID:\s*(\d+)') { $inline = [int]$Matches[1] }
            $name = ($name -replace '(?i)process id:.*$', '').Trim()
            if ($name -match '(?i)^request queue is unnamed') { $name = '' }
            $queueName = $name; $mode = ''
            if ($null -ne $current) {
                $current.queue = $name
                if ($inline -gt 0) { $current.procId = $inline }
            }
            if ($name -and $inline -gt 0) { $queuePids[$name] = $inline }
        }
        elseif ($line -match '^(?:Controller process ID|Process ID):\s*(\d+)') {
            $owner = [int]$Matches[1]
            if ($queueName) { $queuePids[$queueName] = $owner }
            if ($null -ne $current -and $current.procId -eq 0) { $current.procId = $owner }
        }
        elseif ($line -match '^Process IDs:') { $mode = 'pid' }
        elseif ($line -match '^Registered URLs:') { $mode = 'url' }
        elseif ($mode -eq 'pid' -and $line -match '^\d+$') {
            $owner = [int]$line
            if ($queueName) { $queuePids[$queueName] = $owner }
            if ($null -ne $current -and $current.procId -eq 0) { $current.procId = $owner }
        }
        elseif ($mode -eq 'url' -and $line -match '^(?i)https?://') {
            if ($null -ne $current) { $current.urls += $line }
        }
        else { $mode = '' }
    }
    if ($null -ne $current) { $groups += , $current }

    $records = @()
    foreach ($group in $groups) {
        $owner = [int]$group.procId
        if ($owner -eq 0 -and $group.queue -and $queuePids.ContainsKey($group.queue)) { $owner = [int]$queuePids[$group.queue] }

        # PID 0 means "netsh did not tell us", not "process 0". Resolving it through the process
        # map yields "System Idle Process", which is a confident-sounding lie: a real capture from
        # Server 2025 attributed every URL group to the idle process because this build states the
        # owning PID somewhere the parser does not yet read. Unknown is reported as null so the
        # planner can tell a missing attribution from a real one. The URLs themselves are correct
        # either way, and they are what the port union actually needs.
        $ownerPid = if ($owner -gt 0) { $owner } else { $null }
        $details = if ($null -ne $ownerPid) { $processes[$ownerPid] } else { $null }
        $ownerName = if ($details) { [string]$details.name } else { $null }
        foreach ($url in @($group.urls)) {
            $records += , ([ordered]@{ url = $url; pid = $ownerPid; processName = $ownerName })
        }
    }
    return $records
}


function Get-UrlAclList {
    <#
    .SYNOPSIS
    HTTP.sys URL reservations and the accounts they were granted to.

    .DESCRIPTION
    A reservation is permission to listen, not proof that anything is listening, and it
    outlives the application that created it. Reporting one as a live conflict would block a
    perfectly safe deployment, so reservations stay in their own list.

    TAGS: port-conflict, url-acl, http-sys, stale-reservation, netsh
    #>
    $acls = @(); $current = $null
    foreach ($raw in @(Invoke-NativeCapture -FilePath 'netsh' -Arguments @('http', 'show', 'urlacl'))) {
        $line = $raw.Trim()
        if ($line -match '^Reserved URL\s*:\s*(.+)$') {
            if ($null -ne $current) { $acls += , $current }
            $current = [ordered]@{ url = $Matches[1].Trim(); users = @() }
        }
        elseif ($null -ne $current -and $line -match '^User:\s*(.+)$') { $current.users += $Matches[1].Trim() }
    }
    if ($null -ne $current) { $acls += , $current }
    foreach ($acl in $acls) { $acl.users = ConvertTo-JsonArray $acl.users }
    return $acls
}


function Get-ExcludedPortRangeList {
    <#
    .SYNOPSIS
    TCP port ranges Windows has reserved and will refuse to bind.

    .DESCRIPTION
    Hyper-V, WSL, and Docker Desktop each carve out blocks here. A port inside one fails to
    bind with no explanation and nothing in any conflict table to point at, which is exactly
    the kind of unexplained failure that costs an afternoon.

    TAGS: port-conflict, excluded-port-range, hyper-v, netsh
    #>
    $arguments = @('int', 'ipv4', 'show', 'excludedportrange', 'protocol=tcp')
    $ranges = @()
    foreach ($line in @(Invoke-NativeCapture -FilePath 'netsh' -Arguments $arguments)) {
        if ($line -notmatch '^\s*(\d+)\s+(\d+)\s*\*?\s*$') { continue }
        $ranges += , ([ordered]@{ start = [int]$Matches[1]; end = [int]$Matches[2] })
    }
    return $ranges
}


function Get-PortInventory {
    <#
    .SYNOPSIS
    The four independent views of who owns a TCP port on this host.

    .DESCRIPTION
    None of the four is sufficient alone and none subsumes another, so all four are reported
    separately and the union is computed downstream, where the difference between "in use" and
    "reserved" can be shown to a human.

    TAGS: port-conflict, iis-binding, http-sys, url-acl, tcp-listener, union
    #>
    param($Iis, $TcpListeners)

    $out = [ordered]@{ iisBindingPorts = @(); httpSysUrlGroups = @(); urlAcls = @()
        tcpListeners = @(); excludedPortRanges = @() }
    $out.iisBindingPorts = ConvertTo-JsonArray (Invoke-Guarded 'ports.iisBindingPorts' {
        $claims = @()
        foreach ($site in @($Iis.sites)) {
            foreach ($binding in @($site.bindings)) {
                if ($null -eq $binding.port) { continue }
                $claims += , ([ordered]@{ port = [int]$binding.port; hostHeader = [string]$binding.hostHeader
                    siteName = [string]$site.name; siteState = [string]$site.state })
            }
        }
        $claims
    })
    $out.httpSysUrlGroups = ConvertTo-JsonArray (Invoke-Guarded 'ports.httpSysUrlGroups' { Get-HttpSysUrlGroups })
    $out.urlAcls = ConvertTo-JsonArray (Invoke-Guarded 'ports.urlAcls' { Get-UrlAclList })
    $out.tcpListeners = ConvertTo-JsonArray $TcpListeners
    $out.excludedPortRanges = ConvertTo-JsonArray (Invoke-Guarded 'ports.excludedPortRanges' { Get-ExcludedPortRangeList })
    return $out
}

# ---- from scripts/collect/50-node.ps1 -------------------------------------------------
function Get-NvmInfo {
    <#
    .SYNOPSIS
    nvm-windows installation root, the versions it holds, and the one currently linked.

    .DESCRIPTION
    The current version is read from the symlink target rather than by invoking nvm, because
    every nvm subcommand that reports state is one keystroke away from `nvm use`, which swaps
    the global Node symlink for every service on the machine.

    TAGS: node, nvm, symlink, read-only, version
    #>
    $out = [ordered]@{ present = $false; root = $null; versions = @(); current = $null }
    $root = $env:NVM_HOME
    if (-not $root) {
        $root = @((Join-Path $env:ProgramData 'nvm'), (Join-Path $env:APPDATA 'nvm')) |
            Where-Object { $_ -and (Test-Path -LiteralPath $_ -ErrorAction SilentlyContinue) } | Select-Object -First 1
    }
    if (-not $root -or -not (Test-Path -LiteralPath $root -ErrorAction SilentlyContinue)) { return $out }
    $out.present = $true
    $out.root = [string]$root
    $out.versions = ConvertTo-JsonArray @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^v\d+\.\d+\.\d+$' } | ForEach-Object { $_.Name })

    $link = $env:NVM_SYMLINK
    if (-not $link) {
        $settings = Join-Path $root 'settings.txt'
        foreach ($line in @(Get-Content -LiteralPath $settings -ErrorAction SilentlyContinue)) {
            if ($line -match '^\s*path\s*:\s*(.+?)\s*$') { $link = $Matches[1] }
        }
    }
    if ($link -and (Test-Path -LiteralPath $link -ErrorAction SilentlyContinue)) {
        $item = Get-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue
        $out.current = if ($item -and $item.Target) { [string]@($item.Target)[0] } else { [string]$link }
    }
    return $out
}


function Get-NodeServiceList {
    <#
    .SYNOPSIS
    Windows services that look like they supervise a Node process, and how they were wrapped.

    .DESCRIPTION
    The wrapper matters because each is stopped differently and each stores its real command
    somewhere else. NSSM in particular keeps the interpreter path, arguments, and environment
    under the service's registry Parameters key rather than in the service binary path, and
    that environment is often where a hardcoded PORT is hiding.

    The path match is deliberately inclusive: a false positive is a line a human skims past,
    while a miss is a port collision nobody saw coming.

    TAGS: node, service, nssm, winsw, pm2, registry, port-conflict
    #>
    $services = @()
    foreach ($service in @(Get-ServiceList)) {
        $path = [string]$service.PathName
        if ($path -notmatch '(?i)(nssm|winsw|\bpm2\b|node\.exe|\\nodejs\\)') { continue }
        $wrapper = switch -Regex ($path) {
            '(?i)nssm' { 'nssm'; break }
            '(?i)winsw' { 'winsw'; break }
            '(?i)\bpm2\b' { 'pm2'; break }
            default { 'node' }
        }
        $parameters = $null
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)\Parameters"
        if ($wrapper -eq 'nssm' -and (Test-Path -LiteralPath $key -ErrorAction SilentlyContinue)) {
            $values = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            if ($values) {
                # Values are redacted here rather than downstream: anything this function returns
                # reaches stdout, a JSON file, and a git-committed fixture.
                $environment = @(@($values.AppEnvironmentExtra) | ForEach-Object {
                    Protect-EnvironmentEntry -Entry ([string]$_) })
                $parameters = [ordered]@{ application = [string]$values.Application
                    appParameters = Protect-SensitiveText ([string]$values.AppParameters)
                    appDirectory = [string]$values.AppDirectory
                    appEnvironmentExtra = ConvertTo-JsonArray $environment }
            }
        }
        $services += , ([ordered]@{ name = [string]$service.Name; state = [string]$service.State
            startMode = [string]$service.StartMode; pathName = Protect-SensitiveText $path
            account = [string]$service.StartName
            wrapper = $wrapper; nssmParams = $parameters })
    }
    return $services
}


function Get-Pm2Info {
    <#
    .SYNOPSIS
    PM2's saved process list, read from its dump file.

    .DESCRIPTION
    `pm2 jlist` is deliberately not invoked: on a host where the daemon is not running, any pm2
    subcommand spawns it, which would make this script change the state of a production server.
    The dump file holds the same application definitions and reading it changes nothing. The
    trade-off is that the dump reflects the last `pm2 save` and can be stale; live PM2 workers
    still appear under node.processes either way.

    Only the current user's PM2_HOME is read, so a PM2 daemon owned by a service account shows
    up as present with a null jlist rather than with its applications.

    TAGS: node, pm2, read-only, side-effect-free, dump
    #>
    $out = [ordered]@{ present = $false; jlist = $null; parseError = $null }
    $pm2Home = $env:PM2_HOME
    if (-not $pm2Home) { $pm2Home = Join-Path $env:USERPROFILE '.pm2' }
    $hasHome = [bool]($pm2Home -and (Test-Path -LiteralPath $pm2Home -ErrorAction SilentlyContinue))
    $out.present = ($hasHome -or [bool](Get-Command -Name 'pm2' -ErrorAction SilentlyContinue))
    $dump = Join-Path $pm2Home 'dump.pm2'
    if (-not $hasHome -or -not (Test-Path -LiteralPath $dump -ErrorAction SilentlyContinue)) { return $out }

    # The parse is guarded separately from the rest of the function so a bad dump costs only the
    # application list. Letting it escape to Invoke-Guarded discards the whole return value, and
    # "present = false" is a materially wrong answer: it says PM2 is not installed on a host where
    # it is, which the planner would read as "no PM2 apps own ports here".
    #
    # PowerShell 5.1's ConvertFrom-Json builds a case-INSENSITIVE dictionary, so a dump whose env
    # block carries both USERNAME and username throws on the collision. That is not exotic - it is
    # what Windows itself puts in a process environment, and it is what a real server produced.
    try {
        $out.jlist = ConvertTo-JsonArray @(Get-Content -LiteralPath $dump -Raw -ErrorAction Stop |
            ConvertFrom-Json | ForEach-Object {
                [ordered]@{ name = [string]$_.name; script = [string]$_.script; cwd = [string]$_.cwd
                    execMode = [string]$_.exec_mode; instances = ConvertTo-IntOrNull $_.instances
                    interpreter = [string]$_.exec_interpreter; port = ConvertTo-IntOrNull $_.env.PORT } })
    }
    catch {
        $out.parseError = $_.Exception.Message
        Write-InventoryError -Section 'node.pm2.dump' -Message $_.Exception.Message
    }
    return $out
}


function Get-NodeInventory {
    <#
    .SYNOPSIS
    Every Node.js runtime on the box and every process or service using one.

    .DESCRIPTION
    Five sources are combined because none is complete: PATH misses side-by-side installs, the
    registry misses nvm and zipped runtimes, nvm misses MSI installs, running processes reveal
    runtimes nobody registered anywhere, and services reveal apps that are currently stopped.
    The planner needs the union in order to pin an absolute interpreter path.

    TAGS: node, runtime, nvm, msi, process, service, pm2, port-conflict
    #>
    param($TcpListeners)

    $out = [ordered]@{ onPath = [ordered]@{ path = $null; version = $null }; msiInstalls = @()
        nvm = [ordered]@{ present = $false; root = $null; versions = @(); current = $null }
        toolOwnedInstalls = @(); processes = @(); services = @()
        pm2 = [ordered]@{ present = $false; jlist = $null } }

    $null = Invoke-Guarded 'node.onPath' {
        $command = @(Get-Command -Name 'node' -CommandType Application -ErrorAction SilentlyContinue)[0]
        if (-not $command) { return }
        $out.onPath.path = [string]$command.Source
        $reported = @(Invoke-NativeCapture -FilePath ([string]$command.Source) -Arguments @('--version'))
        $out.onPath.version = [string](@($reported | Where-Object { $_ -match '^v\d' })[0])
    }

    $out.msiInstalls = ConvertTo-JsonArray (Invoke-Guarded 'node.msiInstalls' {
        $found = @()
        foreach ($key in @('HKLM:\SOFTWARE\Node.js', 'HKLM:\SOFTWARE\WOW6432Node\Node.js')) {
            if (-not (Test-Path -LiteralPath $key -ErrorAction SilentlyContinue)) { continue }
            $values = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            $found += , ([ordered]@{ source = $key; path = [string]$values.InstallPath; version = [string]$values.Version })
        }
        $uninstallRoots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
        foreach ($root in $uninstallRoots) {
            foreach ($entry in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $values = Get-ItemProperty -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
                if ([string]$values.DisplayName -notmatch '^(?i)node\.js') { continue }
                $found += , ([ordered]@{ source = $entry.PSChildName; path = [string]$values.InstallLocation
                    version = [string]$values.DisplayVersion })
            }
        }
        $found
    })

    $nvm = Invoke-Guarded 'node.nvm' { Get-NvmInfo }
    if ($null -ne $nvm) { $out.nvm = $nvm }

    $out.toolOwnedInstalls = ConvertTo-JsonArray (Invoke-Guarded 'node.toolOwnedInstalls' {
        # Until the ownership registry exists on the server, a tool-owned runtime is one living
        # under a quayside-managed root. This is a convention check, not proof of ownership.
        $roots = @()
        if ($env:QUAYSIDE_NODE_ROOT) { $roots += $env:QUAYSIDE_NODE_ROOT }
        $roots += @((Join-Path $env:ProgramData 'quayside\node'), (Join-Path $env:SystemDrive 'quayside\node'))
        $found = @()
        foreach ($root in $roots) {
            foreach ($folder in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)) {
                $exe = Join-Path $folder.FullName 'node.exe'
                if (-not (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) { continue }
                $version = $folder.Name
                if ($version -notmatch '^v?\d') {
                    $version = (Get-Item -LiteralPath $exe -ErrorAction SilentlyContinue).VersionInfo.ProductVersion
                }
                $found += , ([ordered]@{ root = $folder.FullName; exePath = $exe; version = [string]$version })
            }
        }
        $found
    })

    $out.processes = ConvertTo-JsonArray (Invoke-Guarded 'node.processes' {
        $found = @()
        foreach ($entry in (Get-ProcessMap).GetEnumerator()) {
            if ([string]$entry.Value.name -notmatch '^(?i)node\.exe$') { continue }
            $ports = @(@($TcpListeners | Where-Object { [int]$_.pid -eq [int]$entry.Key } |
                ForEach-Object { [int]$_.port }) | Sort-Object -Unique)
            $found += , ([ordered]@{ pid = [int]$entry.Key; exePath = [string]$entry.Value.path
                commandLine = Protect-SensitiveText ([string]$entry.Value.commandLine); listeningPorts = ConvertTo-JsonArray $ports })
        }
        $found
    })

    $out.services = ConvertTo-JsonArray (Invoke-Guarded 'node.services' { Get-NodeServiceList })
    $pm2 = Invoke-Guarded 'node.pm2' { Get-Pm2Info }
    if ($null -ne $pm2) { $out.pm2 = $pm2 }
    return $out
}

# ---- from scripts/collect/60-system.ps1 -----------------------------------------------
function Get-SystemInventory {
    <#
    .SYNOPSIS
    Disk space, tar, OpenSSH, and WinRM — the host facts a deployment depends on.

    .DESCRIPTION
    tar.exe is checked because the payload is unpacked with it rather than Expand-Archive, and
    it ships only with Windows 10 1803 / Server 2019 and later. The OpenSSH default shell is
    checked because a server whose default shell is PowerShell breaks the assumption that a
    remote command arrives at cmd.exe, which changes how every argument must be quoted.

    TAGS: system, disk, tar, openssh, winrm, preflight
    #>
    param($TcpListeners)

    $out = [ordered]@{ disks = @(); tar = [ordered]@{ present = $false; path = $null }
        openssh = [ordered]@{ sshdState = $null; defaultShell = $null }
        winrm = [ordered]@{ listening = $false; httpsListener = $false } }

    $out.disks = ConvertTo-JsonArray (Invoke-Guarded 'system.disks' {
        @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | ForEach-Object {
            [ordered]@{ drive = [string]$_.DeviceID; freeBytes = [int64]$_.FreeSpace; totalBytes = [int64]$_.Size } })
    })

    $null = Invoke-Guarded 'system.tar' {
        $command = @(Get-Command -Name 'tar' -CommandType Application -ErrorAction SilentlyContinue)[0]
        if (-not $command) { return }
        $out.tar.present = $true
        $out.tar.path = [string]$command.Source
    }

    $null = Invoke-Guarded 'system.openssh' {
        $sshd = @(Get-ServiceList | Where-Object { $_.Name -match '^(?i)sshd$' })[0]
        if ($sshd) { $out.openssh.sshdState = [string]$sshd.State }
        $values = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\OpenSSH' -ErrorAction SilentlyContinue
        if ($values) { $out.openssh.defaultShell = [string]$values.DefaultShell }
    }

    $null = Invoke-Guarded 'system.winrm' {
        $transports = @()
        try {
            foreach ($listener in @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop)) {
                $transports += @(Get-ChildItem -LiteralPath $listener.PSPath -ErrorAction SilentlyContinue |
                    Where-Object { [string]$_.Name -eq 'Transport' } | ForEach-Object { [string]$_.Value })
            }
        }
        catch { $transports = @() }
        if ($transports.Count -gt 0) {
            $out.winrm.listening = $true
            $out.winrm.httpsListener = @($transports | Where-Object { $_ -match '(?i)https' }).Count -gt 0
            return
        }
        # The WSMan provider needs the WinRM service reachable; fall back to the socket table.
        $ports = @($TcpListeners | ForEach-Object { [int]$_.port })
        $out.winrm.listening = ($ports -contains 5985) -or ($ports -contains 5986)
        $out.winrm.httpsListener = ($ports -contains 5986)
    }
    return $out
}

# ---- from scripts/collect/90-main.ps1 -------------------------------------------------
function Write-InventoryJson {
    <#
    .SYNOPSIS
    Serialize the envelope and emit it as the script's only stdout output.

    .DESCRIPTION
    Console.Out is used rather than Write-Output because the PowerShell formatter sits between
    the pipeline and the console and is free to wrap, truncate, or decorate what passes through
    it. A JSON document that arrives with a line break inserted at column 120 is not JSON any
    more, and the failure would appear only on hosts with a narrow console.

    Depth 8 is the shallowest value that still reaches a site's httpPlatform block, which is
    the deepest nesting the contract defines.

    TAGS: json, serialization, stdout, transport, encoding
    #>
    param([Parameter(Mandatory)] $Root)

    $json = ConvertTo-Json -InputObject $Root -Depth 8 -Compress
    if ($Pretty) { $json = ConvertTo-Json -InputObject $Root -Depth 8 }
    if ($OutFile) {
        try {
            $target = $OutFile
            if (-not [System.IO.Path]::IsPathRooted($target)) { $target = Join-Path (Get-Location).ProviderPath $target }
            $folder = [System.IO.Path]::GetDirectoryName($target)
            # The folder is never created: that would be a write to server state nobody asked for.
            if ($folder -and -not (Test-Path -LiteralPath $folder)) { throw "Output folder does not exist: $folder" }
            # UTF-8 without a byte-order mark, because a BOM is not valid JSON to a strict parser.
            [System.IO.File]::WriteAllText($target, $json, [System.Text.UTF8Encoding]::new($false))
        }
        catch { Write-InventoryError -Section 'output' -Message $_.Exception.Message }
    }
    [Console]::Out.WriteLine($json)
}


# ----------------------------------------------------------------------------------------------
# Main flow. Order matters in one place only: HTTP.sys certificate bindings are collected before
# IIS, so each HTTPS binding can be resolved to the thumbprint HTTP.sys would actually serve.
# ----------------------------------------------------------------------------------------------

$collectedAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')

if (-not (Test-IsElevated)) {
    Write-InventoryError -Section 'elevation' -Message ('Administrator rights are required. Without ' +
        'them applicationHost.config, the HTTP.sys tables, and the machine certificate store are ' +
        'unreadable, and a partial snapshot would be indistinguishable from an empty server. No ' +
        'inventory was collected.')
    Write-InventoryJson -Root ([ordered]@{ schemaVersion = $script:SchemaVersion; collectedAt = $collectedAt
        collector = Get-CollectorInfo -Elevated $false
        errors = ConvertTo-JsonArray $script:CollectionErrors })
    exit 2
}

Write-InventoryProgress 'Collecting HTTP.sys certificate bindings and machine certificates.'
$ssl = Get-SslInventory
$sslMap = @{}
foreach ($binding in @($ssl.httpSysBindings)) {
    if (-not $binding.certHash -or -not $binding.value) { continue }
    $sslMap["$($binding.kind)|$(([string]$binding.value).ToLowerInvariant())"] = [string]$binding.certHash
}

Write-InventoryProgress 'Collecting IIS configuration, then ports from all four sources.'
$iis = Get-IisInventory -SslMap $sslMap
$tcpListeners = @(Invoke-Guarded 'ports.tcpListeners' { Get-TcpListenerTable })
$ports = Get-PortInventory -Iis $iis -TcpListeners $tcpListeners

Write-InventoryProgress 'Collecting Node.js runtimes and system facts.'
$node = Get-NodeInventory -TcpListeners $tcpListeners
$system = Get-SystemInventory -TcpListeners $tcpListeners

# errors[] is assembled last so it carries every failure recorded by every section above.
Write-InventoryJson -Root ([ordered]@{ schemaVersion = $script:SchemaVersion; collectedAt = $collectedAt
    collector = Get-CollectorInfo -Elevated $true
    errors = ConvertTo-JsonArray $script:CollectionErrors
    iis = $iis; ssl = $ssl; ports = $ports; node = $node; system = $system })

exit 0

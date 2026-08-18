<#
Shared plumbing every collector uses: error recording, JSON coercion, guarded invocation, and
thin wrappers over appcmd and native commands.

`Invoke-Guarded` is the reason one failing section cannot abort the run, and `ConvertTo-JsonArray`
is the reason a single-element result still serializes as a JSON array rather than collapsing to
a scalar - the two failure modes that would otherwise break the Python parser silently.

TAGS: inventory, collector, error-handling, json, appcmd, wow64, helpers
LINKS:
- scripts/collect/00-prologue.ps1 - defines the script-scoped state these functions append to
- src/quayside/core/inventory/parser.py - the consumer that depends on arrays staying arrays
- docs/inventory-schema.md - the errors[] contract Write-InventoryError fills
#>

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



<#
Serialization and the main flow: the elevation gate, collector call order, and the single JSON
document written to stdout.

This part must come last in the bundle. The elevation gate runs before any collector, so a
non-elevated run emits a refusal envelope and exits 2 rather than an empty inventory that would
read as "this server has nothing on it".

TAGS: inventory, collector, json, elevation, stdout, entry-point
LINKS:
- scripts/collect/00-prologue.ps1 - the parameters and state this flow consumes
- docs/inventory-schema.md - the envelope shape, including the elevation refusal form
- src/quayside/core/inventory/parser.py - hard-fails on collector.elevated = false
#>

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

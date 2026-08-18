<#
TLS inventory: HTTP.sys certificate bindings and the machine certificate store.

Collected before IIS so that each HTTPS site binding can be resolved to the thumbprint HTTP.sys
would actually serve. `netsh http show sslcert` is authoritative here; the IIS binding alone does
not tell you what is really presented on the wire.

TAGS: inventory, collector, ssl, certificate, http-sys, sni
LINKS:
- scripts/collect/30-iis.ps1 - consumes the map this builds to annotate site bindings
- src/quayside/core/models/inventory.py - the Certificate and SslBinding shapes this fills
- docs/safety-model.md - the sni-only check, which depends on these values being accurate
#>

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



<#
IIS inventory: sites, bindings, applications, virtual directories, application pools, global
modules, and the per-site web.config classification.

Stopped sites are collected deliberately. A stopped site holds no listener but reclaims its bound
port the moment it starts, so omitting it would report a free port that is not free.

TAGS: inventory, collector, iis, sites, app-pool, hosting-pattern, web-config
LINKS:
- scripts/collect/20-ssl.ps1 - supplies the thumbprint map used to annotate HTTPS bindings
- src/quayside/core/inventory/classify.py - the parser-side counterpart of hostingPattern
- docs/inventory-schema.md - the iis section of the contract
#>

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



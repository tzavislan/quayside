<#
Port ownership from all four independent sources: IIS bindings, HTTP.sys URL groups, URL ACL
reservations, and live TCP listeners.

No single source is sufficient. HTTP.sys ports appear as PID 4 and cannot be attributed from
netstat, stopped sites hold bindings without listeners, and URL ACL entries survive the software
that created them. The sources stay distinct in the output so a stale reservation can be told
apart from a live conflict.

TAGS: inventory, collector, port-conflict, http-sys, url-acl, tcp-listener
LINKS:
- src/quayside/core/inventory/ports.py - builds the union registry from these four lists
- docs/safety-model.md - the port-conflict-union check and why each source is load-bearing
- docs/inventory-schema.md - the ports section of the contract
#>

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



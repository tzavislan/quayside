<#
Node.js inventory: interpreters on PATH, MSI installs, nvm-managed versions, tool-owned installs,
running processes with their command lines, and service wrappers.

Read purely to inform and to warn. The deploy tool never mutates an existing Node installation,
because changing the global interpreter would silently re-point every other service on the box.

TAGS: inventory, collector, node, nvm, services, processes
LINKS:
- docs/hosting-httpplatform.md - why deployments pin an absolute interpreter path instead
- src/quayside/core/models/inventory.py - the NodeProcess, NodeService and NodeRuntimeInfo shapes
- docs/inventory-schema.md - the node section of the contract
#>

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



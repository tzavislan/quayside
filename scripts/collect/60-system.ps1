<#
Host facts the planner needs: disk headroom, whether tar.exe is present, and the state of the
OpenSSH and WinRM listeners.

tar.exe matters more than it looks: remote extraction uses it rather than Expand-Archive, so its
absence turns into a failed deploy at the last step unless it is caught during preflight.

TAGS: inventory, collector, disk-space, tar, openssh, winrm
LINKS:
- docs/safety-model.md - the tar-present and disk-space preflight checks fed by this section
- docs/server-prep.md - the operator runbook for the listeners reported here
- docs/inventory-schema.md - the system section of the contract
#>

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



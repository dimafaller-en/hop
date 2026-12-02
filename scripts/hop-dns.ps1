# DNS-подмена Hop: ИИ-домены -> DNS Hop (127.0.0.2), остальное -> DNS Hop (DoH) с запасным Яндексом.
#   hop-dns.ps1 on      — включить (правила NRPT + DNS у Wi-Fi/Ethernet), копия старых настроек в config\dns-backup.json
#   hop-dns.ps1 off     — вернуть как было
#   hop-dns.ps1 status  — показать
param([ValidateSet('on','off','status')][string]$Mode = 'status', [switch]$Elevated)

$Comment = 'HOP_DNS'
$HopDns  = '127.0.0.2'
$Spare   = '77.88.8.8'

function Test-DirWritable([string]$Dir) {
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) {
        return $false
    }
    $probe = Join-Path $Dir (".hop-write-probe-{0}.tmp" -f $PID)
    try {
        [IO.File]::WriteAllText($probe, '')
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        return $true
    } catch {
        return $false
    }
}

function Resolve-HopConfigDir {
    $root = Split-Path -Parent $PSScriptRoot
    $portableCfg = Join-Path $root 'config'
    $localCfg = Join-Path $env:LOCALAPPDATA 'Hop\config'

    foreach ($dir in @($portableCfg, $localCfg)) {
        if ((Test-Path -LiteralPath (Join-Path $dir 'settings.json') -PathType Leaf) -or
            (Test-Path -LiteralPath (Join-Path $dir 'servers.json') -PathType Leaf) -or
            (Test-Path -LiteralPath (Join-Path $dir 'dns-backup.json') -PathType Leaf)) {
            return $dir
        }
    }

    if (Test-DirWritable $root) {
        return $portableCfg
    }
    return $localCfg
}

$ConfigDir = Resolve-HopConfigDir
$SettingsPath = Join-Path $ConfigDir 'settings.json'
$Backup = Join-Path $ConfigDir 'dns-backup.json'

$BaseDomains = @(
    'anthropic.com','claude.ai','claude.com','claudeusercontent.com','clau.de','claude.site',
    'openai.com','chatgpt.com','oaistatic.com','oaiusercontent.com',
    'antigravity.google','antigravity.google.com'
)

function Get-NrptDomains {
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($d in $BaseDomains) {
        if ($seen.Add($d)) { $list.Add($d) }
    }
    if (Test-Path -LiteralPath $SettingsPath -PathType Leaf) {
        try {
            $cfg = Get-Content -LiteralPath $SettingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($cfg.custom_domains) {
                foreach ($raw in $cfg.custom_domains) {
                    $d = ([string]$raw).Trim().ToLowerInvariant()
                    $d = $d -replace '^\*\.', ''
                    $d = $d.Trim('.')
                    if ($d -and $d.Contains('.') -and $seen.Add($d)) {
                        $list.Add($d)
                    }
                }
            }
        } catch {
            Write-Warning "Не удалось прочитать custom_domains из ${SettingsPath}: $_"
        }
    }
    return $list
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Mode -ne 'status' -and -not $admin) {
    if ($Elevated) { Write-Host 'Не получилось получить права администратора.' -ForegroundColor Red; return }
    Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File',"`"$PSCommandPath`"",$Mode,'-Elevated'
    return
}

function Adapters { Get-NetAdapter -Physical | Where-Object Status -eq 'Up' }

function Show {
    Write-Host "`nПапка настроек: $ConfigDir" -ForegroundColor DarkGray
    Write-Host "Правила NRPT Hop:" -ForegroundColor Cyan
    $r = Get-DnsClientNrptRule | Where-Object Comment -eq $Comment
    if ($r) { $r | ForEach-Object { '  {0} -> {1}' -f ($_.Namespace -join ','), ($_.NameServers -join ',') } } else { '  нет' }
    Write-Host "DNS адаптеров:" -ForegroundColor Cyan
    Adapters | ForEach-Object { '  {0}: {1}' -f $_.Name, ((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses -join ', ') }
    $t = Resolve-DnsName claude.ai -Type A -QuickTimeout -ErrorAction SilentlyContinue | Where-Object IPAddress | Select-Object -First 1
    Write-Host ("claude.ai сейчас -> {0}" -f $(if ($t) { $t.IPAddress } else { 'не находится' })) -ForegroundColor Cyan
}

switch ($Mode) {
  'on' {
    $test = Resolve-DnsName claude.ai -Server $HopDns -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
    if (-not $test) {
        Write-Host "DNS Hop ($HopDns) не отвечает — запустите Hop с настроенным сервером. Ничего не менял." -ForegroundColor Red
        break
    }
    if (-not (Test-Path -LiteralPath $ConfigDir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $ConfigDir -ErrorAction Stop | Out-Null
    }
    $existing = @()
    if (Test-Path -LiteralPath $Backup) {
        $raw = Get-Content -LiteralPath $Backup -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
        $existing = if ($raw -is [System.Array]) { @($raw) } elseif ($null -ne $raw) { @($raw) } else { @() }
    }
    $backedGuids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $existing) {
        if ($item.InterfaceGuid) { [void]$backedGuids.Add([string]$item.InterfaceGuid) }
    }
    $active = @(Adapters)
    $added = @()
    foreach ($ad in $active) {
        $guid = [string]$ad.InterfaceGuid
        if ($guid -and $backedGuids.Contains($guid)) { continue }
        $a = Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction Stop
        $dhcp = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer
        $added += [pscustomobject]@{
            InterfaceGuid  = $guid
            InterfaceIndex = [int]$ad.ifIndex
            Name           = $ad.Name
            Servers        = @($a.ServerAddresses)
            Static         = [bool]$dhcp
        }
    }
    if (-not (Test-Path -LiteralPath $Backup) -or $added.Count -gt 0) {
        $combined = @($existing + $added)
        ConvertTo-Json -InputObject $combined -Depth 3 | Set-Content -LiteralPath $Backup -Encoding UTF8 -ErrorAction Stop
        Write-Host "Настройки адаптеров сохранены: $Backup"
    }
    Get-DnsClientNrptRule | Where-Object Comment -eq $Comment | Remove-DnsClientNrptRule -Force
    $domains = Get-NrptDomains
    $ns = @($domains | ForEach-Object { $_; ".$_" } | Select-Object -Unique)
    Add-DnsClientNrptRule -Namespace $ns -NameServers $HopDns -Comment $Comment
    foreach ($ad in $active) {
        Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses $HopDns,$Spare -ErrorAction Stop
    }
    Clear-DnsClientCache
    Write-Host 'Включено.' -ForegroundColor Green
    Show
  }
  'off' {
    Get-DnsClientNrptRule | Where-Object Comment -eq $Comment | Remove-DnsClientNrptRule -Force
    if (Test-Path -LiteralPath $Backup) {
        $raw = Get-Content -LiteralPath $Backup -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
        $entries = if ($raw -is [System.Array]) { @($raw) } elseif ($null -ne $raw) { @($raw) } else { @() }
        $allAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
        $restoreOk = $true
        foreach ($a in $entries) {
            $target = $null
            if ($a.InterfaceGuid) {
                $target = $allAdapters | Where-Object { $_.InterfaceGuid -eq $a.InterfaceGuid } | Select-Object -First 1
            }
            if (-not $target -and $null -ne $a.InterfaceIndex) {
                $target = $allAdapters | Where-Object { $_.ifIndex -eq [int]$a.InterfaceIndex } | Select-Object -First 1
            }
            if (-not $target -and $null -ne $a.Index) {
                $target = $allAdapters | Where-Object { $_.ifIndex -eq [int]$a.Index } | Select-Object -First 1
            }
            if (-not $target) {
                Write-Warning "Адаптер $($a.Name) не найден — пропускаю."
                $restoreOk = $false
                continue
            }
            try {
                if ($a.Static -and $a.Servers -and @($a.Servers).Count -gt 0) {
                    Set-DnsClientServerAddress -InterfaceIndex $target.ifIndex -ServerAddresses @($a.Servers) -ErrorAction Stop
                } else {
                    Set-DnsClientServerAddress -InterfaceIndex $target.ifIndex -ResetServerAddresses -ErrorAction Stop
                }
            } catch {
                Write-Warning "Не удалось восстановить DNS для $($target.Name): $_"
                $restoreOk = $false
            }
        }
        if ($restoreOk) {
            Remove-Item -LiteralPath $Backup -Force
            Write-Host 'Выключено, DNS как было.' -ForegroundColor Green
        } else {
            Write-Warning "Бэкап $Backup сохранён, так как не все адаптеры удалось восстановить."
        }
    } else {
        Write-Host 'Правила NRPT удалены. Резервная копия DNS не найдена — настройки адаптеров не изменялись.' -ForegroundColor Yellow
    }
    Clear-DnsClientCache
    Show
  }
  'status' { Show }
}

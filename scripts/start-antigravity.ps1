param(
    [switch]$Cli,
    [int]$Port = 0,
    [string[]]$ClientArgs = @()
)

$ErrorActionPreference = 'Stop'

if ($Port -le 0) {
    $Port = 1414
    $root = Split-Path -Parent $PSScriptRoot
    $candidates = @(
        (Join-Path $root 'config\settings.json'),
        (Join-Path $env:LOCALAPPDATA 'Hop\config\settings.json')
    )
    foreach ($cfgPath in $candidates) {
        if (Test-Path -LiteralPath $cfgPath -PathType Leaf) {
            try {
                $cfg = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
                if ($cfg.antigravity_port -and [int]$cfg.antigravity_port -ge 1024) {
                    $Port = [int]$cfg.antigravity_port
                    break
                }
            } catch {
            }
        }
    }
}

$proxy = "http://127.0.0.1:$Port"
$connection = [System.Net.Sockets.TcpClient]::new()
try {
    $connection.Connect('127.0.0.1', $Port)
} catch {
    throw "Порт $Port не отвечает. Запустите Hop и добавьте сервер в «Настройки…»."
} finally {
    $connection.Dispose()
}

$clientEnvironment = @{
    HTTP_PROXY  = $proxy
    HTTPS_PROXY = $proxy
    NO_PROXY    = 'localhost,127.0.0.1,::1'
}
$exitCode = 0
$previousEnvironment = @{}
try {
    foreach ($name in $clientEnvironment.Keys) {
        $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name, $clientEnvironment[$name])
    }
    if ($Cli) {
        & agy.exe @ClientArgs
        $exitCode = if ($null -ne $LASTEXITCODE) { $LASTEXITCODE } else { 0 }
    } else {
        $findExe = {
            param([string]$defaultRel, [string]$cmdName, [string]$exeName)
            $p = Join-Path $env:LOCALAPPDATA $defaultRel
            if (Test-Path -LiteralPath $p -PathType Leaf -ErrorAction SilentlyContinue) { return $p }
            $launcher = Get-Command $cmdName -ErrorAction SilentlyContinue
            if ($launcher) {
                $cand = Join-Path (Split-Path (Split-Path $launcher.Source)) $exeName
                if (Test-Path -LiteralPath $cand -PathType Leaf -ErrorAction SilentlyContinue) { return $cand }
            }
            return $null
        }
        $idePath = & $findExe 'Programs\antigravity\Antigravity.exe' 'antigravity.cmd' 'Antigravity.exe'
        if (!$idePath) {
            $idePath = & $findExe 'Programs\Antigravity IDE\Antigravity IDE.exe' 'antigravity-ide.cmd' 'Antigravity IDE.exe'
        }
        if (!$idePath) { throw 'Не найден Google Antigravity. Установите его и повторите запуск.' }
        & $idePath "--proxy-server=$proxy" @ClientArgs
    }
} finally {
    foreach ($name in $previousEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name])
    }
}
if ($Cli -and $exitCode -ne 0) {
    exit $exitCode
}

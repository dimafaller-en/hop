param(
    [switch]$SkipBuild,
    [string]$OutZip = 'dist\Hop-Windows-x64.zip'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (-not $SkipBuild) {
        Push-Location (Join-Path $root 'app')
        try {
            cargo build --release
            if ($LASTEXITCODE -ne 0) { throw 'Сборка cargo build --release завершилась с ошибкой.' }
        } finally {
            Pop-Location
        }
        Copy-Item (Join-Path $root 'app\target\release\Hop.exe') (Join-Path $root 'Hop.exe') -Force
    }

    if (-not (Test-Path (Join-Path $root 'Hop.exe'))) {
        throw 'Не найден Hop.exe. Запустите скрипт без -SkipBuild.'
    }
    if (-not (Test-Path (Join-Path $root 'bin\sing-box.exe'))) {
        throw 'Не найден bin\sing-box.exe.'
    }

    $stageRoot = Join-Path $root ("dist\_stage-$PID-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $stage = Join-Path $stageRoot 'Hop'
    $zipPath = if ([System.IO.Path]::IsPathRooted($OutZip)) { $OutZip } else { Join-Path $root $OutZip }
    $zipDir = Split-Path -Parent $zipPath
    $zipTmp = "$zipPath.$PID.tmp.zip"

    try {
        New-Item -ItemType Directory -Force -Path (Join-Path $stage 'bin'), (Join-Path $stage 'scripts'), $zipDir | Out-Null

        Copy-Item (Join-Path $root 'Hop.exe') $stage -Force
        Copy-Item (Join-Path $root 'README.md') $stage -Force
        Copy-Item (Join-Path $root 'SERVER-SETUP.md') $stage -Force
        Copy-Item (Join-Path $root 'bin\sing-box.exe') (Join-Path $stage 'bin') -Force
        if (Test-Path (Join-Path $root 'bin\libcronet.dll')) {
            Copy-Item (Join-Path $root 'bin\libcronet.dll') (Join-Path $stage 'bin') -Force
        }
        if (Test-Path (Join-Path $root 'bin\LICENSE')) {
            Copy-Item (Join-Path $root 'bin\LICENSE') (Join-Path $stage 'bin') -Force
        }
        Copy-Item (Join-Path $root 'scripts\start-antigravity.ps1') (Join-Path $stage 'scripts') -Force
        Copy-Item (Join-Path $root 'scripts\AntigravityLauncher.cs') (Join-Path $stage 'scripts') -Force
        Copy-Item (Join-Path $root 'scripts\install-antigravity-launcher.ps1') (Join-Path $stage 'scripts') -Force
        Copy-Item (Join-Path $root 'scripts\setup-vps.sh') (Join-Path $stage 'scripts') -Force
        Copy-Item (Join-Path $root 'scripts\hop-unix.sh') (Join-Path $stage 'scripts') -Force

        if (Test-Path $zipTmp) { Remove-Item $zipTmp -Force }
        Compress-Archive -Path $stage -DestinationPath $zipTmp -CompressionLevel Optimal
        Move-Item -LiteralPath $zipTmp -Destination $zipPath -Force
    } finally {
        if (Test-Path $stageRoot) { Remove-Item $stageRoot -Recurse -Force -ErrorAction SilentlyContinue }
        if (Test-Path $zipTmp) { Remove-Item $zipTmp -Force -ErrorAction SilentlyContinue }
    }

    $sizeMb = [math]::Round((Get-Item $zipPath).Length / 1MB, 1)
    Write-Output "Готово: $zipPath ($sizeMb МБ)"
} finally {
    Pop-Location
}

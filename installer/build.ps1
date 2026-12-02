# Собирает установщик Hop: installer/out/Hop-Setup-x64.exe
#   pwsh installer/build.ps1
# Ключи:
#   -Version 1.0.0 — номер версии (по умолчанию из app/Cargo.toml);
#   -HopExe <путь> — путь к готовому Hop.exe (по умолчанию ..\Hop.exe или ..\app\target\release\Hop.exe);
#   -Quality 5 — степень сжатия Brotli (1..11, по умолчанию 5);
#   -OutDir out — папка для выходных файлов (по умолчанию installer/out).
param(
    [string]$Version,
    [string]$HopExe,
    [int]$Quality = 5,
    [string]$OutDir = 'out'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

if (-not $Version) {
    $cargoToml = Join-Path $repo 'app/Cargo.toml'
    if (-not (Test-Path $cargoToml)) { throw "Не найден $cargoToml" }
    $verLine = Get-Content $cargoToml | Where-Object { $_ -match '^\s*version\s*=\s*"([^"]+)"' } | Select-Object -First 1
    if (-not $verLine) { throw "Не удалось прочитать version из $cargoToml" }
    $null = $verLine -match '^\s*version\s*=\s*"([^"]+)"'
    $Version = $Matches[1]
}

if (-not $HopExe) {
    $candidates = @(
        (Join-Path $repo 'Hop.exe'),
        (Join-Path $repo 'app/target/release/Hop.exe')
    )
    $HopExe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $HopExe) {
        throw "Не найден Hop.exe (проверены $($candidates -join ', ')). Соберите app или укажите -HopExe."
    }
}
elseif (-not (Test-Path $HopExe)) {
    throw "Не найден Hop.exe по пути $HopExe"
}

$singBoxExe = Join-Path $repo 'bin/sing-box.exe'
if (-not (Test-Path $singBoxExe)) {
    throw "Не найден $singBoxExe"
}

$out = if ([IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $PSScriptRoot $OutDir }
$app = Join-Path $out 'app'
$stub = Join-Path $out 'stub'
$setup = Join-Path $out 'Hop-Setup-x64.exe'

if (Test-Path $app) { Remove-Item $app -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $app 'bin'), (Join-Path $app 'scripts') | Out-Null

Copy-Item $HopExe (Join-Path $app 'Hop.exe') -Force
Copy-Item $singBoxExe (Join-Path $app 'bin/sing-box.exe') -Force

$binLicense = Join-Path $repo 'bin/LICENSE'
if (Test-Path $binLicense) {
    Copy-Item $binLicense (Join-Path $app 'bin/LICENSE') -Force
}

$libCronet = Join-Path $repo 'bin/libcronet.dll'
if (Test-Path $libCronet) {
    Copy-Item $libCronet (Join-Path $app 'bin/libcronet.dll') -Force
}

$scriptsDir = Join-Path $repo 'scripts'
foreach ($pattern in '*.ps1', '*.cs', '*.sh') {
    Get-ChildItem -Path $scriptsDir -Filter $pattern -File | Copy-Item -Destination (Join-Path $app 'scripts') -Force
}

Copy-Item (Join-Path $repo 'README.md') (Join-Path $app 'README.md') -Force
Copy-Item (Join-Path $repo 'SERVER-SETUP.md') (Join-Path $app 'SERVER-SETUP.md') -Force

if (Test-Path $stub) { Remove-Item $stub -Recurse -Force }
dotnet publish (Join-Path $PSScriptRoot 'HopSetup/HopSetup.csproj') -c Release -r win-x64 -p:Version=$Version -o $stub -v q -nologo
if ($LASTEXITCODE) { throw 'Установщик не собрался' }

& (Join-Path $stub 'HopSetup.exe') --pack $app $setup $Version $Quality | Out-Null
if ($LASTEXITCODE) { throw 'Упаковка не удалась' }

$size = (Get-Item $setup).Length / 1MB
"Готово: $setup, версия $Version, {0:0.0} МБ" -f $size

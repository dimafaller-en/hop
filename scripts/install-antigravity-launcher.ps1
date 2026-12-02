$ErrorActionPreference = 'Stop'

$roots = @(
    (Join-Path $env:LOCALAPPDATA 'Programs'),
    $env:ProgramFiles,
    ${env:ProgramFiles(x86)}
) | Where-Object { $_ }
$candidates = foreach ($r in $roots) {
    Join-Path $r 'antigravity\Antigravity.exe'
    Join-Path $r 'Antigravity IDE\Antigravity IDE.exe'
}
$antigravity = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (!$antigravity) {
    throw "Antigravity.exe not found"
}

$installDirectory = Join-Path $env:LOCALAPPDATA 'Hop\Antigravity'
$launcher = Join-Path $installDirectory 'Antigravity via Hop.exe'
$allLinks = @(
    @{ Name = 'Taskbar'; Path = Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\Antigravity.lnk' },
    @{ Name = 'StartMenu'; Path = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Antigravity.lnk' }
)
$links = @($allLinks | Where-Object { Test-Path -LiteralPath $_.Path -PathType Leaf })
if ($links.Count -eq 0) {
    throw "No Antigravity shortcuts found in Start Menu or Taskbar."
}

$wsh = New-Object -ComObject WScript.Shell
$shell = New-Object -ComObject Shell.Application

function Get-ShortcutAppId([string] $path) {
    $directory = [IO.Path]::GetDirectoryName($path)
    $name = [IO.Path]::GetFileName($path)
    $shell.Namespace($directory).ParseName($name).ExtendedProperty('System.AppUserModel.ID')
}

foreach ($link in $links) {
    $shortcut = $wsh.CreateShortcut($link.Path)
    if ($shortcut.TargetPath -notin @($antigravity, $launcher)) {
        throw "Unexpected shortcut target: $($link.Path)"
    }
    $link.AppId = Get-ShortcutAppId $link.Path
    $link.NeedsUpdate = $shortcut.TargetPath -ine $launcher -or $shortcut.Arguments -ne ''
}

if (!('HopAntigravityShell' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;

public static class HopAntigravityShell
{
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern void SHChangeNotify(int eventId, uint flags, string path, System.IntPtr unused);

    public static void NotifyUpdatedShortcut(string path)
    {
        // SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSHNOWAIT
        SHChangeNotify(0x2000, 0x2005, path, System.IntPtr.Zero);
    }
}
'@
}

$framework = if ([Environment]::Is64BitOperatingSystem) { 'Framework64' } else { 'Framework' }
$compiler = Join-Path $env:WINDIR "Microsoft.NET\$framework\v4.0.30319\csc.exe"
$source = Join-Path $PSScriptRoot 'AntigravityLauncher.cs'
$buildId = [Guid]::NewGuid().ToString('N')
$buildOutput = Join-Path $installDirectory "launcher-$buildId.exe"
$backupRoot = Join-Path $installDirectory "backup\$(Get-Date -Format yyyyMMdd-HHmmss)-$($buildId.Substring(0, 8))"
$updatedLinks = [Collections.Generic.List[hashtable]]::new()
$stagedPaths = [Collections.Generic.List[string]]::new()

try {
    New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null
    & $compiler '/nologo' '/target:winexe' '/optimize+' '/codepage:65001' '/reference:System.Windows.Forms.dll' "/out:$buildOutput" $source
    if ($LASTEXITCODE -ne 0) { throw 'Windows launcher compilation failed.' }

    foreach ($link in $links) {
        if (!$link.NeedsUpdate) { continue }

        $backupDirectory = Join-Path $backupRoot $link.Name
        New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null
        $link.Backup = Join-Path $backupDirectory 'Antigravity.lnk'
        Copy-Item -LiteralPath $link.Path -Destination $link.Backup

        $directory = [IO.Path]::GetDirectoryName($link.Path)
        $link.Staged = Join-Path $directory "Antigravity.$buildId.lnk"
        $stagedPaths.Add($link.Staged)
        Copy-Item -LiteralPath $link.Backup -Destination $link.Staged
        $shortcut = $wsh.CreateShortcut($link.Staged)
        if ($shortcut.IconLocation -in @('', ',0')) {
            $shortcut.IconLocation = "$antigravity,0"
        }
        $shortcut.TargetPath = $launcher
        $shortcut.Arguments = ''
        $shortcut.Save()

        if ((Get-ShortcutAppId $link.Staged) -cne $link.AppId) {
            throw "Shortcut AppUserModelID changed: $($link.Path)"
        }
    }

    if (Test-Path -LiteralPath $launcher -PathType Leaf) {
        [IO.File]::Replace($buildOutput, $launcher, [NullString]::Value)
    } else {
        [IO.File]::Move($buildOutput, $launcher)
    }

    foreach ($link in $links) {
        if (!$link.NeedsUpdate) { continue }

        [IO.File]::Replace($link.Staged, $link.Path, [NullString]::Value)
        $updatedLinks.Add($link)
        $installed = $wsh.CreateShortcut($link.Path)
        if ($installed.TargetPath -ine $launcher -or (Get-ShortcutAppId $link.Path) -cne $link.AppId) {
            throw "Installed shortcut could not be verified: $($link.Path)"
        }

        [HopAntigravityShell]::NotifyUpdatedShortcut($link.Path)
    }
} catch {
    foreach ($link in $updatedLinks) {
        Copy-Item -LiteralPath $link.Backup -Destination $link.Staged
        [IO.File]::Replace($link.Staged, $link.Path, [NullString]::Value)
        [HopAntigravityShell]::NotifyUpdatedShortcut($link.Path)
    }
    throw
} finally {
    foreach ($staged in $stagedPaths) {
        if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged }
    }
    if (Test-Path -LiteralPath $buildOutput) { Remove-Item -LiteralPath $buildOutput }
}

$links | ForEach-Object {
    [pscustomobject]@{ Shortcut = $_.Path; AppId = $_.AppId; Launcher = $launcher; Backup = $_.Backup }
}

namespace HopSetup;

/// <summary>
/// Все места на компьютере, которых касается установщик.
/// С ключом --test-root всё лежит внутри указанной папки, а в реестре используются проверочные имена:
/// настоящие данные, настоящая программа и настоящие ярлыки при проверке не затрагиваются.
/// </summary>
internal sealed class Paths
{
    public string? TestRoot { get; }
    public bool IsTest => TestRoot != null;
    public string LocalData { get; }
    public string ProgramsDir { get; }
    public string InstallDir { get; }
    public string Shortcut { get; }
    public string TempDir { get; }
    public string RegistryKeyName { get; }
    public string DisplayName { get; }

    public string AppExe => Path.Combine(InstallDir, "Hop.exe");
    public string SingBoxExe => Path.Combine(InstallDir, "bin", "sing-box.exe");
    public string AppIcon => AppExe + ",0";
    public string UninstallExe => Path.Combine(InstallDir, "Uninstall Hop.exe");
    public const string UninstallRoot = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    public const string RunRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string RunValueName = "Hop";
    public string RegistryPath => UninstallRoot + "\\" + RegistryKeyName;

    /// <summary>Резервная папка данных в %LOCALAPPDATA%\Hop (основные config/ и logs/ лежат в InstallDir).</summary>
    public string[] DataDirs => [Path.Combine(LocalData, "Hop")];

    public Paths(string? testRoot)
    {
        TestRoot = testRoot;
        if (testRoot != null)
        {
            LocalData = Path.Combine(testRoot, "AppData", "Local");
            Shortcut = Path.Combine(testRoot, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Hop.lnk");
            TempDir = Path.Combine(testRoot, "Temp");
            RegistryKeyName = "HopSetupTest";
            DisplayName = "Hop (проверка установщика)";
        }
        else
        {
            LocalData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            Shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Hop.lnk");
            TempDir = Path.GetTempPath();
            RegistryKeyName = "Hop";
            DisplayName = "Hop";
        }
        ProgramsDir = Path.Combine(LocalData, "Programs");
        InstallDir = Path.Combine(ProgramsDir, "Hop");
    }

    public static bool IsInside(string path, string dir) =>
        Path.GetFullPath(path).StartsWith(Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir)) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
}

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using Microsoft.Win32;

namespace HopSetup;

/// <summary>Понятная человеку причина сбоя. Текст показывается на экране ошибки.</summary>
internal sealed class SetupError(string message, bool canRetry = true) : Exception(message)
{
    public bool CanRetry { get; } = canRetry;
}

/// <summary>Что сейчас делает установщик: сообщает ход на экран.</summary>
internal interface IProgressSink
{
    void Report(double percent);
    void Step(string text);
    void NoWayBack();
}

/// <summary>
/// Установка, обновление и удаление Hop.
/// При обновлении папки config/ и logs/ внутри InstallDir сохраняются в новой установке.
/// Новая версия сначала распаковывается рядом и только потом подменяет старую: пока можно нажать «Вернуть», старая версия не тронута.
/// </summary>
internal sealed class Engine(Paths paths, Payload? payload, long? testFreeBytes)
{
    public const string DamagedText = "Файл установщика повреждён. Скачайте Hop-Setup-x64.exe заново и запустите его.";
    const double UnpackShare = 80;
    const long ReserveBytes = 32 * 1024 * 1024;

    public (Version? Version, bool Present) ReadInstalled()
    {
        if (!Directory.Exists(paths.InstallDir) || !File.Exists(paths.AppExe)) return (null, false);
        using var key = Registry.CurrentUser.OpenSubKey(paths.RegistryPath);
        return (key?.GetValue("DisplayVersion") is string text && Version.TryParse(text, out var v) ? v : null, true);
    }

    /// <summary>Открытые копии Hop в текущей сессии.</summary>
    public List<Process> FindRunning()
    {
        var mine = Process.GetCurrentProcess().SessionId;
        var result = new List<Process>();
        foreach (var p in Process.GetProcessesByName("Hop"))
        {
            if (p.SessionId != mine) { p.Dispose(); continue; }
            if (paths.IsTest)
            {
                string? path = null;
                try { path = p.MainModule?.FileName; }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
                if (path == null || !Paths.IsInside(path, paths.TestRoot!)) { p.Dispose(); continue; }
            }
            result.Add(p);
        }
        return result;
    }

    /// <summary>Завершает sing-box внутри InstallDir, если он остался запущен и держит файлы.</summary>
    public void StopSingBoxInInstallDir()
    {
        var mine = Process.GetCurrentProcess().SessionId;
        foreach (var p in Process.GetProcessesByName("sing-box"))
        {
            try
            {
                if (p.SessionId != mine) continue;
                string? path = null;
                try { path = p.MainModule?.FileName; }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
                if (path != null && (string.Equals(path, paths.SingBoxExe, StringComparison.OrdinalIgnoreCase) || Paths.IsInside(path, paths.InstallDir)))
                {
                    p.Kill(entireProcessTree: true);
                    p.WaitForExit(5000);
                }
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
            finally { p.Dispose(); }
        }
    }

    public void CloseHop(IProgressSink sink, CancellationToken token)
    {
        var running = FindRunning();
        if (running.Count == 0)
        {
            StopSingBoxInInstallDir();
            return;
        }
        sink.Step("Закрываю Hop");
        foreach (var p in running)
        {
            Win32.AskToClose((uint)p.Id);
            p.Dispose();
        }

        // Окно настроек/поповер могут закрыться по WM_CLOSE; основной цикл трея завершается по Kill.
        var graceful = Stopwatch.StartNew();
        while (graceful.Elapsed < TimeSpan.FromMilliseconds(1500))
        {
            token.ThrowIfCancellationRequested();
            var left = FindRunning();
            var count = left.Count;
            foreach (var p in left) p.Dispose();
            if (count == 0)
            {
                StopSingBoxInInstallDir();
                return;
            }
            Thread.Sleep(150);
        }

        foreach (var p in FindRunning())
        {
            try { p.Kill(entireProcessTree: true); }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
            finally { p.Dispose(); }
        }

        var until = Stopwatch.StartNew();
        while (true)
        {
            token.ThrowIfCancellationRequested();
            var left = FindRunning();
            var count = left.Count;
            foreach (var p in left) p.Dispose();
            if (count == 0) break;
            if (until.Elapsed > TimeSpan.FromSeconds(15))
                throw new SetupError("Не удалось закрыть Hop. Закройте программу через значок в трее и нажмите «Повторить».");
            Thread.Sleep(200);
        }

        StopSingBoxInInstallDir();
    }

    public void Install(IProgressSink sink, bool isUpdate, CancellationToken token, bool mustBeClosed = false)
    {
        var data = payload ?? throw new InvalidOperationException();
        InstallSwap.EnsureDirectory(paths.ProgramsDir);
        CheckFreeSpace(data);

        var tag = Guid.NewGuid().ToString("N");
        var stage = Path.Combine(paths.ProgramsDir, "Hop.new-" + tag);
        var old = Path.Combine(paths.ProgramsDir, "Hop.old-" + tag);
        var shortcutStage = Path.ChangeExtension(paths.Shortcut, $".new-{tag}.lnk");
        var shortcutBackup = Path.ChangeExtension(paths.Shortcut, $".old-{tag}.lnk");
        var ownsShortcutStage = false;
        var keep = isUpdate ? " Версия программы, которая стояла, осталась на месте." : "";
        var swap = new InstallSwap(paths.InstallDir, stage, old, Path.GetFileName(paths.AppExe), "config", "logs");
        try
        {
            swap.CreateStage();
            sink.Step(isUpdate ? "Распаковываю новую версию" : "Распаковываю файлы");
            try
            {
                data.Extract(stage, n => sink.Report(UnpackShare * n / Math.Max(1, data.UnpackedBytes)), token);
            }
            catch (DamagedException)
            {
                throw new SetupError(DamagedText + keep, canRetry: false);
            }
            catch (IOException) when (!token.IsCancellationRequested)
            {
                throw new SetupError("Не получилось записать файлы в папку программ. Проверьте, что на диске есть место, и нажмите «Повторить»." + keep);
            }
            catch (UnauthorizedAccessException)
            {
                throw new SetupError("Нет доступа к папке " + paths.ProgramsDir + ". Проверьте её свойства и нажмите «Повторить»." + keep);
            }
            if (!File.Exists(Path.Combine(stage, Path.GetFileName(paths.AppExe))))
                throw new SetupError(DamagedText + keep, canRetry: false);
            Payload.WriteStub(data.ExePath, data.HeadLength, Path.Combine(stage, Path.GetFileName(paths.UninstallExe)));
            var before = ReadRegistry();
            token.ThrowIfCancellationRequested();
            if (mustBeClosed)
            {
                var running = FindRunning();
                var count = running.Count;
                foreach (var p in running) p.Dispose();
                if (count != 0) throw new SetupError("Hop открыт. Закройте программу и повторите обновление.");
            }

            sink.NoWayBack();
            sink.Report(UnpackShare);

            if (!mustBeClosed) StopSingBoxInInstallDir();
            sink.Step(isUpdate ? "Заменяю файлы программы" : "Ставлю программу на место");
            swap.Publish();

            var startedRegistry = false;
            try
            {
                sink.Report(90);
                sink.Step(isUpdate ? "Обновляю ярлык в меню «Пуск»" : "Создаю ярлык в меню «Пуск»");
                InstallSwap.EnsureDirectory(Path.GetDirectoryName(paths.Shortcut)!);
                using (File.Open(shortcutStage, FileMode.CreateNew)) ownsShortcutStage = true;
                WriteShortcut(shortcutStage);
                swap.PublishShortcut(paths.Shortcut, shortcutStage, shortcutBackup);
                sink.Report(95);
                sink.Step(isUpdate ? "Обновляю номер версии" : "Записываю программу в список установленных");
                startedRegistry = true;
                WriteRegistry(data);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or COMException or System.Security.SecurityException)
            {
                if (startedRegistry) RestoreRegistry(before);
                throw new SetupError("Не получилось создать ярлык или записать программу в список установленных. Нажмите «Повторить».");
            }
            swap.Commit();
            sink.Report(100);
        }
        catch
        {
            if (!swap.RollBack())
                throw new SetupError("Не удалось вернуть прежние файлы. Рабочие копии остались в папке программ. Закройте программы, которые открыли файлы Hop, и запустите установщик снова.", canRetry: false);
            throw;
        }
        finally
        {
            swap.Cleanup();
            if (ownsShortcutStage) TryDeleteFile(shortcutStage);
        }
    }

    /// <summary>Убирает программу, автозапуск и ярлык. Папка LocalData\Hop стирается только при <paramref name="eraseData"/>.</summary>
    public List<string> Uninstall(IProgressSink sink, bool eraseData, CancellationToken token)
    {
        sink.NoWayBack();
        sink.Step("Убираю файлы и ярлык");
        StopSingBoxInInstallDir();
        // Сначала переименование: если файл занят, оно не сработает, и ничего ещё не удалено.
        var gone = Path.Combine(paths.ProgramsDir, "Hop.del-" + Guid.NewGuid().ToString("N")[..8]);
        if (Directory.Exists(paths.InstallDir) && !MoveWithRetry(paths.InstallDir, gone))
            throw new SetupError("Файл программы занят другой программой. Перезагрузите компьютер и запустите удаление снова.");
        sink.Report(30);
        TryDeleteFile(paths.Shortcut);
        Registry.CurrentUser.DeleteSubKeyTree(paths.RegistryPath, throwOnMissingSubKey: false);
        if (!paths.IsTest)
        {
            using var runKey = Registry.CurrentUser.OpenSubKey(Paths.RunRegistryPath, writable: true);
            runKey?.DeleteValue(Paths.RunValueName, throwOnMissingValue: false);
        }
        sink.Report(50);
        TryDeleteDir(gone);
        sink.Report(eraseData ? 70 : 100);

        var failed = new List<string>();
        if (eraseData)
        {
            sink.Step("Стираю данные");
            foreach (var dir in paths.DataDirs)
                if (!DeleteWithRetry(dir)) failed.Add(dir);
            sink.Report(100);
        }
        return failed;
    }

    void CheckFreeSpace(Payload data)
    {
        var need = data.UnpackedBytes + ReserveBytes;
        var free = testFreeBytes ?? new DriveInfo(Path.GetPathRoot(Path.GetFullPath(paths.ProgramsDir))!).AvailableFreeSpace;
        if (free >= need) return;
        var drive = Path.GetPathRoot(Path.GetFullPath(paths.ProgramsDir))!.TrimEnd('\\');
        throw new SetupError($"На диске {drive} не хватает места: нужно {Mb(need)} МБ, свободно {Mb(free)} МБ. Освободите место и нажмите «Повторить».");
    }

    public static long Mb(long bytes) => bytes / (1024 * 1024);

    void WriteShortcut(string path)
    {
        var clsid = new Guid("00021401-0000-0000-C000-000000000046");
        var iid = typeof(IShellLinkW).GUID;
        Marshal.ThrowExceptionForHR(Win32.CoCreateInstance(clsid, 0, 1 /* CLSCTX_INPROC_SERVER */, iid, out var raw));
        var cw = new StrategyBasedComWrappers();
        var link = (IShellLinkW)cw.GetOrCreateObjectForComInstance(raw, CreateObjectFlags.None);
        Marshal.Release(raw);
        link.SetPath(paths.AppExe);
        link.SetWorkingDirectory(paths.InstallDir);
        link.SetDescription("Hop");
        link.SetIconLocation(paths.AppExe, 0);
        ((IPersistFile)link).Save(path, true);
    }

    void WriteRegistry(Payload data)
    {
        using var key = Registry.CurrentUser.CreateSubKey(paths.RegistryPath);
        var testArg = paths.IsTest ? $" --test-root \"{paths.TestRoot}\"" : "";
        key.SetValue("DisplayName", paths.DisplayName);
        key.SetValue("DisplayVersion", FormatVersion(data.Version));
        key.SetValue("DisplayIcon", paths.AppIcon);
        key.SetValue("Publisher", "dimafaller-en");
        key.SetValue("InstallLocation", paths.InstallDir);
        key.SetValue("UninstallString", $"\"{paths.UninstallExe}\"{testArg}");
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        key.SetValue("EstimatedSize", (int)(data.UnpackedBytes / 1024), RegistryValueKind.DWord);
        key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"));
    }

    Dictionary<string, (object Data, RegistryValueKind Kind)>? ReadRegistry()
    {
        using var key = Registry.CurrentUser.OpenSubKey(paths.RegistryPath);
        return key?.GetValueNames().ToDictionary(n => n, n => (
            key.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames)!, key.GetValueKind(n)), StringComparer.OrdinalIgnoreCase);
    }

    void RestoreRegistry(Dictionary<string, (object Data, RegistryValueKind Kind)>? before)
    {
        if (before == null)
        {
            Registry.CurrentUser.DeleteSubKey(paths.RegistryPath, throwOnMissingSubKey: false);
            return;
        }
        using var key = Registry.CurrentUser.CreateSubKey(paths.RegistryPath);
        foreach (var name in key.GetValueNames())
            if (!before.ContainsKey(name)) key.DeleteValue(name);
        foreach (var (name, value) in before) key.SetValue(name, value.Data, value.Kind);
    }

    /// <summary>Только что закрытая программа отпускает файлы не сразу, поэтому несколько попыток.</summary>
    static bool MoveWithRetry(string from, string to)
    {
        for (var i = 0; ; i++)
        {
            try { Directory.Move(from, to); return true; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (i >= 14) return false;
                Thread.Sleep(300);
            }
        }
    }

    static bool DeleteWithRetry(string dir)
    {
        for (var i = 0; ; i++)
        {
            try
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (i >= 14) return false;
                Thread.Sleep(300);
            }
        }
    }

    static void TryDeleteDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    static void TryDeleteFile(string file)
    {
        try { File.Delete(file); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public static string FormatVersion(Version v) =>
        v.Build > 0 ? $"{v.Major}.{v.Minor}.{v.Build}" : $"{v.Major}.{Math.Max(0, v.Minor)}";
}

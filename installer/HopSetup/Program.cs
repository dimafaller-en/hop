using System.Diagnostics;

namespace HopSetup;

internal static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args is ["--pack", var folder, var target, var version, ..])
            return Payload.Pack(folder, target, version, args.Length > 4 ? int.Parse(args[4]) : 9);

        string? testRoot = null, theme = null;
        long? freeBytes = null;
        var fromTemp = false;
        // Для обновления из сценария обслуживания: не закрывать работающий Hop принудительно.
        var installWhenClosed = false;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--from-temp": fromTemp = true; break;
                case "--install-when-closed": installWhenClosed = true; break;
                case "--test-root" when i + 1 < args.Length: testRoot = Path.GetFullPath(args[++i]); break;
                // Остальные ключи работают только вместе с --test-root: они для снимков и проверки экрана ошибки.
                case "--test-theme" when i + 1 < args.Length: theme = args[++i]; break;
                case "--test-free-mb" when i + 1 < args.Length: freeBytes = long.Parse(args[++i]) * 1024 * 1024; break;
            }
        }
        if (testRoot == null) { theme = null; freeBytes = null; }

        var paths = new Paths(testRoot);
        var exe = Environment.ProcessPath!;
        Payload? payload = null;
        var damaged = false;
        try { payload = Payload.TryRead(exe); }
        catch (DamagedException) { damaged = true; }

        // Программа не может удалить файл, из которого запущена: удаление идёт из временной копии.
        if (payload == null && !damaged && !fromTemp && Paths.IsInside(exe, paths.InstallDir))
        {
            var dir = Path.Combine(paths.TempDir, "HopUninstall-" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(dir);
            var copy = Path.Combine(dir, Path.GetFileName(exe));
            File.Copy(exe, copy);
            var start = new ProcessStartInfo(copy) { UseShellExecute = false };
            start.ArgumentList.Add("--from-temp");
            if (testRoot != null) { start.ArgumentList.Add("--test-root"); start.ArgumentList.Add(testRoot); }
            if (theme != null) { start.ArgumentList.Add("--test-theme"); start.ArgumentList.Add(theme); }
            Process.Start(start);
            return 0;
        }

        // Без архива и не копия для удаления: это файл, скачанный не до конца. Экран удаления ему показывать нельзя.
        if (payload == null && !fromTemp) damaged = true;

        using var single = new Mutex(true, testRoot == null ? @"Local\HopSetup" : @"Local\HopSetupTest", out var first);
        if (!first)
        {
            if (installWhenClosed) return 4;
            var open = Win32.FindWindowW(SetupWindow.ClassName, null);
            if (open != 0) { Win32.ShowWindow(open, Win32.SW_RESTORE); Win32.SetForegroundWindow(open); }
            return 0;
        }

        if (installWhenClosed)
        {
            if (payload == null || damaged) return 2;
            var engine = new Engine(paths, payload, freeBytes);
            var running = engine.FindRunning();
            var count = running.Count;
            foreach (var p in running) p.Dispose();
            if (count != 0) return 3;
            try
            {
                engine.Install(new SilentSink(), engine.ReadInstalled().Present, CancellationToken.None, mustBeClosed: true);
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 5;
            }
        }

        var app = new SetupApp(paths, payload, freeBytes, damaged);
        new SetupWindow(app, paths, theme).Run();

        if (fromTemp) RemoveAfterExit(Path.GetDirectoryName(exe)!);
        return 0;
    }

    sealed class SilentSink : IProgressSink
    {
        public void Report(double percent) { }
        public void Step(string text) { }
        public void NoWayBack() { }
    }

    /// <summary>Убрать временную копию может только другой процесс, уже после выхода этого.</summary>
    static void RemoveAfterExit(string dir)
    {
        var start = new ProcessStartInfo("cmd.exe", $"/c ping -n 3 127.0.0.1 >nul & rd /s /q \"{dir}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetTempPath(),
        };
        try { Process.Start(start); }
        catch (System.ComponentModel.Win32Exception) { }
    }
}

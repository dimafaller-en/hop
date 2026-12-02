using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

internal static class AntigravityLauncher
{
    private const int DefaultProxyPort = 1414;
    private const string LocalHosts = "localhost,localhost.,.localhost,loopback,.local,.lan,.home.arpa,.ts.net";
    private const string LocalNetworks = "127.0.0.0/8,169.254.0.0/16,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7,fe80::/10";

    // Some Node HTTP clients match only literal NO_PROXY names and addresses.
    private const string LocalAddresses = "127.0.0.1,[::1]";

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            int port = ResolveAntigravityPort();
            string executable = FindAntigravity();
            EnsureHopIsReady(() => HopIsListening(port), StartHopIfNeeded, port, TimeSpan.FromSeconds(8));

            using (Process.Start(CreateStartInfo(executable, port, args))) { }
            return 0;
        }
        catch (Exception error)
        {
            MessageBox.Show(error.Message, "Antigravity через Hop", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 1;
        }
    }

    private static int ResolveAntigravityPort()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string[] candidates = {
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "config", "settings.json"),
            Path.Combine(localAppData, "Hop", "config", "settings.json")
        };

        foreach (string path in candidates)
        {
            try
            {
                if (!File.Exists(path))
                    continue;
                string json = File.ReadAllText(path);
                Match m = Regex.Match(json, "\"antigravity_port\"\\s*:\\s*(\\d+)");
                int parsed;
                if (m.Success && int.TryParse(m.Groups[1].Value, out parsed) && parsed >= 1024 && parsed <= 65535)
                    return parsed;
            }
            catch
            {
            }
        }

        return DefaultProxyPort;
    }

    internal static string FindAntigravity()
    {
        string[] installRoots = {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        };
        string[][] relativeExe = {
            new[] { "antigravity", "Antigravity.exe" },
            new[] { "Antigravity IDE", "Antigravity IDE.exe" }
        };

        foreach (string root in installRoots)
        {
            if (string.IsNullOrEmpty(root))
                continue;

            foreach (string[] rel in relativeExe)
            {
                string executable = Path.Combine(root, rel[0], rel[1]);
                if (File.Exists(executable))
                    return executable;
            }
        }

        throw new FileNotFoundException("Установите Google Antigravity.");
    }

    internal static void EnsureHopIsReady(Func<bool> isListening, Action startHop, int port, TimeSpan timeout)
    {
        if (isListening())
            return;

        startHop();
        var elapsed = Stopwatch.StartNew();
        while (elapsed.Elapsed < timeout)
        {
            if (isListening())
                return;

            Thread.Sleep(150);
        }

        throw new TimeoutException(string.Format("Прокси Hop не открыл порт {0}. Проверьте состояние Hop в области уведомлений и снова откройте Antigravity.", port));
    }

    private static void StartHopIfNeeded()
    {
        Mutex runningHop;
        if (Mutex.TryOpenExisting(@"Local\hop-proxy", out runningHop))
        {
            runningHop.Dispose();
            return;
        }

        string shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Hop.lnk");
        if (File.Exists(shortcut))
        {
            try
            {
                using (Process.Start(new ProcessStartInfo(shortcut) { UseShellExecute = true })) { }
                return;
            }
            catch (Win32Exception error)
            {
                throw new InvalidOperationException("Не удалось запустить Hop. Проверьте ярлык Hop в меню «Пуск».", error);
            }
        }

        throw new FileNotFoundException("Запустите Hop.exe перед открытием Antigravity (ярлык Hop в меню «Пуск» не найден).");
    }

    private static bool HopIsListening(int port)
    {
        using (var connection = new TcpClient())
        {
            var attempt = connection.ConnectAsync(IPAddress.Loopback, port);
            try { return attempt.Wait(250) && connection.Connected; }
            catch (AggregateException error)
            {
                if (error.InnerException is SocketException)
                    return false;
                throw;
            }
        }
    }

    internal static ProcessStartInfo CreateStartInfo(string executable, int port, string[] arguments)
    {
        string proxy = "http://127.0.0.1:" + port;
        var start = new ProcessStartInfo(executable) {
            WorkingDirectory = Path.GetDirectoryName(executable),
            UseShellExecute = false,
            CreateNoWindow = true
        };

        string bypass = "<local>," + LocalHosts + "," + LocalAddresses + "," + LocalNetworks;
        start.Arguments = QuoteArgument("--proxy-server=" + proxy) + " "
            + QuoteArgument("--proxy-bypass-list=" + bypass.Replace(',', ';'));
        if (arguments.Length > 0)
            start.Arguments += " " + string.Join(" ", Array.ConvertAll(arguments, QuoteArgument));

        start.EnvironmentVariables["HTTP_PROXY"] = proxy;
        start.EnvironmentVariables["HTTPS_PROXY"] = proxy;
        start.EnvironmentVariables["NO_PROXY"] = LocalHosts + ",::1," + LocalAddresses + "," + LocalNetworks;
        return start;
    }

    private static string QuoteArgument(string value)
    {
        // Windows doubles trailing backslashes inside quotes and escapes literal quotes.
        string escaped = Regex.Replace(value, "(\\\\*)(\"|\\z)", match => {
            string slashes = match.Groups[1].Value;
            return slashes + slashes + (match.Groups[2].Length == 0 ? "" : "\\\"");
        });
        return "\"" + escaped + "\"";
    }
}

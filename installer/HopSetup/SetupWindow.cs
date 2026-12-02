using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace HopSetup;

/// <summary>Окно Windows без стандартной рамки: скруглённые углы и тень от системы, всё внутри рисует <see cref="Painter"/>.</summary>
internal sealed unsafe class SetupWindow
{
    public const string ClassName = "HopSetupWindow";
    const nuint FrameTimer = 1, SlowTimer = 2;
    const uint WakeMessage = Win32.WM_APP + 1;

    static SetupWindow? _self;

    readonly SetupApp _app;
    readonly Paths _paths;
    readonly string? _forcedTheme;
    readonly Painter _painter = new();
    readonly InputState _input = new();
    readonly Stopwatch _clock = Stopwatch.StartNew();
    nint _hwnd;
    float _dpi = 96;
    double _lastFrame;
    bool _frameTimerOn, _tracking;
    Palette _palette = Palette.Light;

    public SetupWindow(SetupApp app, Paths paths, string? forcedTheme)
    {
        _app = app;
        _paths = paths;
        _forcedTheme = forcedTheme;
    }

    public void Run()
    {
        _self = this;
        var inst = Win32.GetModuleHandleW(null);
        Win32.ExtractIconExW(Environment.ProcessPath!, 0, out var large, out var small, 1);
        fixed (char* name = ClassName)
        {
            var cls = new Win32.WNDCLASSEXW
            {
                cbSize = (uint)sizeof(Win32.WNDCLASSEXW),
                lpfnWndProc = &WndProc,
                hInstance = inst,
                hIcon = large,
                hIconSm = small,
                hCursor = Win32.LoadCursorW(0, 32512),
                lpszClassName = name,
            };
            Win32.RegisterClassExW(cls);
        }

        Win32.GetCursorPos(out var cursor);
        var monitor = Win32.MonitorFromPoint(cursor, 2 /* ближайший */);
        var info = new Win32.MONITORINFO { cbSize = (uint)sizeof(Win32.MONITORINFO) };
        Win32.GetMonitorInfoW(monitor, ref info);

        var title = _app.Current.Name == "uninstall" ? "Удаление Hop" : "Установка Hop";
        // Окно рождается на нужном мониторе, а настоящий размер получает, когда известен масштаб этого монитора.
        _hwnd = Win32.CreateWindowExW(0, ClassName, title, Win32.WS_CAPTION | Win32.WS_SYSMENU | Win32.WS_MINIMIZEBOX,
            info.rcWork.left + 100, info.rcWork.top + 100, 560, 360, 0, 0, inst, 0);

        _dpi = Win32.GetDpiForWindow(_hwnd);
        var w = (int)(Painter.Width * _dpi / 96);
        var h = (int)(Painter.Height * _dpi / 96);
        var x = info.rcWork.left + (info.rcWork.right - info.rcWork.left - w) / 2;
        var y = info.rcWork.top + (info.rcWork.bottom - info.rcWork.top - h) / 2;
        // Без FRAMECHANGED система не спросит о рамке заново, и при том же размере рамка осталась бы.
        Win32.SetWindowPos(_hwnd, 0, x, y, w, h, Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE | Win32.SWP_FRAMECHANGED);

        int round = Win32.DWMWCP_ROUND;
        Win32.DwmSetWindowAttribute(_hwnd, Win32.DWMWA_WINDOW_CORNER_PREFERENCE, round, sizeof(int));

        int animations = 1;
        Win32.SystemParametersInfoW(Win32.SPI_GETCLIENTAREAANIMATION, 0, &animations, 0);
        _app.Motion = animations != 0;

        ReadTheme();
        _app.Exit = () => Win32.DestroyWindow(_hwnd);
        _app.ViewChanged = OnViewChanged;
        _app.Wake = () => Win32.PostMessageW(_hwnd, WakeMessage, 0, 0);
        OnViewChanged();

        Win32.SetTimer(_hwnd, SlowTimer, 500, 0);
        Win32.ShowWindow(_hwnd, Win32.SW_SHOW);
        _app.Log($"window {_hwnd} dpi {_dpi}");

        while (Win32.GetMessageW(out var msg, 0, 0, 0) > 0)
        {
            Win32.TranslateMessage(msg);
            Win32.DispatchMessageW(msg);
        }
        _painter.Dispose();
    }

    void ReadTheme()
    {
        bool dark;
        if (_forcedTheme != null)
        {
            dark = _forcedTheme == "dark";
        }
        else
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            dark = key?.GetValue("AppsUseLightTheme") is int v && v == 0;
        }
        _palette = dark ? Palette.Dark : Palette.Light;
        int flag = dark ? 1 : 0;
        Win32.DwmSetWindowAttribute(_hwnd, Win32.DWMWA_USE_IMMERSIVE_DARK_MODE, flag, sizeof(int));
    }

    void OnViewChanged()
    {
        var view = _app.Current;
        _painter.SetView(view, _app.Checked);
        // Проверка знает, куда нажимать, из журнала.
        foreach (var (label, box) in _painter.ButtonRects(view))
            _app.Log($"button {label} = {box.X:0} {box.Y:0} {box.Width:0} {box.Height:0}");
        if (view.HasCheck)
            _app.Log($"checkbox = {_painter.CheckRect.X:0} {_painter.CheckRect.Y:0} {_painter.CheckRect.Width:0} {_painter.CheckRect.Height:0}");

        _input.Focus = view.DefaultFocus >= 0 && view.Buttons.Count > view.DefaultFocus ? new Hit(HitKind.Button, view.DefaultFocus) : default;
        _input.ShowFocus = false;
        _input.Hover = default;
        _input.Pressed = default;
        Win32.InvalidateRect(_hwnd, 0, false);
        WakeUp();
    }

    void WakeUp()
    {
        _app.Drain();
        if (_app.Animating && !_frameTimerOn)
        {
            _lastFrame = _clock.Elapsed.TotalSeconds;
            Win32.SetTimer(_hwnd, FrameTimer, 16, 0);
            _frameTimerOn = true;
        }
    }

    void OnFrame()
    {
        var now = _clock.Elapsed.TotalSeconds;
        var dt = (float)Math.Min(now - _lastFrame, .1);
        _lastFrame = now;
        _app.Tick(dt);
        _app.Drain();
        Win32.InvalidateRect(_hwnd, 0, false);
        if (!_app.Animating)
        {
            Win32.KillTimer(_hwnd, FrameTimer);
            _frameTimerOn = false;
        }
    }

    void Paint(nint hdc)
    {
        Win32.GetClientRect(_hwnd, out var r);
        _painter.Paint(hdc, r.right, r.bottom, _dpi, _palette, _app, _input);
    }

    (float X, float Y) Dip(nint lParam)
    {
        var x = (short)(lParam & 0xffff);
        var y = (short)((lParam >> 16) & 0xffff);
        return (x * 96f / _dpi, y * 96f / _dpi);
    }

    void Activate(Hit hit)
    {
        _app.Log($"activate {hit.Kind} {hit.Index}");
        switch (hit.Kind)
        {
            case HitKind.Close: _app.Close(); break;
            case HitKind.Check: _app.ToggleCheck(); break;
            case HitKind.Button: _app.Current.Buttons[hit.Index].OnClick(); break;
        }
    }

    /// <summary>Порядок перехода по Tab: отметка, кнопки, крестик.</summary>
    List<Hit> FocusOrder()
    {
        var list = new List<Hit>();
        if (_app.Current.HasCheck) list.Add(new(HitKind.Check, 0));
        for (var i = 0; i < _app.Current.Buttons.Count; i++) list.Add(new(HitKind.Button, i));
        list.Add(new(HitKind.Close, 0));
        return list;
    }

    void OnKey(int key)
    {
        switch (key)
        {
            case Win32.VK_TAB:
                var order = FocusOrder();
                var at = order.IndexOf(_input.Focus);
                var back = Win32.GetKeyState(Win32.VK_SHIFT) < 0;
                _input.Focus = order[((at < 0 ? (back ? 0 : -1) : at) + (back ? order.Count - 1 : 1)) % order.Count];
                _input.ShowFocus = true;
                Win32.InvalidateRect(_hwnd, 0, false);
                break;
            case Win32.VK_RETURN:
            case Win32.VK_SPACE:
                if (_input.Focus.Kind != HitKind.None) Activate(_input.Focus);
                break;
            case Win32.VK_ESCAPE:
                _app.Close();
                break;
        }
    }

    nint Handle(nint hwnd, uint msg, nuint w, nint l)
    {
        switch (msg)
        {
            case Win32.WM_NCCALCSIZE when w != 0:
                return 0; // рамки нет, всё окно — наше
            case Win32.WM_NCHITTEST:
            {
                var p = new Win32.POINT { x = (short)(l & 0xffff), y = (short)((l >> 16) & 0xffff) };
                Win32.ScreenToClient(hwnd, ref p);
                var hit = _painter.HitTest(p.x * 96f / _dpi, p.y * 96f / _dpi);
                return hit.Kind == HitKind.None ? Win32.HTCAPTION : Win32.HTCLIENT;
            }
            case Win32.WM_ERASEBKGND:
                return 1;
            case Win32.WM_PAINT:
            {
                var hdc = Win32.BeginPaint(hwnd, out var ps);
                Paint(hdc);
                Win32.EndPaint(hwnd, ps);
                return 0;
            }
            case Win32.WM_PRINTCLIENT:
                Paint(w == 0 ? 0 : (nint)w);
                return 0;
            case Win32.WM_TIMER:
                if (w == FrameTimer) OnFrame();
                else if (w == SlowTimer) { _app.SlowTick(); WakeUp(); }
                return 0;
            case WakeMessage:
                WakeUp();
                return 0;
            case Win32.WM_MOUSEMOVE:
            {
                if (!_tracking)
                {
                    var tme = new Win32.TRACKMOUSEEVENT { cbSize = (uint)sizeof(Win32.TRACKMOUSEEVENT), dwFlags = Win32.TME_LEAVE, hwndTrack = hwnd };
                    Win32.TrackMouseEvent(ref tme);
                    _tracking = true;
                }
                var (x, y) = Dip(l);
                var hit = _painter.HitTest(x, y);
                if (hit != _input.Hover) { _input.Hover = hit; Win32.InvalidateRect(hwnd, 0, false); }
                return 0;
            }
            case Win32.WM_MOUSELEAVE:
                _tracking = false;
                _input.Hover = default;
                Win32.InvalidateRect(hwnd, 0, false);
                return 0;
            case Win32.WM_LBUTTONDOWN:
            {
                var (x, y) = Dip(l);
                _input.Pressed = _painter.HitTest(x, y);
                return 0;
            }
            case Win32.WM_LBUTTONUP:
            {
                var (x, y) = Dip(l);
                var hit = _painter.HitTest(x, y);
                var pressed = _input.Pressed;
                _input.Pressed = default;
                if (hit.Kind != HitKind.None && hit == pressed) Activate(hit);
                return 0;
            }
            case Win32.WM_KEYDOWN:
                OnKey((int)w);
                return 0;
            case Win32.WM_CLOSE:
                _app.Close();
                return 0;
            case Win32.WM_DPICHANGED:
            {
                _dpi = (uint)(w & 0xffff);
                var r = *(Win32.RECT*)l;
                Win32.SetWindowPos(hwnd, 0, r.left, r.top, r.right - r.left, r.bottom - r.top, Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE);
                Win32.InvalidateRect(hwnd, 0, false);
                return 0;
            }
            case Win32.WM_SETTINGCHANGE:
                if (l != 0 && Marshal.PtrToStringUni(l) == "ImmersiveColorSet")
                {
                    ReadTheme();
                    Win32.InvalidateRect(hwnd, 0, false);
                }
                return 0;
            case Win32.WM_DESTROY:
                Win32.PostQuitMessage(0);
                return 0;
        }
        return Win32.DefWindowProcW(hwnd, msg, w, l);
    }

    [UnmanagedCallersOnly]
    static nint WndProc(nint hwnd, uint msg, nuint w, nint l)
    {
        var self = _self;
        return self == null || (self._hwnd == 0 && msg != Win32.WM_NCCALCSIZE)
            ? Win32.DefWindowProcW(hwnd, msg, w, l)
            : self.HandleSafe(hwnd, msg, w, l);
    }

    nint HandleSafe(nint hwnd, uint msg, nuint w, nint l)
    {
        if (_hwnd == 0) _hwnd = hwnd;
        // Исключение, вышедшее за пределы оконной процедуры, убило бы процесс посреди установки.
        try
        {
            return Handle(hwnd, msg, w, l);
        }
        catch (Exception ex)
        {
            _app.Log("window failure " + ex);
            return Win32.DefWindowProcW(hwnd, msg, w, l);
        }
    }
}

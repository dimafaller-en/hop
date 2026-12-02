using System.Collections.Concurrent;
using System.Diagnostics;
using System.Numerics;

namespace HopSetup;

internal enum BtnKind { Normal, Primary, Ghost, Danger }
internal enum RabbitMode { Hero, Small, Landed, Arc, Fall, Gone }
internal sealed record Btn(string Label, BtnKind Kind, Action OnClick);

/// <summary>Что показать на экране: тексты, кнопки, положение зайца и забора.</summary>
internal sealed class View
{
    public required string Name { get; init; }
    public string? H1, H2, Big, P, Sm;
    public bool HasCheck, Wide, ShowPercent, ShowFence;
    public int DefaultFocus;
    public List<Btn> Buttons = [];
    public RabbitMode Rabbit;
    public FlightArc? Arc;
    public double ArcPercent;
}

internal readonly record struct Pose(float X, float Y, float Size, float Rotation)
{
    public static Pose Lerp(Pose a, Pose b, float t) =>
        new(a.X + (b.X - a.X) * t, a.Y + (b.Y - a.Y) * t, a.Size + (b.Size - a.Size) * t, a.Rotation + (b.Rotation - a.Rotation) * t);
}

/// <summary>Траектория прыжка: квадратичная кривая, разбитая на точки с равным шагом по длине.</summary>
internal sealed class FlightArc
{
    const int Count = 400;
    public Vector2[] Points { get; } = new Vector2[Count + 1];
    public float Length { get; }

    public FlightArc(Vector2 a, Vector2 c, Vector2 b)
    {
        var raw = new Vector2[2001];
        var lengths = new float[2001];
        for (var i = 0; i <= 2000; i++)
        {
            var t = i / 2000f;
            raw[i] = (1 - t) * (1 - t) * a + 2 * (1 - t) * t * c + t * t * b;
            if (i > 0) lengths[i] = lengths[i - 1] + Vector2.Distance(raw[i], raw[i - 1]);
        }
        Length = lengths[2000];
        var j = 0;
        for (var i = 0; i <= Count; i++)
        {
            var want = Length * i / Count;
            while (j < 2000 && lengths[j] < want) j++;
            Points[i] = raw[j];
        }
    }

    public Vector2 At(double percent) => Points[(int)Math.Clamp(percent / 100 * Count, 0, Count)];

    /// <summary>Угол касательной в градусах; вниз по экрану — положительный.</summary>
    public float AngleAt(double percent)
    {
        var i = (int)Math.Clamp(percent / 100 * Count, 0, Count - 4);
        var d = Points[i + 4] - Points[i];
        return MathF.Atan2(d.Y, d.X) * 180 / MathF.PI;
    }

    public static readonly FlightArc Install = new(new(232, 252), new(408, 46), new(486, 228));
    public static readonly FlightArc Away = new(new(240, 250), new(450, 150), new(650, -50));
}

internal enum Op { Install, Update, Uninstall }

/// <summary>Логика экранов: какой показан, куда ведут кнопки, где заяц.</summary>
internal sealed class SetupApp
{
    const string Keep = "Настройки, серверы и журналы";
    static readonly Pose HeroPose = new(406, 148, 176, -10);
    static readonly Pose LandedPose = new(482, 222, 128, 2);
    static readonly Pose SmallPose = new(482, 160, 132, -4);
    static readonly Pose FallPose = new(448, 244, 136, 52);
    static readonly Pose GonePose = new(650, -50, 88, -28);

    readonly Paths _paths;
    readonly Payload? _payload;
    readonly Engine _engine;
    readonly ConcurrentQueue<Action> _queue = new();

    public Action? Exit;
    public Action? ViewChanged;
    public Action? Wake;
    public bool Motion = true;
    public bool Checked { get; private set; }
    public View Current { get; private set; } = null!;

    // заяц
    Pose _from = HeroPose;
    float _blend = 1;
    double _flight;              // сколько пропрыгал, как на экране
    volatile float _target;      // сколько сделано на самом деле
    bool _inFlight, _opDone, _closeAfterCancel;
    Action? _onLanded;

    // операция
    CancellationTokenSource? _cts;
    View? _origin;
    string _step = "";

    public SetupApp(Paths paths, Payload? payload, long? testFreeBytes, bool damaged)
    {
        _paths = paths;
        _payload = payload;
        _engine = new Engine(paths, payload, testFreeBytes);
        Show(damaged ? ErrorView(Op.Install, new SetupError(Engine.DamagedText, canRetry: false)) : Entry());
        _blend = 1;
    }

    public void Log(string line)
    {
        if (!_paths.IsTest) return;
        try { File.AppendAllText(Path.Combine(_paths.TestRoot!, "setup.log"), DateTime.Now.ToString("HH:mm:ss.fff ") + line + "\n"); }
        catch (IOException) { }
    }

    string VersionText => Engine.FormatVersion(_payload!.Version);

    View Entry()
    {
        if (_payload == null) return UninstallView();
        var (version, present) = _engine.ReadInstalled();
        if (!present) return StartView();
        if (version == null) return UpdateView(null);
        // В реестре номер без третьей цифры («1.1»), а для Version 1.1 меньше 1.1.0.
        var order = Comparable(version).CompareTo(Comparable(_payload.Version));
        if (order < 0) return UpdateView(version);
        return order == 0 ? SameView() : OlderView(version);
    }

    static Version Comparable(Version v) => new(v.Major, Math.Max(v.Minor, 0), Math.Max(v.Build, 0));

    View StartView() => new()
    {
        Name = "start", H1 = "Hop", Big = "Маршрутизация трафика для Windows",
        Sm = $"Версия {VersionText}, займёт {Math.Round(Engine.Mb(_payload!.UnpackedBytes) / 10.0) * 10:0} МБ.",
        Rabbit = RabbitMode.Hero, ShowFence = true,
        Buttons = [new("Установить", BtnKind.Primary, () => Begin(Op.Install)), new("Закрыть", BtnKind.Ghost, Close)],
    };

    View UpdateView(Version? from) => new()
    {
        Name = "update", H2 = "Обновить Hop",
        Big = from == null ? $"До версии {VersionText}." : $"С версии {Engine.FormatVersion(from)} до {VersionText}.",
        Sm = Keep + " останутся как есть.",
        Rabbit = RabbitMode.Hero, ShowFence = true,
        Buttons = [new("Обновить", BtnKind.Primary, () => Begin(Op.Update)), new("Закрыть", BtnKind.Ghost, Close)],
    };

    View SameView() => new()
    {
        Name = "same", H2 = $"Hop {VersionText} уже установлен",
        P = "Поставить заново можно, если программа работает неправильно. Настройки и серверы останутся как есть.",
        Rabbit = RabbitMode.Hero, ShowFence = true,
        Buttons = [new("Открыть Hop", BtnKind.Primary, OpenHop), new("Поставить заново", BtnKind.Normal, () => Begin(Op.Update)), new("Закрыть", BtnKind.Ghost, Close)],
    };

    View OlderView(Version installed) => new()
    {
        Name = "older", H2 = $"Уже стоит Hop {Engine.FormatVersion(installed)}",
        P = $"В этом установщике версия старше: {VersionText}. Поставить её можно, настройки и серверы останутся как есть.",
        Rabbit = RabbitMode.Hero, ShowFence = true,
        Buttons = [new("Открыть Hop", BtnKind.Primary, OpenHop), new($"Поставить {VersionText}", BtnKind.Normal, () => Begin(Op.Update)), new("Закрыть", BtnKind.Ghost, Close)],
    };

    View BusyView(Op op)
    {
        var (verb, noun, action) = op switch
        {
            Op.Install => ("установить", "установка начнётся", "установить"),
            Op.Update => ("обновить", "обновление начнётся", "обновить"),
            _ => ("удалить", "удаление начнётся", "удалить"),
        };
        return new View
        {
            Name = "busy", H2 = "Hop сейчас открыт",
            P = $"Чтобы {verb} программу, её нужно закрыть. Если закроете сами через значок в трее, {noun} без нажатий.",
            Rabbit = op == Op.Uninstall ? RabbitMode.Small : RabbitMode.Hero, ShowFence = op != Op.Uninstall,
            Buttons = [new($"Закрыть Hop и {action}", BtnKind.Primary, () => Run(op, closeFirst: true)), new("Закрыть", BtnKind.Ghost, Close)],
        };
    }

    View UninstallView() => new()
    {
        Name = "uninstall", H2 = "Удалить Hop",
        P = "Программа, её папка и ярлык будут удалены.",
        HasCheck = true, Wide = true, DefaultFocus = -1, Rabbit = RabbitMode.Small, ShowFence = true,
        Buttons = [new("Удалить", BtnKind.Danger, () => Begin(Op.Uninstall)), new("Закрыть", BtnKind.Ghost, Close)],
    };

    public const string CheckLabel = "Удалить и данные в AppData\\Local\\Hop";
    public const string CheckWarning = "Также сотрётся резервная папка AppData\\Local\\Hop, если она создавалась.";

    View WorkingView(Op op)
    {
        var view = new View
        {
            Name = "working",
            H2 = op switch { Op.Install => "Устанавливаю Hop", Op.Update => "Обновляю Hop", _ => "Удаляю Hop" },
            P = _step, ShowPercent = true, Rabbit = RabbitMode.Arc, ShowFence = op != Op.Uninstall,
            Arc = op == Op.Uninstall ? FlightArc.Away : FlightArc.Install,
        };
        if (_canRevert) view.Buttons.Add(new("Вернуть", BtnKind.Normal, Revert));
        return view;
    }

    View ErrorView(Op op, SetupError error)
    {
        var view = new View
        {
            Name = "error",
            H2 = op switch { Op.Install => "Не получилось установить Hop", Op.Update => "Не получилось обновить Hop", _ => "Не получилось удалить Hop" },
            P = error.Message, Rabbit = RabbitMode.Fall, ShowFence = op != Op.Uninstall,
            Arc = op == Op.Uninstall ? FlightArc.Away : FlightArc.Install, ArcPercent = _flight,
        };
        if (error.CanRetry) view.Buttons.Add(new("Повторить", BtnKind.Primary, () => Begin(op)));
        view.Buttons.Add(new("Закрыть", error.CanRetry ? BtnKind.Ghost : BtnKind.Normal, Close));
        return view;
    }

    View DoneView(Op op) => new()
    {
        Name = op == Op.Install ? "done" : "updated",
        H2 = op == Op.Install ? "Hop установлен" : $"Hop обновлён до {VersionText}",
        P = op == Op.Install ? "Ярлык в меню «Пуск»." : Keep + " на месте.",
        Rabbit = RabbitMode.Landed, ShowFence = true, Arc = FlightArc.Install, ArcPercent = 100,
        Buttons = [new("Открыть Hop", BtnKind.Primary, OpenHop), new("Закрыть", BtnKind.Ghost, Close)],
    };

    View RemovedView(bool erased, List<string> failed) => new()
    {
        Name = "removed", H2 = "Hop удалён",
        P = failed.Count > 0
            ? "Эти папки стереть не получилось: " + string.Join(", ", failed.Select(Path.GetFileName)) + ". Закройте программы, которые могут их держать, и удалите папки из AppData\\Local вручную."
            : erased
                ? "Программа, ярлык и папка AppData\\Local\\Hop удалены с этого компьютера."
                : "Программа, её папка и ярлык удалены.",
        Rabbit = RabbitMode.Gone, ShowFence = false, Arc = FlightArc.Away, ArcPercent = 0,
        Buttons = [new("Закрыть", BtnKind.Normal, Close)],
    };

    // ---- действия ----

    public void ToggleCheck()
    {
        Checked = !Checked;
        Log("check " + Checked);
        ViewChanged?.Invoke();
    }

    public void Close()
    {
        if (_inFlight)
        {
            // Крестик во время работы значит то же, что «Вернуть». Когда возврата уже нет, ждём конца.
            if (_canRevert) { _closeAfterCancel = true; Revert(); }
            return;
        }
        Exit?.Invoke();
    }

    void Revert()
    {
        Log("revert");
        _cts?.Cancel();
    }

    void OpenHop()
    {
        var start = new ProcessStartInfo(_paths.AppExe) { UseShellExecute = !_paths.IsTest, WorkingDirectory = _paths.InstallDir };
        if (_paths.IsTest)
        {
            start.Environment["USERPROFILE"] = _paths.TestRoot;
            start.Environment["LOCALAPPDATA"] = _paths.LocalData;
            start.Environment["HOP_HOME"] = _paths.InstallDir;
        }
        try
        {
            Process.Start(start);
            Log("opened hop");
            Exit?.Invoke();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Show(ErrorView(Op.Install, new SetupError("Программа установлена, но не открылась. Откройте Hop из меню «Пуск».", canRetry: false)));
        }
    }

    void Begin(Op op)
    {
        var running = _engine.FindRunning();
        var count = running.Count;
        foreach (var p in running) p.Dispose();
        if (count > 0)
        {
            _pendingOp = op;
            _origin ??= Current;
            Show(BusyView(op));
            return;
        }
        Run(op, closeFirst: false);
    }

    Op? _pendingOp;
    bool _canRevert;

    void Run(Op op, bool closeFirst)
    {
        _origin = Current.Name == "busy" || Current.Name == "error" ? _origin ?? Entry() : Current;
        _pendingOp = null;
        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        _flight = 0;
        _target = 0;
        _inFlight = true;
        _opDone = false;
        _canRevert = op != Op.Uninstall;
        _step = op switch { Op.Install => "Распаковываю файлы", Op.Update => "Распаковываю новую версию", _ => "Убираю файлы и ярлык" };
        Show(WorkingView(op));

        var erase = Checked;
        var sink = new Sink(this, op);
        var worker = new Thread(() =>
        {
            try
            {
                if (closeFirst) _engine.CloseHop(sink, token);
                if (op == Op.Uninstall)
                {
                    var failed = _engine.Uninstall(sink, erase, token);
                    Post(() => Landed(RemovedView(erase, failed)));
                }
                else
                {
                    _engine.Install(sink, op == Op.Update, token);
                    Post(() => Landed(DoneView(op)));
                }
            }
            catch (OperationCanceledException)
            {
                Post(Cancelled);
            }
            catch (SetupError ex)
            {
                Post(() => Failed(op, ex));
            }
            catch (Exception ex)
            {
                // Исключение, вышедшее из рабочего потока, закрыло бы окно без единого слова.
                Log("failure " + ex);
                Post(() => Failed(op, new SetupError("Что-то помешало работе с файлами. Перезагрузите компьютер и попробуйте снова. Что было установлено, осталось на месте.")));
            }
        });
        worker.SetApartmentState(ApartmentState.MTA);
        worker.IsBackground = true;
        worker.Start();
    }

    void Landed(View result)
    {
        _opDone = true;
        _target = 100;
        _onLanded = () =>
        {
            _inFlight = false;
            _origin = null;
            Show(result);
        };
        Wake?.Invoke();
    }

    void Cancelled()
    {
        _inFlight = false;
        Log("cancelled");
        if (_closeAfterCancel) { Exit?.Invoke(); return; }
        var back = _origin ?? Entry();
        _origin = null;
        Show(back);
    }

    void Failed(Op op, SetupError error)
    {
        _inFlight = false;
        Log("error: " + error.Message);
        Show(ErrorView(op, error));
    }

    void Show(View view)
    {
        Current = view;
        _from = CurrentPose;
        _blend = Motion ? 0 : 1;
        Log("view " + view.Name + " | " + (view.H1 ?? view.H2) + " | " + view.P);
        ViewChanged?.Invoke();
        Wake?.Invoke();
    }

    // ---- ход времени ----

    public bool Animating => _blend < 1 || _inFlight;

    public double FlightPercent => _flight;

    public double ArcPercent => Current.Rabbit == RabbitMode.Arc ? _flight : Current.ArcPercent;

    /// <summary>Шаг анимации. dt в секундах.</summary>
    public void Tick(float dt)
    {
        if (_blend < 1) _blend = Math.Min(1, _blend + dt / 0.55f);
        if (_inFlight)
        {
            // Настоящий ход, но без рывков: полная дуга не быстрее чем за 1,6 секунды.
            var gap = _target - _flight;
            if (gap > 0)
            {
                var step = Math.Min(gap, Math.Max(gap * dt * 6, dt * 12));
                _flight += Math.Min(step, dt * 62);
                if (_target - _flight < 0.05) _flight = _target;
            }
            if (_opDone && _flight >= 100 && _blend >= 1) { _onLanded?.Invoke(); _onLanded = null; }
        }
    }

    /// <summary>Два раза в секунду. На экране «Hop открыт» смотрит, не закрыл ли его человек сам.</summary>
    public void SlowTick()
    {
        if (Current.Name != "busy" || _pendingOp is not { } op) return;
        var running = _engine.FindRunning();
        var count = running.Count;
        foreach (var p in running) p.Dispose();
        if (count == 0) Run(op, closeFirst: false);
    }

    public Pose CurrentPose
    {
        get
        {
            if (Current == null) return HeroPose;
            var target = PoseFor(Current);
            if (_blend >= 1) return target;
            var t = 1 - _blend;
            return Pose.Lerp(_from, target, 1 - t * t * t);
        }
    }

    static Pose PoseFor(View view, double flight)
    {
        switch (view.Rabbit)
        {
            case RabbitMode.Small: return SmallPose;
            case RabbitMode.Landed: return LandedPose;
            case RabbitMode.Fall: return FallPose;
            case RabbitMode.Gone: return GonePose;
            case RabbitMode.Arc:
                var at = view.Arc!.At(flight);
                var tilt = Math.Clamp(view.Arc.AngleAt(flight) * 0.65f, -32f, 28f);
                return new Pose(at.X, at.Y, 88, tilt);
            default: return HeroPose;
        }
    }

    Pose PoseFor(View view) => PoseFor(view, _flight);

    // ---- из рабочего потока ----

    void Post(Action action)
    {
        _queue.Enqueue(action);
        Wake?.Invoke();
    }

    public void Drain()
    {
        while (_queue.TryDequeue(out var action)) action();
    }

    sealed class Sink(SetupApp app, Op op) : IProgressSink
    {
        public void Report(double percent) => app._target = (float)percent;

        public void Step(string text) => app.Post(() =>
        {
            app._step = text;
            app.Log("step " + text);
            if (app._inFlight) app.ReplaceWorking(op);
        });

        public void NoWayBack() => app.Post(() =>
        {
            app._canRevert = false;
            app.Log("no way back");
            if (app._inFlight) app.ReplaceWorking(op);
        });
    }

    /// <summary>Меняет текст и кнопки экрана работы, не трогая прыжок.</summary>
    void ReplaceWorking(Op op)
    {
        if (Current.Name != "working") return;
        Current = WorkingView(op);
        ViewChanged?.Invoke();
    }
}

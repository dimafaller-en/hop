using System.Numerics;
using Vortice.DCommon;
using Vortice.Direct2D1;
using Vortice.DirectWrite;
using Vortice.DXGI;
using Vortice.Mathematics;

namespace HopSetup;

internal sealed record Palette(
    Color4 Win, Color4 Ink, Color4 Text, Color4 Muted, Color4 Faint, Color4 Hover,
    Color4 Btn, Color4 BtnHover, Color4 Primary, Color4 PrimaryHover, Color4 OnPrimary,
    Color4 Accent, Color4 Trail, Color4 Danger, Color4 OnAccent, Color4 Focus,
    Color4 Rabbit, Color4 FenceFill, Color4 FenceStroke, Vector3 ShadowRgb, float ShadowAlpha)
{
    static Color4 Hex(uint rgb, float a = 1) => new(((rgb >> 16) & 255) / 255f, ((rgb >> 8) & 255) / 255f, (rgb & 255) / 255f, a);

    public static readonly Palette Light = new(
        Hex(0xf4f2ec), Hex(0x1d2620), Hex(0x2b322d), Hex(0x6a716a), Hex(0xa9ada3), Hex(0x1d2620, .05f),
        Hex(0xe8e5dc), Hex(0xdfdbd0), Hex(0x16a34a), Hex(0x15803d), Hex(0xffffff),
        Hex(0x16a34a), Hex(0x22c55e), Hex(0xb91c1c), Hex(0xffffff), Hex(0x16a34a),
        Hex(0x22c55e), Hex(0xded6c6), Hex(0x9b8f7a), new(24 / 255f, 44 / 255f, 28 / 255f), .20f);

    public static readonly Palette Dark = new(
        Hex(0x2f3234), Hex(0xecebe7), Hex(0xdcdbd6), Hex(0xa8acaf), Hex(0xa8acaf), Hex(0xecebe7, .05f),
        Hex(0x383b3e), Hex(0x3d4043), Hex(0x4ade80), Hex(0x3bd271), Hex(0x0b2414),
        Hex(0x4ade80), Hex(0x4ade80), Hex(0xf87171), Hex(0x0b2414), Hex(0x4ade80),
        Hex(0x4ade80), Hex(0x454a4d), Hex(0x747b80), Vector3.Zero, .44f);
}

internal enum HitKind { None, Button, Check, Close }
internal readonly record struct Hit(HitKind Kind, int Index);

internal sealed class InputState
{
    public Hit Hover, Pressed, Focus;
    public bool ShowFocus;
}

/// <summary>Рисует окно, векторного прыгающего зайца с тенью, забор и траекторию через Direct2D.</summary>
internal sealed class Painter : IDisposable
{
    public const float Width = 560, Height = 360;
    const float Left = 40, Top = 52, BarTop = Height - 24 - 34, BarH = 34, CapW = 46, CapH = 32;
    const float FenceX = 400, GroundY = 266;

    sealed record Line(IDWriteTextLayout Layout, Vector2 At, Func<Palette, Color4> Color);
    sealed record ButtonBox(Rect Box, IDWriteTextLayout Text, Vector2 TextAt, BtnKind Kind);

    readonly ID2D1Factory _d2d;
    readonly IDWriteFactory _dw;
    readonly IDWriteTextFormat _h1, _h2, _body, _big, _small, _button, _buttonBold, _percent, _glyph, _checkLabel;
    readonly ID2D1StrokeStyle _roundStroke;
    readonly ID2D1PathGeometry _rabbitSilhouette;

    ID2D1DCRenderTarget? _rt;
    ID2D1SolidColorBrush? _brush;

    readonly List<Line> _lines = [];
    readonly List<ButtonBox> _buttons = [];
    IDWriteTextLayout? _warning;
    Vector2 _warningAt;
    Rect _checkRow, _checkBox;
    IDWriteTextLayout? _checkText;
    Vector2 _checkTextAt;
    bool _hasCheck, _showPercent;

    public Painter()
    {
        _d2d = D2D1.D2D1CreateFactory<ID2D1Factory>();
        _dw = DWrite.DWriteCreateFactory<IDWriteFactory>();
        var display = FontOr("Segoe UI Variable Display", "Segoe UI");
        var text = FontOr("Segoe UI Variable Text", "Segoe UI");
        var glyphs = FontOr("Segoe Fluent Icons", "Segoe MDL2 Assets");
        _h1 = Format(display, 48, FontWeight.SemiBold, 52);
        _h2 = Format(display, 24, FontWeight.SemiBold, 29);
        _body = Format(text, 14, FontWeight.Normal, 20.3f);
        _big = Format(text, 15, FontWeight.Normal, 21.8f);
        _small = Format(text, 12.5f, FontWeight.Normal, 18);
        _checkLabel = Format(text, 14, FontWeight.Normal, 20.3f);
        _button = Format(text, 13.5f, FontWeight.Normal, 20);
        _buttonBold = Format(text, 13.5f, FontWeight.SemiBold, 20);
        _percent = Format(text, 13.5f, FontWeight.Normal, 20);
        _percent.TextAlignment = Vortice.DirectWrite.TextAlignment.Trailing;
        _glyph = Format(glyphs, 10, FontWeight.Normal, 14);
        _glyph.TextAlignment = Vortice.DirectWrite.TextAlignment.Center;
        _roundStroke = _d2d.CreateStrokeStyle(new StrokeStyleProperties { StartCap = CapStyle.Round, EndCap = CapStyle.Round, LineJoin = LineJoin.Round });
        _rabbitSilhouette = BuildRabbitGeometry();
    }

    ID2D1PathGeometry BuildRabbitGeometry()
    {
        using var body = _d2d.CreatePathGeometry();
        using (var s = body.Open())
        {
            s.BeginFigure(new(-23, 3), FigureBegin.Filled);
            s.AddBezier(new BezierSegment(new(-22, -7), new(-7, -14), new(10, -10)));
            s.AddBezier(new BezierSegment(new(14, -9), new(16, -15), new(18, -19)));
            s.AddBezier(new BezierSegment(new(22, -23), new(31, -21), new(36, -13)));
            s.AddBezier(new BezierSegment(new(38, -9), new(35, -4), new(27, -4)));
            s.AddBezier(new BezierSegment(new(21, -4), new(20, 0), new(22, 4)));
            s.AddBezier(new BezierSegment(new(26, 9), new(32, 16), new(35, 22)));
            s.AddBezier(new BezierSegment(new(36, 24), new(34, 26), new(31, 24)));
            s.AddBezier(new BezierSegment(new(26, 19), new(20, 13), new(15, 10)));
            s.AddBezier(new BezierSegment(new(5, 15), new(-8, 15), new(-14, 10)));
            s.AddBezier(new BezierSegment(new(-20, 16), new(-29, 23), new(-34, 28)));
            s.AddBezier(new BezierSegment(new(-37, 29), new(-39, 27), new(-36, 24)));
            s.AddBezier(new BezierSegment(new(-30, 18), new(-24, 11), new(-23, 3)));
            s.EndFigure(FigureEnd.Closed);
            s.Close();
        }

        using var earNear = _d2d.CreatePathGeometry();
        using (var s = earNear.Open())
        {
            s.BeginFigure(new(19, -18), FigureBegin.Filled);
            s.AddBezier(new BezierSegment(new(10, -26), new(-3, -34), new(-11, -35)));
            s.AddBezier(new BezierSegment(new(-14, -35), new(-14, -31), new(-10, -29)));
            s.AddBezier(new BezierSegment(new(-1, -24), new(9, -18), new(16, -15)));
            s.EndFigure(FigureEnd.Closed);
            s.Close();
        }

        using var earFar = _d2d.CreatePathGeometry();
        using (var s = earFar.Open())
        {
            s.BeginFigure(new(22, -19), FigureBegin.Filled);
            s.AddBezier(new BezierSegment(new(15, -27), new(5, -35), new(-2, -37)));
            s.AddBezier(new BezierSegment(new(-5, -37), new(-5, -34), new(-2, -31)));
            s.AddBezier(new BezierSegment(new(6, -26), new(14, -20), new(19, -17)));
            s.EndFigure(FigureEnd.Closed);
            s.Close();
        }

        using var tail = _d2d.CreateEllipseGeometry(new Ellipse(new(-26.5f, -0.5f), 4.6f, 4.6f));
        using var step1 = _d2d.CreatePathGeometry();
        using (var s = step1.Open()) { body.CombineWithGeometry(earNear, CombineMode.Union, s); s.Close(); }
        using var step2 = _d2d.CreatePathGeometry();
        using (var s = step2.Open()) { step1.CombineWithGeometry(earFar, CombineMode.Union, s); s.Close(); }
        var combined = _d2d.CreatePathGeometry();
        using (var s = combined.Open()) { step2.CombineWithGeometry(tail, CombineMode.Union, s); s.Close(); }
        return combined;
    }

    string FontOr(string wanted, string fallback)
    {
        using var fonts = _dw.GetSystemFontCollection(false);
        return fonts.FindFamilyName(wanted, out _) ? wanted : fallback;
    }

    IDWriteTextFormat Format(string family, float size, FontWeight weight, float lineHeight)
    {
        var format = _dw.CreateTextFormat(family, null, weight, FontStyle.Normal, FontStretch.Normal, size, "ru-ru");
        format.SetLineSpacing(LineSpacingMethod.Uniform, lineHeight, lineHeight * .78f);
        return format;
    }

    IDWriteTextLayout Layout(string text, IDWriteTextFormat format, float width = 2000) => _dw.CreateTextLayout(text, format, width, 400);

    public void SetView(View view, bool isChecked)
    {
        foreach (var line in _lines) line.Layout.Dispose();
        foreach (var b in _buttons) b.Text.Dispose();
        _warning?.Dispose();
        _checkText?.Dispose();
        _lines.Clear();
        _buttons.Clear();
        _warning = null;
        _checkText = null;

        var width = view.Wide ? 320f : 264f;
        var y = Top;
        void Add(string text, IDWriteTextFormat format, float maxWidth, float gap, Func<Palette, Color4> color)
        {
            y += gap;
            var layout = Layout(text, format, maxWidth);
            _lines.Add(new(layout, new(Left, y), color));
            y += layout.Metrics.Height;
        }

        if (view.H1 != null) Add(view.H1, _h1, 480, 0, p => p.Ink);
        if (view.H2 != null) Add(view.H2, _h2, 440, 0, p => p.Ink);
        if (view.Big != null) Add(view.Big, _big, width, 8, p => p.Text);
        if (view.P != null) Add(view.P, _body, width, 10, p => p.Text);
        if (view.Sm != null) Add(view.Sm, _small, width, 6, p => p.Muted);

        _hasCheck = view.HasCheck;
        _showPercent = view.ShowPercent;
        if (view.HasCheck)
        {
            y += 16;
            _checkText = Layout(SetupApp.CheckLabel, _checkLabel);
            var labelWidth = _checkText.Metrics.Width;
            _checkBox = new Rect(Left, y + 2, 16, 16);
            _checkTextAt = new(Left + 25, y);
            _checkRow = new Rect(Left - 2, y - 2, 25 + labelWidth + 6, 24);
            y += 20 + 4;
            if (isChecked)
            {
                _warning = Layout(SetupApp.CheckWarning, _small, width - 25);
                _warningAt = new(Left + 25, y);
            }
        }

        var x = Left;
        foreach (var button in view.Buttons)
        {
            var bold = button.Kind is BtnKind.Primary or BtnKind.Danger;
            var layout = Layout(button.Label, bold ? _buttonBold : _button);
            var textWidth = layout.Metrics.Width;
            var pad = button.Kind == BtnKind.Primary ? 18f : 15f;
            var w = MathF.Ceiling(textWidth + 2 * pad);
            _buttons.Add(new(new Rect(x, BarTop, w, BarH), layout, new(x + pad, BarTop + (BarH - layout.Metrics.Height) / 2), button.Kind));
            x += w + 8;
        }
    }

    public IEnumerable<(string Label, Rect Box)> ButtonRects(View view) =>
        view.Buttons.Select((b, i) => (b.Label, _buttons[i].Box));

    public Rect CheckRect => _checkRow;

    public Hit HitTest(float x, float y)
    {
        if (x >= Width - CapW && y < CapH) return new(HitKind.Close, 0);
        for (var i = 0; i < _buttons.Count; i++)
            if (Contains(_buttons[i].Box, x, y)) return new(HitKind.Button, i);
        if (_hasCheck && Contains(_checkRow, x, y)) return new(HitKind.Check, 0);
        return default;
    }

    static bool Contains(Rect r, float x, float y) => x >= r.Left && x < r.Right && y >= r.Top && y < r.Bottom;

    public void Paint(nint hdc, int pixelWidth, int pixelHeight, float dpi, Palette p, SetupApp app, InputState input)
    {
        for (var attempt = 0; attempt < 2; attempt++)
        {
            EnsureDevice(p);
            var rt = _rt!;
            rt.SetDpi(dpi, dpi);
            rt.BindDC(hdc, new Vortice.RawRect(0, 0, pixelWidth, pixelHeight));
            rt.BeginDraw();
            Draw(rt, p, app, input);
            var result = rt.EndDraw();
            if (result.Success) return;
            ReleaseDevice();
        }
    }

    void Draw(ID2D1RenderTarget rt, Palette p, SetupApp app, InputState input)
    {
        var brush = _brush!;
        rt.Transform = Matrix3x2.Identity;
        rt.Clear(p.Win);

        var view = app.Current;
        if (view.ShowFence) DrawFence(rt, p);
        if (view.Arc is { } arc) DrawArc(rt, arc, app.ArcPercent, p);
        DrawRabbit(rt, app.CurrentPose, p);

        foreach (var line in _lines)
        {
            brush.Color = line.Color(p);
            rt.DrawTextLayout(line.At, line.Layout, brush, DrawTextOptions.None);
        }

        if (_hasCheck) DrawCheck(rt, p, app.Checked, input);

        for (var i = 0; i < _buttons.Count; i++)
        {
            var b = _buttons[i];
            var hit = new Hit(HitKind.Button, i);
            var hover = input.Hover == hit;
            Color4 fill = b.Kind switch
            {
                BtnKind.Primary => hover ? p.PrimaryHover : p.Primary,
                BtnKind.Ghost => hover ? p.Hover : new Color4(0, 0, 0, 0),
                _ => hover ? p.BtnHover : p.Btn,
            };
            brush.Color = fill;
            rt.FillRoundedRectangle(new RoundedRectangle { Rect = b.Box, RadiusX = 7, RadiusY = 7 }, brush);
            brush.Color = b.Kind switch { BtnKind.Primary => p.OnPrimary, BtnKind.Danger => p.Danger, _ => p.Ink };
            rt.DrawTextLayout(b.TextAt, b.Text, brush, DrawTextOptions.None);
            if (input.ShowFocus && input.Focus == hit) DrawFocus(rt, p, b.Box, 7);
        }

        if (_showPercent)
        {
            brush.Color = p.Muted;
            rt.DrawText($"{Math.Round(app.FlightPercent):0} %", _percent, new Rect(Width - 40 - 120, BarTop + 7, 120, 20), brush);
        }

        // Крестик окна
        var closeHover = input.Hover.Kind == HitKind.Close;
        if (closeHover)
        {
            brush.Color = new Color4(0xc4 / 255f, 0x2b / 255f, 0x1c / 255f, 1);
            rt.FillRectangle(new Rect(Width - CapW, 0, CapW, CapH), brush);
        }
        brush.Color = closeHover ? new Color4(1, 1, 1, 1) : p.Text;
        rt.DrawText("", _glyph, new Rect(Width - CapW, 9, CapW, 14), brush);
        if (input.ShowFocus && input.Focus.Kind == HitKind.Close) DrawFocus(rt, p, new Rect(Width - CapW + 3, 3, CapW - 6, CapH - 6), 3);
    }

    void DrawFence(ID2D1RenderTarget rt, Palette p)
    {
        var brush = _brush!;
        // Тонкая линия земли под забором.
        brush.Color = p.Faint;
        rt.DrawLine(new Vector2(FenceX - 42, GroundY), new Vector2(FenceX + 42, GroundY), brush, 1.4f, _roundStroke);

        // Два вертикальных столбика и две поперечные перекладины.
        var leftPost = new RoundedRectangle { Rect = new Rect(FenceX - 18, GroundY - 48, 6, 48), RadiusX = 2.5f, RadiusY = 2.5f };
        var rightPost = new RoundedRectangle { Rect = new Rect(FenceX + 12, GroundY - 48, 6, 48), RadiusX = 2.5f, RadiusY = 2.5f };
        var topRail = new RoundedRectangle { Rect = new Rect(FenceX - 28, GroundY - 37, 56, 5), RadiusX = 2, RadiusY = 2 };
        var bottomRail = new RoundedRectangle { Rect = new Rect(FenceX - 28, GroundY - 19, 56, 5), RadiusX = 2, RadiusY = 2 };

        brush.Color = p.FenceFill;
        rt.FillRoundedRectangle(leftPost, brush);
        rt.FillRoundedRectangle(rightPost, brush);
        rt.FillRoundedRectangle(topRail, brush);
        rt.FillRoundedRectangle(bottomRail, brush);

        brush.Color = p.FenceStroke;
        rt.DrawRoundedRectangle(leftPost, brush, 1.1f);
        rt.DrawRoundedRectangle(rightPost, brush, 1.1f);
        rt.DrawRoundedRectangle(topRail, brush, 1.1f);
        rt.DrawRoundedRectangle(bottomRail, brush, 1.1f);
    }

    void DrawFocus(ID2D1RenderTarget rt, Palette p, Rect box, float radius)
    {
        var brush = _brush!;
        brush.Color = p.Focus;
        var r = new Rect(box.X - 3, box.Y - 3, box.Width + 6, box.Height + 6);
        rt.DrawRoundedRectangle(new RoundedRectangle { Rect = r, RadiusX = radius + 3, RadiusY = radius + 3 }, brush, 2);
    }

    void DrawCheck(ID2D1RenderTarget rt, Palette p, bool isChecked, InputState input)
    {
        var brush = _brush!;
        var box = _checkBox;
        var rounded = new RoundedRectangle { Rect = new Rect(box.X + .5f, box.Y + .5f, box.Width - 1, box.Height - 1), RadiusX = 3.5f, RadiusY = 3.5f };
        if (isChecked)
        {
            brush.Color = p.Accent;
            rt.FillRoundedRectangle(new RoundedRectangle { Rect = box, RadiusX = 4, RadiusY = 4 }, brush);
            brush.Color = p.OnAccent;
            var a = new Vector2(box.X + 4.5f, box.Y + 8.4f);
            var b = new Vector2(box.X + 6.9f, box.Y + 10.6f);
            var c = new Vector2(box.X + 11.5f, box.Y + 5.6f);
            rt.DrawLine(a, b, brush, 1.7f, _roundStroke);
            rt.DrawLine(b, c, brush, 1.7f, _roundStroke);
        }
        else
        {
            brush.Color = input.Hover.Kind == HitKind.Check ? p.Ink : p.Muted;
            rt.DrawRoundedRectangle(rounded, brush, 1);
        }
        brush.Color = p.Ink;
        rt.DrawTextLayout(_checkTextAt, _checkText!, brush, DrawTextOptions.None);
        if (input.ShowFocus && input.Focus.Kind == HitKind.Check) DrawFocus(rt, p, _checkRow, 3);
        if (_warning != null)
        {
            brush.Color = p.Muted;
            rt.DrawTextLayout(_warningAt, _warning, brush, DrawTextOptions.None);
        }
    }

    void DrawArc(ID2D1RenderTarget rt, FlightArc arc, double percent, Palette p)
    {
        var brush = _brush!;
        var points = arc.Points;
        var doneTo = (int)Math.Clamp(percent / 100 * (points.Length - 1), 0, points.Length - 1);

        // Впереди — точки, позади — сплошная зелёная линия.
        brush.Color = p.Faint;
        var stride = Math.Max(1, (int)Math.Round(4.6f / (arc.Length / (points.Length - 1))));
        for (var i = doneTo + stride; i < points.Length; i += stride)
            rt.FillEllipse(new Ellipse(points[i], .9f, .9f), brush);

        if (doneTo < 2) return;
        using var geometry = _d2d.CreatePathGeometry();
        using (var sink = geometry.Open())
        {
            sink.BeginFigure(points[0], FigureBegin.Hollow);
            for (var i = 2; i <= doneTo; i += 2) sink.AddLine(points[i]);
            sink.EndFigure(FigureEnd.Open);
            sink.Close();
        }
        brush.Color = p.Trail;
        rt.DrawGeometry(geometry, brush, 2, _roundStroke);
    }

    void DrawRabbit(ID2D1RenderTarget rt, Pose pose, Palette p)
    {
        if (pose.X - pose.Size > Width || pose.Y + pose.Size < 0) return;
        var center = new Vector2(pose.X, pose.Y);
        var radians = pose.Rotation * MathF.PI / 180f;
        var scale = pose.Size / 100f;
        var brush = _brush!;

        // Мягкая тень: несколько полупрозрачных слоёв силуэта чуть ниже зайца.
        var shadowOffset = new Vector2(1.5f, 9f * (.4f + .6f * pose.Size / 176f));
        var baseShadow = Matrix3x2.CreateScale(scale) * Matrix3x2.CreateRotation(radians) * Matrix3x2.CreateTranslation(center + shadowOffset);
        float[] shadowScales = [1.08f, 1.03f, 0.99f];
        float[] shadowWeights = [0.22f, 0.34f, 0.44f];
        for (var i = 0; i < shadowScales.Length; i++)
        {
            rt.Transform = Matrix3x2.CreateScale(shadowScales[i]) * baseShadow;
            brush.Color = new Color4(p.ShadowRgb.X, p.ShadowRgb.Y, p.ShadowRgb.Z, p.ShadowAlpha * shadowWeights[i]);
            rt.FillGeometry(_rabbitSilhouette, brush);
        }

        // Сам зелёный заяц.
        rt.Transform = Matrix3x2.CreateScale(scale) * Matrix3x2.CreateRotation(radians) * Matrix3x2.CreateTranslation(center);
        brush.Color = p.Rabbit;
        rt.FillGeometry(_rabbitSilhouette, brush);

        // Глаз цветом фона окна.
        brush.Color = p.Win;
        rt.FillEllipse(new Ellipse(new Vector2(27.5f, -12.5f), 2.3f, 2.3f), brush);

        rt.Transform = Matrix3x2.Identity;
    }

    void EnsureDevice(Palette p)
    {
        if (_rt != null) return;
        var props = new RenderTargetProperties(new Vortice.DCommon.PixelFormat(Vortice.DXGI.Format.B8G8R8A8_UNorm, Vortice.DCommon.AlphaMode.Ignore));
        _rt = _d2d.CreateDCRenderTarget(props);
        _brush = _rt.CreateSolidColorBrush(p.Ink);
    }

    void ReleaseDevice()
    {
        _brush?.Dispose();
        _rt?.Dispose();
        _brush = null;
        _rt = null;
    }

    public void Dispose()
    {
        ReleaseDevice();
        _rabbitSilhouette.Dispose();
        _roundStroke.Dispose();
        _d2d.Dispose();
    }
}

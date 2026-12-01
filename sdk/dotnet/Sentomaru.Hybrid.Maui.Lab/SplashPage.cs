using Microsoft.Maui.Controls.Shapes;

namespace Sentomaru.Hybrid.Maui.Lab;

/// <summary>
/// Abertura do laboratorio, igual em todos os SDKs (docs/sdk/lab-eventos-especificacao-2026-11-18.md, secao 3): gradiente #060A1C a #0C1D4A,
/// halo #2A6BFF (opacidade maxima 0,55) pulsando, logo a 72% da largura centrado a 44% da altura (escala 0,94 a 1,00), legenda #B8CCF2,
/// barra #4D9EFF a 88% da altura com 34% da largura. Tempos: entrada 0,9 s, parada 1,6 s, saida 0,6 s. Depois abre a tela de botoes.
/// </summary>
public sealed class SplashPage : ContentPage
{
    private const double FadeIn = 0.9, Hold = 1.6, FadeOut = 0.6;
    private readonly AbsoluteLayout _root = new();
    private readonly Ellipse _halo = new() { Opacity = 0 };
    private readonly Image _logo = new() { Source = "sentomaru_logo", Aspect = Aspect.AspectFit, Opacity = 0, Scale = 0.94 };
    private readonly Label _caption = new() { Text = "Laboratório de eventos · HML", TextColor = Color.FromArgb("#B8CCF2"), HorizontalTextAlignment = TextAlignment.Center, Opacity = 0 };
    private readonly BoxView _track = new() { Color = Colors.White, Opacity = 0.12 };
    private readonly BoxView _fill = new() { Color = Color.FromArgb("#4D9EFF"), AnchorX = 0 };
    private bool _started;

    public SplashPage()
    {
        NavigationPage.SetHasNavigationBar(this, false);
        Background = new LinearGradientBrush(new GradientStopCollection
        {
            new GradientStop(Color.FromArgb("#060A1C"), 0f), new GradientStop(Color.FromArgb("#0C1D4A"), 1f),
        }, new Point(0.5, 0), new Point(0.5, 1));
        _halo.Fill = new RadialGradientBrush(new GradientStopCollection
        {
            new GradientStop(Color.FromRgba(0x2A, 0x6B, 0xFF, 140), 0f), new GradientStop(Color.FromRgba(0x2A, 0x6B, 0xFF, 0), 1f),
        });
        _fill.ScaleX = 0;
        foreach (var v in new View[] { _halo, _logo, _caption, _track, _fill }) _root.Add(v);
        Content = _root;
        SizeChanged += (_, _) => Layout();
    }

    private void Layout()
    {
        double w = Width, h = Height;
        if (w <= 0 || h <= 0) return;
        var lw = w * 0.72; var lh = lw / 3; var cy = h * 0.44; var hs = lw * 1.5;
        AbsoluteLayout.SetLayoutFlags(_halo, 0); AbsoluteLayout.SetLayoutBounds(_halo, new Rect(w / 2 - hs / 2, cy - hs / 2, hs, hs));
        AbsoluteLayout.SetLayoutFlags(_logo, 0); AbsoluteLayout.SetLayoutBounds(_logo, new Rect(w / 2 - lw / 2, cy - lh / 2, lw, lh));
        _caption.FontSize = Math.Max(14, h * 0.018);
        AbsoluteLayout.SetLayoutFlags(_caption, 0); AbsoluteLayout.SetLayoutBounds(_caption, new Rect(0, cy + lh * 0.75, w, h * 0.05));
        var bw = w * 0.34; var bh = Math.Max(3, h * 0.0035);
        AbsoluteLayout.SetLayoutFlags(_track, 0); AbsoluteLayout.SetLayoutBounds(_track, new Rect((w - bw) / 2, h * 0.88, bw, bh));
        AbsoluteLayout.SetLayoutFlags(_fill, 0); AbsoluteLayout.SetLayoutBounds(_fill, new Rect((w - bw) / 2, h * 0.88, bw, bh));
        if (!_started) { _started = true; _ = Play(); }
    }

    private async Task Play()
    {
        var easing = Easing.SinInOut;
        var fill = _fill.ScaleXTo(1, (uint)((FadeIn + Hold) * 1000), easing);
        var halo = _halo.FadeToAsync(1, (uint)(FadeIn * 1000), easing);
        _ = PulseHalo();
        await Task.WhenAll(_logo.FadeToAsync(1, (uint)(FadeIn * 1000), easing), _logo.ScaleToAsync(1, (uint)(FadeIn * 1000), easing),
            _caption.FadeToAsync(0.85, (uint)(FadeIn * 1000), easing), halo);
        await Task.Delay(TimeSpan.FromSeconds(Hold));
        await fill;
        await Task.WhenAll(_root.FadeToAsync(0, (uint)(FadeOut * 1000), easing));
        if (Application.Current?.Windows is { Count: > 0 } windows) windows[0].Page = new LabPage();
    }

    private async Task PulseHalo()
    {
        for (var i = 0; i < 4 && _root.Opacity > 0; i++)
        {
            await _halo.FadeToAsync(0.85, 800, Easing.SinInOut);
            await _halo.FadeToAsync(1, 800, Easing.SinInOut);
        }
    }
}

internal static class ViewAnimationExtensions
{
    public static Task<bool> ScaleXTo(this VisualElement view, double scale, uint length, Easing easing)
    {
        var done = new TaskCompletionSource<bool>();
        new Animation(v => view.ScaleX = v, view.ScaleX, scale, easing).Commit(view, "fill", 16, length, finished: (_, cancelled) => done.TrySetResult(!cancelled));
        return done.Task;
    }
}

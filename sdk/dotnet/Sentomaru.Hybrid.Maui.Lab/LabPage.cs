using System.Text;
using Sentomaru.Hybrid.Maui.Lab.Core;

namespace Sentomaru.Hybrid.Maui.Lab;

/// <summary>Tela de botoes: tres grupos em duas colunas (altura minima 52) e o log abaixo, com as ultimas 40 linhas.</summary>
public sealed class LabPage : ContentPage
{
    private readonly EventLab _lab;
    private readonly LabLog _log;
    private readonly Label _logView = new() { FontSize = 12, FontFamily = "monospace", TextColor = Color.FromArgb("#B8CCF2") };
    private readonly List<Button> _buttons = new();

    public LabPage()
    {
        BackgroundColor = Color.FromArgb("#060A1C");
        (_lab, _log) = LabEnvironment.Create(PlatformLog);
        var stack = new VerticalStackLayout { Padding = new Thickness(12, 40, 12, 12), Spacing = 6 };
        foreach (var group in _lab.Buttons.GroupBy(b => b.Group))
        {
            stack.Add(new Label { Text = group.Key, FontAttributes = FontAttributes.Bold, TextColor = Colors.White, Margin = new Thickness(0, 10, 0, 2) });
            var grid = new Grid { ColumnSpacing = 6, RowSpacing = 6, ColumnDefinitions = { new ColumnDefinition(), new ColumnDefinition() } };
            var i = 0;
            foreach (var b in group)
            {
                var id = b.Id;
                var button = new Button { Text = b.Title, MinimumHeightRequest = 52, BackgroundColor = Color.FromArgb("#1B3A8C"), TextColor = Colors.White, FontSize = 14 };
                button.Clicked += async (_, _) => { SetEnabled(false); try { await _lab.PressAsync(id); } finally { SetEnabled(true); } };
                _buttons.Add(button);
                if (i % 2 == 0) grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
                grid.Add(button, i % 2, i / 2);
                i++;
            }
            stack.Add(grid);
        }
        stack.Add(_logView);
        Content = new ScrollView { Content = stack };
        _log.Changed += () => MainThread.BeginInvokeOnMainThread(Refresh);
        Refresh();
        Loaded += async (_, _) => await _lab.RunTriggerAsync(LabLaunch.Take());
    }

    private void SetEnabled(bool on) { foreach (var b in _buttons) b.IsEnabled = on; }

    private void Refresh()
    {
        var sb = new StringBuilder();
        foreach (var line in _log.Recent(40)) sb.AppendLine(line);
        _logView.Text = sb.ToString();
    }

    private static void PlatformLog(string tag, string message)
    {
#if ANDROID
        Android.Util.Log.Info(tag, message);
#elif IOS
        Console.WriteLine(tag + (tag == LabLog.SmokeTag ? ": " : " ") + message);
#endif
    }
}

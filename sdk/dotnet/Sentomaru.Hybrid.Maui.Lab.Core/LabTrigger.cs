namespace Sentomaru.Hybrid.Maui.Lab.Core;

public enum LabTrigger { None, Auto, Policy }

/// <summary>Disparo sem toque. Android: extra de Intent <c>labmode</c> (<c>auto</c> | <c>policy</c>). iOS: argumento de lancamento <c>-labauto</c> | <c>-labpolicy</c>.</summary>
public static class LabTriggerParser
{
    public const string IntentExtra = "labmode";

    public static LabTrigger FromIntentExtra(string? value) => value switch
    {
        "auto" => LabTrigger.Auto,
        "policy" => LabTrigger.Policy,
        _ => LabTrigger.None,
    };

    public static LabTrigger FromArguments(IEnumerable<string>? args)
    {
        var list = (args ?? Array.Empty<string>()).ToArray();
        if (list.Contains("-labpolicy")) return LabTrigger.Policy;
        return list.Contains("-labauto") ? LabTrigger.Auto : LabTrigger.None;
    }
}

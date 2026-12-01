using Sentomaru.Hybrid.Maui.Lab.Core;

namespace Sentomaru.Hybrid.Maui.Lab;

/// <summary>
/// Disparo sem toque. Android: <c>adb shell am start -n br.com.ebees.sentomaru.lab/br.com.ebees.sentomaru.lab.MainActivity --es labmode auto|policy</c>.
/// iOS: argumento de lancamento <c>-labauto</c> | <c>-labpolicy</c> (Xcode scheme, <c>xcrun devicectl device process launch</c> ou <c>simctl launch</c>).
/// A MainActivity/Program grava o pedido aqui; a tela de botoes o consome uma vez, depois da abertura.
/// </summary>
public static class LabLaunch
{
    private static LabTrigger _pending = LabTrigger.None;
    public static void Request(LabTrigger trigger) { if (trigger != LabTrigger.None) _pending = trigger; }
    public static LabTrigger Take() { var t = _pending; _pending = LabTrigger.None; return t; }
}

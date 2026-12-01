using System.Runtime.InteropServices;

namespace Sentomaru.Hybrid.Maui.Lab.Platforms.iOS;

/// <summary>
/// Transporte iOS: os exports C de sdk/ios-hybrid-core (<c>TextBridge.swift</c>), ligados estaticamente (propriedade LabIosXcframework).
/// <c>sentomaru_call</c> bloqueia (roda em thread de pool); o ponteiro devolvido e uma copia liberada por <c>sentomaru_free</c>.
/// NAO provado: precisa de iPhone real (App Attest nao funciona no simulador) e do xcframework.
/// </summary>
internal static class IosTextTransport
{
    private const string Empty = "{\"code\":\"ChannelError\",\"message\":\"empty native reply\"}";

    [DllImport("__Internal")] private static extern IntPtr sentomaru_call(string method, string argsJson, int timeoutMs);
    [DllImport("__Internal")] private static extern void sentomaru_free(IntPtr pointer);

    public static string Call(string method, string argsJson, long timeoutMs)
    {
        var timeout = timeoutMs > int.MaxValue ? int.MaxValue : (int)timeoutMs;
        var pointer = sentomaru_call(method, argsJson, timeout);
        if (pointer == IntPtr.Zero) return Empty;
        try { return Marshal.PtrToStringUTF8(pointer) ?? Empty; }
        finally { sentomaru_free(pointer); }
    }
}

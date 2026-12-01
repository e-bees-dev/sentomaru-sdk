#if UNITY_IOS && !UNITY_EDITOR
#nullable enable
using System;
using System.Runtime.InteropServices;

namespace Sentomaru.Unity
{
    /// <summary>
    /// The transport of <c>TextChannelNativeSentomaru</c> on iOS: the C exports of sdk/ios-hybrid-core (<c>TextBridge.swift</c>).
    /// <c>sentomaru_call</c> blocks; the text channel runs it on a pool thread. The returned pointer is a heap copy released with
    /// <c>sentomaru_free</c>. Not exercised without an iPhone (App Attest has no simulator).
    /// </summary>
    internal static class IosTextTransport
    {
        [DllImport("__Internal")] private static extern IntPtr sentomaru_call(string method, string argsJson, int timeoutMs);
        [DllImport("__Internal")] private static extern void sentomaru_free(IntPtr pointer);

        public static string Call(string method, string argsJson, long timeoutMs)
        {
            var timeout = timeoutMs > int.MaxValue ? int.MaxValue : (int)timeoutMs;
            var pointer = sentomaru_call(method, argsJson, timeout);
            if (pointer == IntPtr.Zero) return "{\"code\":\"ChannelError\",\"message\":\"empty native reply\"}";
            try { return Marshal.PtrToStringUTF8(pointer) ?? "{\"code\":\"ChannelError\",\"message\":\"empty native reply\"}"; }
            finally { sentomaru_free(pointer); }
        }
    }
}
#endif

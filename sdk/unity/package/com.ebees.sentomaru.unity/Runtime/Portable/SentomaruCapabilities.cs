#nullable enable
using System;
using System.Collections.Generic;

namespace Sentomaru.Unity
{
    /// <summary>
    /// Which hybrid-bridge-v1 methods the native side of a platform implements. Lets a game check before calling instead of catching
    /// <c>Unimplemented</c>. This is a static table of what the shipped native layers do, not a runtime probe: the native side stays
    /// the authority and still answers <c>Unimplemented</c> where it does not implement a method.
    /// </summary>
    public static class SentomaruCapabilities
    {
        public const string Android = "Android";
        public const string Ios = "iOS";

        private static readonly HashSet<string> AndroidOnly = new HashSet<string>(StringComparer.Ordinal)
        {
            "reattestationDue", "reattestIfDue", "reattest", "sealedConfigure", "sealedLoad", "sealedString",
        };

        private static readonly HashSet<string> Common = new HashSet<string>(StringComparer.Ordinal)
        {
            "initialize", "state", "reenrollmentReason", "enroll", "rotate", "sign", "reset",
            "collectSignals", "collectSignalsSnapshot", "sessionId", "renewSession",
            // Plano 44: the iOS core answers these too (it checks the screen id and does nothing: iOS has none of those detectors).
            "markScreen", "unmarkScreen", "updateMalwareList",
        };

        /// <summary>True when the shipped native layer of <paramref name="platform"/> ("Android" or "iOS") implements <paramref name="method"/>.</summary>
        public static bool IsSupported(string platform, string method)
        {
            if (Common.Contains(method)) return platform == Android || platform == Ios;
            if (AndroidOnly.Contains(method)) return platform == Android;
            return false;
        }

        /// <summary>The same check for a runtime platform name (<c>Application.platform.ToString()</c>); the Editor and other platforms support nothing.</summary>
        public static bool IsSupportedOnRuntimePlatform(string runtimePlatform, string method)
            => runtimePlatform == "Android" ? IsSupported(Android, method) : runtimePlatform == "IPhonePlayer" ? IsSupported(Ios, method) : false;
    }
}

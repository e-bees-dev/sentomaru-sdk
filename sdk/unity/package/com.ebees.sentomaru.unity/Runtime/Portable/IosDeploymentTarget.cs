#nullable enable
using System;
using System.Globalization;

namespace Sentomaru.Unity
{
    /// <summary>
    /// The iOS floor of the native layer (SentomaruHybridCore.xcframework is built for iOS 15.0) and the one rule the Xcode
    /// post-processor applies with it: never lower a deployment target, raise anything below the floor. Free of the Unity API so a
    /// plain .NET test covers it.
    /// </summary>
    public static class IosDeploymentTarget
    {
        public const string Minimum = "15.0";

        /// <summary>The higher of <paramref name="current"/> and <see cref="Minimum"/>; a missing or unreadable value becomes the minimum.</summary>
        public static string AtLeastMinimum(string? current)
        {
            return TryParse(current, out var have) && have >= Parse(Minimum) ? current!.Trim() : Minimum;
        }

        private static Version Parse(string text) { TryParse(text, out var v); return v; }

        private static bool TryParse(string? text, out Version version)
        {
            version = new Version(0, 0);
            if (string.IsNullOrWhiteSpace(text)) return false;
            var parts = text!.Trim().Split('.');
            if (parts.Length < 1 || parts.Length > 3) return false;
            var numbers = new int[3];
            for (var i = 0; i < parts.Length; i++)
                if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i])) return false;
            version = new Version(numbers[0], numbers[1], numbers[2]);
            return true;
        }
    }
}

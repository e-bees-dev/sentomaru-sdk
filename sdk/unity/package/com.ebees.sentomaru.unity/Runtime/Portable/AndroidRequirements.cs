#nullable enable
namespace Sentomaru.Unity
{
    /// <summary>
    /// The Android floor of the native layer: the SDK libraries declare minSdk 28, and Unity's default (25) makes the manifest merge
    /// fail with a message that does not name this package. The Editor build check uses it to stop earlier, with a clear message.
    /// Free of the Unity API so a plain .NET test covers it.
    /// </summary>
    public static class AndroidRequirements
    {
        public const int MinSdk = 28;

        /// <summary>null when <paramref name="minSdkVersion"/> is acceptable, else the message to fail the build with.</summary>
        public static string? CheckMinSdk(int minSdkVersion)
        {
            if (minSdkVersion >= MinSdk) return null;
            return "Sentomaru: Android minSdkVersion is " + minSdkVersion + " but the Sentomaru SDK needs " + MinSdk +
                   " or higher. Set Project Settings > Player > Android > Other Settings > Minimum API Level to API level " + MinSdk + ".";
        }
    }
}

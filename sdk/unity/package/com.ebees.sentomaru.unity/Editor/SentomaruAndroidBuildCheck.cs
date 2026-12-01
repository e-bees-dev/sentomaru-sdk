#nullable enable
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;

namespace Sentomaru.Unity.Editor
{
    /// <summary>
    /// Fails an Android build early, with a clear message, when the Minimum API Level is below what the Sentomaru SDK libraries declare
    /// (28). It does not change the project setting: that is the game's decision. Without this the build stops later in the manifest
    /// merge ("uses-sdk:minSdkVersion 25 cannot be smaller than version 28 declared in library").
    /// </summary>
    public sealed class SentomaruAndroidBuildCheck : IPreprocessBuildWithReport
    {
        public int callbackOrder => 0;

        public void OnPreprocessBuild(BuildReport report)
        {
            if (report.summary.platform != BuildTarget.Android) return;
            var message = AndroidRequirements.CheckMinSdk((int)PlayerSettings.Android.minSdkVersion);
            if (message != null) throw new BuildFailedException(message);
        }
    }
}

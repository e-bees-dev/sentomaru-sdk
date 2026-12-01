#if UNITY_IOS
#nullable enable
using System.IO;
using UnityEditor;
using UnityEditor.Callbacks;
using UnityEditor.iOS.Xcode;

namespace Sentomaru.Unity.Editor
{
    /// <summary>
    /// Fixes the Xcode project Unity generates so the static SentomaruHybridCore.xcframework links and builds:
    /// (1) the Swift compatibility libraries the xcframework auto-links live in the toolchain, not in the SDK
    /// (<c>$(TOOLCHAIN_DIR)/usr/lib/swift/$(PLATFORM_NAME)</c>): added to LIBRARY_SEARCH_PATHS of the main and UnityFramework targets
    /// (without it: <c>Undefined symbols: __swift_FORCE_LOAD_$_swiftCompatibility56</c>); (2) the deployment target is raised to at least
    /// iOS 15.0 on the project and both targets (Unity 2022.3 writes 12.0, which current Xcode refuses and the xcframework is not built
    /// for); a higher value is kept; (3) the Swift standard libraries are embedded. The App Attest entitlement
    /// (<c>com.apple.developer.devicecheck.appattest-environment</c>) is the game's own signing setup: add it in Xcode (Signing &amp;
    /// Capabilities) or the entitlements file. Only the device-run and the Xcode build outside Unity prove this; see the documentation.
    /// </summary>
    public static class SentomaruIosBuildPostProcessor
    {
        [PostProcessBuild(900)]
        public static void OnPostProcessBuild(BuildTarget target, string path)
        {
            if (target != BuildTarget.iOS) return;
            var projectPath = PBXProject.GetPBXProjectPath(path);
            var project = new PBXProject();
            project.ReadFromString(File.ReadAllText(projectPath));
            var main = project.GetUnityMainTargetGuid();
            var framework = project.GetUnityFrameworkTargetGuid();
            const string swiftLibs = "$(TOOLCHAIN_DIR)/usr/lib/swift/$(PLATFORM_NAME)";
            foreach (var unityTarget in new[] { main, framework })
            {
                project.AddBuildProperty(unityTarget, "LIBRARY_SEARCH_PATHS", "$(inherited)");
                project.AddBuildProperty(unityTarget, "LIBRARY_SEARCH_PATHS", swiftLibs);
                RaiseDeploymentTarget(project, unityTarget);
            }
            RaiseDeploymentTarget(project, project.ProjectGuid());
            project.SetBuildProperty(main, "ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES", "YES");
            project.SetBuildProperty(framework, "SWIFT_VERSION", "6.0");
            File.WriteAllText(projectPath, project.WriteToString());
        }

        private static void RaiseDeploymentTarget(PBXProject project, string guid)
        {
            // Read per configuration: the value Unity wrote may differ between Debug and Release.
            foreach (var configuration in new[] { "Debug", "Release", "ReleaseForProfiling", "ReleaseForRunning" })
            {
                var config = project.BuildConfigByName(guid, configuration);
                if (config == null) continue;
                var current = project.GetBuildPropertyForConfig(config, "IPHONEOS_DEPLOYMENT_TARGET");
                project.SetBuildPropertyForConfig(config, "IPHONEOS_DEPLOYMENT_TARGET", IosDeploymentTarget.AtLeastMinimum(current));
            }
        }
    }
}
#endif

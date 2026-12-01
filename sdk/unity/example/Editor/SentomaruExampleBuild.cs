#nullable enable
using System;
using System.IO;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEditor.SceneManagement;
using UnityEngine;

// Build entry point of the copyable example (called by sdk/unity/tools/build_android_example.sh, or by hand with
//   Unity -batchmode -nographics -projectPath <project> -executeMethod SentomaruExampleBuild.AndroidDebug -quit).
// It makes one scene with the SentomaruSmoke component, sets the player to what the Sentomaru package needs (IL2CPP, arm64,
// minSdk 28) and builds a DEBUG APK. It signs with Unity's debug keystore only. Nothing is uploaded.
public static class SentomaruExampleBuild
{
    // iOS simulator export (build_android_example.sh --ios-sim): the Xcode project goes to SENTOMARU_EXAMPLE_XCODE; xcodebuild then builds it
    // for the simulator without any profile or App ID. The scene is the iOS probe (example/IosProbe).
    public static void IosSimulator()
    {
        try
        {
            var output = Environment.GetEnvironmentVariable("SENTOMARU_EXAMPLE_XCODE") ?? "Build/xcode";
            Directory.CreateDirectory("Assets/Scenes");
            var scene = EditorSceneManager.NewScene(NewSceneSetup.EmptyScene, NewSceneMode.Single);
            Type? probe = null;
            foreach (var asm in AppDomain.CurrentDomain.GetAssemblies()) { probe = asm.GetType("SentomaruIosProbe"); if (probe != null) break; }
            if (probe == null) throw new InvalidOperationException("the iOS probe is missing (build_android_example.sh --ios-sim copies it)");
            new GameObject("Sentomaru").AddComponent(probe);
            EditorSceneManager.SaveScene(scene, "Assets/Scenes/Main.unity");
            var ios = NamedBuildTarget.iOS;
            PlayerSettings.SetApplicationIdentifier(ios, Environment.GetEnvironmentVariable("SENTOMARU_EXAMPLE_APPID") ?? "com.example.sentomaruexample");
            PlayerSettings.SetScriptingBackend(ios, ScriptingImplementation.IL2CPP);
            PlayerSettings.iOS.sdkVersion = iOSSdkVersion.SimulatorSDK;
            PlayerSettings.iOS.simulatorSdkArchitecture = AppleMobileArchitectureSimulator.ARM64;   // Apple Silicon simulator; the default is x86_64
            PlayerSettings.iOS.targetOSVersionString = "15.0";
            PlayerSettings.SetStackTraceLogType(LogType.Log, StackTraceLogType.None);
            var report = BuildPipeline.BuildPlayer(new BuildPlayerOptions
            {
                scenes = new[] { "Assets/Scenes/Main.unity" }, locationPathName = output, target = BuildTarget.iOS, options = BuildOptions.None,
            });
            Debug.Log("SentomaruExampleBuild ios result " + report.summary.result + " errors " + report.summary.totalErrors);
            EditorApplication.Exit(report.summary.result == BuildResult.Succeeded ? 0 : 1);
        }
        catch (Exception e)
        {
            Debug.LogError("SentomaruExampleBuild ios failed: " + e.GetType().Name + " " + e.Message);
            EditorApplication.Exit(2);
        }
    }

    public static void AndroidDebug()
    {
        try
        {
#if !UNITY_6000_0_OR_NEWER
            // 2022.3 reads other preference keys than 6.x (JdkPath, AndroidNdkRootR23B); only those keys, never the 6.x ones. Used with the Editor's own
            // JDK and NDK when the external-tools settings of the machine point at 6.x tools (batch builds, no prompt).
            var jdk = Environment.GetEnvironmentVariable("SENTOMARU_JDK_PATH");
            var ndk = Environment.GetEnvironmentVariable("SENTOMARU_NDK_PATH");
            if (!string.IsNullOrEmpty(jdk)) EditorPrefs.SetString("JdkPath", jdk);
            if (!string.IsNullOrEmpty(ndk)) EditorPrefs.SetString("AndroidNdkRootR23B", ndk);
            // SENTOMARU_EMBEDDED_JDK=1: the JDK 11, SDK and NDK r23b that ship with the 2022.3 Android module (2022.3 refuses an external JDK 17 here).
            if (Environment.GetEnvironmentVariable("SENTOMARU_EMBEDDED_JDK") == "1") { EditorPrefs.SetBool("JdkUseEmbedded", true); EditorPrefs.SetBool("NdkUseEmbedded", true); EditorPrefs.SetBool("SdkUseEmbedded", true); }
#endif
            var output = Environment.GetEnvironmentVariable("SENTOMARU_EXAMPLE_APK") ?? Path.Combine("Build", "sentomaru-example-debug.apk");
            var scenePath = "Assets/Scenes/Main.unity";
            Directory.CreateDirectory("Assets/Scenes");
            var scene = EditorSceneManager.NewScene(NewSceneSetup.EmptyScene, NewSceneMode.Single);
            // SENTOMARU_EXAMPLE_SCENE=lab builds the EventLab sample instead of the smoke (HML device proof; see build_android_example.sh --lab).
            var go = new GameObject("Sentomaru");
            // SentomaruLabBootstrap exists only when build_android_example.sh --lab copied the EventLab sample: look it up by name, so the
            // example still compiles without it (a direct reference was CS0246 in a build without --lab).
            if (Environment.GetEnvironmentVariable("SENTOMARU_EXAMPLE_SCENE") == "lab")
            {
                Type? lab = null;
                foreach (var asm in AppDomain.CurrentDomain.GetAssemblies()) { lab = asm.GetType("SentomaruLabBootstrap"); if (lab != null) break; }
                if (lab == null) throw new InvalidOperationException("SENTOMARU_EXAMPLE_SCENE=lab needs the EventLab sample (build_android_example.sh --lab)");
                go.AddComponent(lab);
            }
            else if (Environment.GetEnvironmentVariable("SENTOMARU_EXAMPLE_SCENE") == "rasp")
            {
                // The RASP probe of the D-05d runner (build_android_example.sh --rasp-probe): same lookup by name, same reason.
                Type? probe = null;
                foreach (var asm in AppDomain.CurrentDomain.GetAssemblies()) { probe = asm.GetType("SentomaruRaspProbe"); if (probe != null) break; }
                if (probe == null) throw new InvalidOperationException("SENTOMARU_EXAMPLE_SCENE=rasp needs the RASP probe (build_android_example.sh --rasp-probe)");
                go.AddComponent(probe);
            }
            else go.AddComponent<SentomaruSmoke>();
            EditorSceneManager.SaveScene(scene, scenePath);

            var android = NamedBuildTarget.Android;
            PlayerSettings.SetScriptingBackend(android, ScriptingImplementation.IL2CPP);
            // rc.1 ships arm64 only. SENTOMARU_EXAMPLE_X86_64=1 adds x86_64 for the emulator lab (the SDK has no native library of its own): the
            // arm64-only Unity 6000.3 player dies with SIGILL under the x86_64 emulator's ARM translation (D-05d-8).
            PlayerSettings.Android.targetArchitectures = Environment.GetEnvironmentVariable("SENTOMARU_EXAMPLE_X86_64") == "1"
                ? AndroidArchitecture.ARM64 | AndroidArchitecture.X86_64 : AndroidArchitecture.ARM64;
            PlayerSettings.Android.minSdkVersion = AndroidSdkVersions.AndroidApiLevel28;
            PlayerSettings.SetApplicationIdentifier(android, Environment.GetEnvironmentVariable("SENTOMARU_EXAMPLE_APPID") ?? "com.example.sentomaruexample");
            PlayerSettings.SetManagedStrippingLevel(android, ManagedStrippingLevel.High);
            // A development build prints a stack trace per Debug.Log; the lab logs hundreds of lines and logcat (logd) then drops lines.
            PlayerSettings.SetStackTraceLogType(LogType.Log, StackTraceLogType.None);

            Directory.CreateDirectory(Path.GetDirectoryName(output)!);
            var report = BuildPipeline.BuildPlayer(new BuildPlayerOptions
            {
                scenes = new[] { scenePath },
                locationPathName = output,
                target = BuildTarget.Android,
                options = Environment.GetEnvironmentVariable("SENTOMARU_EXAMPLE_RELEASE") == "1" ? BuildOptions.None : BuildOptions.Development,   // release: not debuggable (the debugger rule of the scope)
            });
            Debug.Log("SentomaruExampleBuild result " + report.summary.result + " errors " + report.summary.totalErrors + " size " + report.summary.totalSize);
            EditorApplication.Exit(report.summary.result == BuildResult.Succeeded ? 0 : 1);
        }
        catch (Exception e)
        {
            Debug.LogError("SentomaruExampleBuild failed: " + e.GetType().Name);
            EditorApplication.Exit(2);
        }
    }
}

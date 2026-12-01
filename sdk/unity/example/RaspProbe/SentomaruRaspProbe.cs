#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Sentomaru.Hybrid;
using Sentomaru.Unity;
using UnityEngine;

// RASP probe of the Unity example (lab only, emulator only; D-05d-8). The runner `verification/run_d05d_emulator.py --app unity` starts the
// Activity with `--ez raspprobe true` (and `--ez d05dwait true` in the debugger scenario). It collects `CollectSignalsSnapshotAsync(rasp: true)`
// 20 times and writes ONE JSON line per phase to the log (tag Unity): the state counts and the `key=value` details of each D-05 capability, the
// same format as the Flutter, Capacitor, React Native, Cordova, MAUI and KMP probes. The `second` phase runs when the runner creates the file
// `go-second` in the app's files directory (the debugger already attached). No network, no enrollment, no secret. The detectors' deadline
// (100 ms) and budgets (25 and 10 ms) are not touched: only the pace of the probe is.
public sealed class SentomaruRaspProbe : MonoBehaviour
{
    private const int Rounds = 20;
    private const int Warmup = 60;
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(400);
    private static readonly string[] Ids =
        { "debugger_attached", "app_debuggable", "dev_settings_enabled", "root_artifacts", "emulator_indicated", "hook_framework_java" };

    private async void Start()
    {
        try
        {
            if (Application.platform != RuntimePlatform.Android) return;
            // The emulator renders in software (swiftshader): a full-rate 1080x2400 player starves the collection thread and the detectors
            // overrun their 100 ms deadline (`timeout=skipped`, UNKNOWN). The default probe (`min`) asks for little rendering; the detectors'
            // constants stay. `--es raspcfg <name>` (the runner's --probe-config) picks the render load to MEASURE that effect, see Configure.
            using var player = new AndroidJavaClass("com.unity3d.player.UnityPlayer");
            using var activity = player.GetStatic<AndroidJavaObject>("currentActivity");
            using var intent = activity.Call<AndroidJavaObject>("getIntent");
            if (!intent.Call<bool>("getBooleanExtra", "raspprobe", false)) return;
            Configure(intent.Call<string>("getStringExtra", "raspcfg") ?? "min");
            if (intent.Call<bool>("getBooleanExtra", "d05dwait", false))
            {
                // A thread of the app waits for a debugger (JDWP "waiting"), as in the other probes.
                var waiter = new Thread(() =>
                {
                    AndroidJNI.AttachCurrentThread();
                    using var debug = new AndroidJavaClass("android.os.Debug");
                    debug.CallStatic("waitForDebugger");
                    AndroidJNI.DetachCurrentThread();
                }) { IsBackground = true };
                waiter.Start();
            }
            string go;
            using (var files = activity.Call<AndroidJavaObject>("getFilesDir")) go = Path.Combine(files.Call<string>("getAbsolutePath"), "go-second");
            var sdk = SentomaruUnity.Create();
            await sdk.InitializeAsync("rasp", "probe", "lab", "https://rasp-probe.invalid/integrity/v1/rasp/probe/lab/installations", new[] { "rasp-probe.invalid" });
            await Phase(sdk, "first", Warmup);
            for (var i = 0; i < 1200 && !File.Exists(go); i++) await Task.Delay(100);
            if (File.Exists(go)) await Phase(sdk, "second", 0);
        }
        catch (Exception e) { Debug.LogError("SentomaruRaspProbe probe failed: " + e.GetType().Name + ": " + e.Message); }
    }

    private Transform[]? cubes;

    private void Update()
    {
        if (cubes == null) return;
        foreach (var cube in cubes) cube.Rotate(45f * Time.deltaTime, 30f * Time.deltaTime, 0f);
    }

    // Render load of the probe, lab only. min (default, the accepted D-05d-8 report): 1 fps, 135x300, no camera. mid: 5 fps, 270x600, no camera.
    // full: native resolution, 60 fps asked, one camera on an empty scene. heavy: full plus a light and 400 lit rotating cubes. Only the load
    // changes between them: the SDK, the detectors and their 100 ms deadline are the same.
    private void Configure(string name)
    {
        Application.targetFrameRate = name switch { "min" => 1, "mid" => 5, _ => 60 };
        QualitySettings.vSyncCount = 0;
        if (name == "min") Screen.SetResolution(135, 300, true);
        else if (name == "mid") Screen.SetResolution(270, 600, true);
        if (name == "min" || name == "mid") { foreach (var camera in Camera.allCameras) camera.enabled = false; return; }
        var cameraObject = new GameObject("RaspProbeCamera") { tag = "MainCamera" };
        var view = cameraObject.AddComponent<Camera>();
        view.clearFlags = CameraClearFlags.SolidColor;
        view.backgroundColor = new Color(0.1f, 0.1f, 0.2f);
        cameraObject.transform.position = new Vector3(0, 0, -30);
        if (name != "heavy") return;
        var light = new GameObject("RaspProbeLight").AddComponent<Light>();
        light.type = LightType.Directional;
        light.transform.rotation = Quaternion.Euler(50, -30, 0);
        var list = new Transform[400];
        for (var i = 0; i < list.Length; i++)
        {
            var cube = GameObject.CreatePrimitive(PrimitiveType.Cube).transform;
            cube.position = new Vector3(i % 20 * 1.4f - 13f, i / 20 * 1.4f - 13f, i % 7);
            cube.localScale = new Vector3(2.5f, 2.5f, 2.5f);
            list[i] = cube;
        }
        cubes = list;
    }

    private static async Task Phase(SentomaruSdk sdk, string name, int warmup)
    {
        for (var i = 0; i < warmup; i++) { await Collect(sdk); await Task.Delay(Pause); }
        var states = Ids.ToDictionary(id => id, _ => new SortedDictionary<string, int>(StringComparer.Ordinal));
        var details = Ids.ToDictionary(id => id, _ => new SortedDictionary<string, int>(StringComparer.Ordinal));
        for (var i = 0; i < Rounds; i++)
        {
            var snapshot = await Collect(sdk);
            await Task.Delay(Pause);
            foreach (var o in snapshot.Observations)
            {
                if (!states.TryGetValue(o.CapabilityId, out var counts)) continue;
                var state = StateName(o.State);
                counts[state] = counts.TryGetValue(state, out var n) ? n + 1 : 1;
                foreach (var kv in o.Data)
                {
                    var pair = kv.Key + "=" + kv.Value;
                    details[o.CapabilityId][pair] = details[o.CapabilityId].TryGetValue(pair, out var m) ? m + 1 : 1;
                }
            }
        }
        Debug.Log(Json(name, states, details));
    }

    private static async Task<SignalsSnapshot> Collect(SentomaruSdk sdk) =>
        SignalsReader.ReadSnapshot(await sdk.CollectSignalsSnapshotAsync(rasp: true));

    private static string StateName(SignalState state) => state switch
    {
        SignalState.Detected => "DETECTED", SignalState.NotDetected => "NOT_DETECTED", SignalState.Unknown => "UNKNOWN",
        SignalState.Unsupported => "UNSUPPORTED", _ => "ERROR",
    };

    private static string Json(string phase, Dictionary<string, SortedDictionary<string, int>> states, Dictionary<string, SortedDictionary<string, int>> details)
    {
        static string Q(string s) => "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        static string Map(Dictionary<string, SortedDictionary<string, int>> m) =>
            "{" + string.Join(",", m.Select(e => Q(e.Key) + ":{" + string.Join(",", e.Value.Select(c => Q(c.Key) + ":" + c.Value)) + "}")) + "}";
        return "{\"phase\":" + Q(phase) + ",\"rounds\":" + Rounds + ",\"states\":" + Map(states) + ",\"details\":" + Map(details) + "}";
    }
}

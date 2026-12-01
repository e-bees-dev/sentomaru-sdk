using System.Text.Json;
using Sentomaru.Hybrid;
using Sentomaru.Hybrid.Maui;

namespace Sentomaru.Hybrid.Maui.Lab.Platforms.Android;

/// <summary>
/// Sonda do RASP no MAUI (so laboratorio, so emulador; D-05d-6): o runner `verification/run_d05d_emulator.py --app maui` lanca a Activity com
/// `--ez raspprobe true`. Coleta `CollectSignalsSnapshotAsync(rasp: true)` 20 vezes e escreve no logcat (tag SentomaruRaspProbe) UMA linha JSON
/// por fase com a contagem de estados e de detalhes (`chave=valor`) de cada capacidade D-05, o mesmo formato das sondas do Flutter, do
/// Capacitor e do React Native. A fase `second` roda quando o runner cria o arquivo `go-second` na pasta de arquivos do app (o depurador
/// ja anexado). Sem rede, sem inscricao, sem segredo. O prazo (100 ms) e os orcamentos (25 e 10 ms) dos detectores nao mudam: so o ritmo.
/// </summary>
internal static class RaspProbe
{
    private const string Tag = "SentomaruRaspProbe";
    private const int Rounds = 20;
    private const int Warmup = 60;
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(400);
    private static readonly string[] Ids =
        { "debugger_attached", "app_debuggable", "dev_settings_enabled", "root_artifacts", "emulator_indicated", "hook_framework_java" };

    private static readonly Dictionary<SignalState, string> StateNames = new()
    {
        [SignalState.Detected] = "DETECTED", [SignalState.NotDetected] = "NOT_DETECTED", [SignalState.Unknown] = "UNKNOWN",
        [SignalState.Unsupported] = "UNSUPPORTED", [SignalState.Error] = "ERROR",
    };

    /// <summary>Chamar na thread principal: o transporte resolve a classe Java pelo loader do app, que uma thread do pool nao enxerga (ClassNotFoundException).</summary>
    public static void Start()
    {
        var transport = new AndroidTextTransport();
        Task.Run(async () =>
    {
        // Uma falha da sonda vai ao logcat (so o tipo e a mensagem do .NET, sem valor de sinal): sem isto o runner so veria o tempo esgotado.
        try { await RunAsync(transport).ConfigureAwait(false); }
        catch (Exception e) { global::Android.Util.Log.Error(Tag, $"probe failed: {e.GetType().Name}: {e.Message}"); }
    });
    }

    private static async Task RunAsync(AndroidTextTransport transport)
    {
        var sdk = new SentomaruSdk(new AndroidNativeSentomaru(transport.Call));
        await Phase(sdk, "first", Warmup).ConfigureAwait(false);
        var go = Path.Combine(global::Android.App.Application.Context.FilesDir!.AbsolutePath, "go-second");
        for (var i = 0; i < 1200 && !File.Exists(go); i++) await Task.Delay(100).ConfigureAwait(false);
        // `go-second` holding the word `warm` (the frida scenario, D-05d-9) asks for the same warm-up before the measured rounds: the agent's first hooked calls are slow.
        if (File.Exists(go)) await Phase(sdk, "second", File.ReadAllText(go).Trim() == "warm" ? Warmup : 0).ConfigureAwait(false);
    }

    private static async Task Phase(SentomaruSdk sdk, string name, int warmup)
    {
        for (var i = 0; i < warmup; i++) { await Collect(sdk).ConfigureAwait(false); await Task.Delay(Pause).ConfigureAwait(false); }
        var states = Ids.ToDictionary(id => id, _ => new SortedDictionary<string, int>(StringComparer.Ordinal));
        var details = Ids.ToDictionary(id => id, _ => new SortedDictionary<string, int>(StringComparer.Ordinal));
        for (var i = 0; i < Rounds; i++)
        {
            var snapshot = await Collect(sdk).ConfigureAwait(false);
            await Task.Delay(Pause).ConfigureAwait(false);
            foreach (var o in snapshot.Observations)
            {
                if (!states.TryGetValue(o.CapabilityId, out var counts)) continue;
                var state = StateNames[o.State];
                counts[state] = counts.GetValueOrDefault(state) + 1;
                foreach (var (key, value) in o.Data)
                {
                    var pair = $"{key}={value}";
                    details[o.CapabilityId][pair] = details[o.CapabilityId].GetValueOrDefault(pair) + 1;
                }
            }
        }
        global::Android.Util.Log.Info(Tag, JsonSerializer.Serialize(new { phase = name, rounds = Rounds, states, details }));
    }

    private static async Task<SignalsSnapshot> Collect(SentomaruSdk sdk) =>
        SignalsReader.ReadSnapshot(await sdk.CollectSignalsSnapshotAsync(rasp: true).ConfigureAwait(false));
}

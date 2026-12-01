using Sentomaru.Hybrid;
using Sentomaru.Hybrid.Maui.Lab.Core;

namespace Sentomaru.Hybrid.Maui.Lab;

/// <summary>Monta o laboratorio: pastas, lab-config.json (fora do repositorio), lab.log e o transporte nativo da plataforma.</summary>
public static class LabEnvironment
{
    /// <summary>Android: a pasta externa do app (adb push/pull sem run-as). Resto: AppDataDirectory.</summary>
    public static string DataDir()
    {
#if ANDROID
        var external = Android.App.Application.Context.GetExternalFilesDir(null)?.AbsolutePath;
        if (!string.IsNullOrEmpty(external)) return external;
#endif
        return FileSystem.AppDataDirectory;
    }

    public static (EventLab Lab, LabLog Log) Create(Action<string, string> platformLog)
    {
        var dir = DataDir();
        Directory.CreateDirectory(dir);
        var log = new LabLog(new PlatformSink(platformLog), new FileLabSink(Path.Combine(dir, "lab.log")));
        LabConfig? config = null;
        foreach (var candidate in new[] { Path.Combine(dir, "lab-config.json"), Path.Combine(FileSystem.AppDataDirectory, "lab-config.json") })
        {
            if (!File.Exists(candidate)) continue;
            try { config = LabConfig.Parse(File.ReadAllText(candidate)); log.Lab("config OK (valores nao exibidos)"); }
            catch (LabConfigException e) { log.Lab("config ERRO ConfigInvalida " + e.Message); }
            break;
        }
        if (config == null && log.All().Count == 0) log.Lab("config ERRO SemConfig crie lab-config.json na pasta de dados do app");
        var lab = new EventLab(config, CreateNative, new HttpClientLabHttp(), log);
        return (lab, log);
    }

    private sealed class PlatformSink : ILabSink
    {
        private readonly Action<string, string> _write;
        public PlatformSink(Action<string, string> write) => _write = write;
        public void Write(string tag, string message) => _write(tag, message);
    }

    private static INativeSentomaru CreateNative()
    {
#if ANDROID
        return new Sentomaru.Hybrid.Maui.AndroidNativeSentomaru(new Platforms.Android.AndroidTextTransport().Call);
#elif IOS
        return new TextChannelNativeSentomaru(Platforms.iOS.IosTextTransport.Call);
#else
        throw new SentomaruException("ChannelError", "plataforma sem transporte nativo");
#endif
    }
}

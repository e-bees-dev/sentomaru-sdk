using System.Text.RegularExpressions;

namespace Sentomaru.Hybrid.Maui.Lab.Core;

/// <summary>Destino de uma linha de log: logcat/os_log com a tag, e o arquivo <c>lab.log</c>.</summary>
public interface ILabSink
{
    void Write(string tag, string message);
}

/// <summary>Grava no arquivo lab.log (uma linha por chamada). Falha de disco nunca derruba o laboratorio.</summary>
public sealed class FileLabSink : ILabSink
{
    private readonly string _path;
    private readonly object _gate = new();
    public FileLabSink(string path) => _path = path;

    public void Write(string tag, string message)
    {
        try { lock (_gate) File.AppendAllText(_path, LabLog.FileLine(tag, message) + "\n"); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

/// <summary>
/// Log do laboratorio: so NOMES e RESULTADOS. Mesmo assim cada linha passa por <see cref="Redact"/>, que apaga o que parece valor
/// (sessionId, chave, token, assinatura): rede de seguranca contra um erro de quem escrever a linha.
/// </summary>
public sealed class LabLog
{
    public const string LabTag = "SentomaruLab";
    public const string SmokeTag = "SentomaruSmoke";

    private static readonly Regex[] Secrets =
    {
        new(@"(?i)\b(bearer|basic)\s+\S+", RegexOptions.Compiled),
        new(@"(?i)\bsig[a-z0-9]*=:[^:]*:", RegexOptions.Compiled),
        new(@"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", RegexOptions.Compiled),
        new(@"(?i)\b(session[-_ ]?id|token|secret|key|signature|digest)\s*[=:]\s*\S+", RegexOptions.Compiled),
    };

    private static readonly Regex LongRun = new(@"[A-Za-z0-9+/_\-]{24,}={0,2}", RegexOptions.Compiled);
    private static readonly Regex ErrorCode = new(@"^[A-Z]+(_[A-Z0-9]+)+$", RegexOptions.Compiled);
    private static readonly Regex Words = new(@"^[a-z][a-z_\-]*$", RegexOptions.Compiled);

    private readonly List<string> _lines = new();
    private readonly List<ILabSink> _sinks;
    private readonly object _gate = new();

    public LabLog(params ILabSink[] sinks) => _sinks = new List<ILabSink>(sinks);

    public event Action? Changed;

    public static string Redact(string text)
    {
        foreach (var r in Secrets) text = r.Replace(text, "[oculto]");
        // Sequencia longa que parece valor (base64, hex, JWT): apaga. Codigos de erro (CAIXA_ALTA_COM_SUBLINHADO) e palavras
        // minusculas com hifen (proof-required) passam.
        return LongRun.Replace(text, m => ErrorCode.IsMatch(m.Value) || Words.IsMatch(m.Value) ? m.Value : "[oculto]");
    }

    public static string FileLine(string tag, string message) => tag == SmokeTag ? tag + ": " + message : tag + " " + message;

    /// <summary>Linha do laboratorio: <c>SentomaruLab &lt;botao&gt; OK|ERRO &lt;codigo&gt;|HTTP &lt;status&gt; [detalhe]</c>.</summary>
    public void Lab(string message) => Emit(LabTag, message);

    /// <summary>Linha do protocolo da fumaca D22 (lida por ops/devices/a9-d22-hibridos.sh).</summary>
    public void Smoke(string message) => Emit(SmokeTag, message);

    private void Emit(string tag, string message)
    {
        message = Redact(message);
        lock (_gate)
        {
            _lines.Add(FileLine(tag, message));
            foreach (var s in _sinks) s.Write(tag, message);
        }
        Changed?.Invoke();
    }

    /// <summary>As ultimas <paramref name="count"/> linhas (a tela mostra 40).</summary>
    public IReadOnlyList<string> Recent(int count = 40)
    {
        lock (_gate) return _lines.Skip(Math.Max(0, _lines.Count - count)).ToArray();
    }

    public IReadOnlyList<string> All() { lock (_gate) return _lines.ToArray(); }
}

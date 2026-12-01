using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Sentomaru.Hybrid.Maui.Lab.Core;

/// <summary>
/// Laboratorio de eventos do MAUI: um botao por evento que o Sentomaru monitora ou que o app pode provocar. Espelha o laboratorio do Unity
/// (sdk/unity/.../Samples~/EventLab) e os ids E01-E15 de docs/sdk/lab-eventos-politicas-2026-11-18.md. Registra so NOMES e RESULTADOS:
/// nunca valor de sinal, sessionId, chave, assinatura, cabecalho assinado, desafio ou token.
/// </summary>
public sealed class EventLab
{
    public const string FrameworkName = "maui";
    private static readonly string[] AllZeroSigner = { new string('0', 64) };

    private readonly LabConfig? _config;
    private readonly Func<INativeSentomaru> _nativeFactory;
    private readonly ILabHttp _http;
    private readonly LabLog _log;
    private readonly Func<DateTimeOffset> _now;
    private SentomaruSdk? _sdk;
    private int _busy;
    private SignedRequest? _last;

    private sealed record SignedRequest(string Url, IReadOnlyDictionary<string, string> Headers, byte[] Body);
    private sealed class LabStop : Exception { }

    /// <param name="config">null = sem lab-config.json (todo botao que precisa dela responde ERRO SemConfig).</param>
    /// <param name="nativeFactory">cria o transporte nativo; so e chamado DEPOIS de a configuracao passar em <see cref="LabConfig.EnsureHmlOnly"/>.</param>
    public EventLab(LabConfig? config, Func<INativeSentomaru> nativeFactory, ILabHttp http, LabLog log, Func<DateTimeOffset>? now = null)
    {
        _config = config;
        _nativeFactory = nativeFactory ?? throw new ArgumentNullException(nameof(nativeFactory));
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _log = log ?? throw new ArgumentNullException(nameof(log));
        _now = now ?? (() => DateTimeOffset.UtcNow);
        Buttons = BuildButtons();
    }

    public IReadOnlyList<LabButton> Buttons { get; }
    public bool Busy => Volatile.Read(ref _busy) != 0;
    public bool SdkCreated => _sdk != null;

    private LabConfig Config => _config ?? throw new LabFailure("SemConfig", "lab-config.json ausente");
    private SentomaruSdk Sdk() => _sdk ?? throw new LabFailure("NaoInicializado", "toque em Inicializar primeiro");

    private IReadOnlyList<LabButton> BuildButtons() => new[]
    {
        new LabButton("Ciclo de vida", "inicializar", "Inicializar", Init),
        new LabButton("Ciclo de vida", "estado", "Estado / motivo de re-inscricao", State),
        new LabButton("Ciclo de vida", "enroll", "Enroll (desafio)", Enroll),
        new LabButton("Ciclo de vida", "rotacionar", "Rotacionar chave", Rotate),
        new LabButton("Ciclo de vida", "renovar", "Renovar sessao", Renew),
        new LabButton("Ciclo de vida", "reatestacao-devida", "Reatestacao devida?", ReattestDue),
        new LabButton("Ciclo de vida", "resetar", "Resetar (apaga o estado)", Reset),
        new LabButton("Ciclo de vida", "roteiro-completo", "Executar roteiro completo", RunAll),
        new LabButton("Ciclo de vida", "politicas", "Executar TODOS os eventos das politicas", RunPolicyEvents),
        new LabButton("Ciclo de vida", "fumaca-d22", "Executar fumaca D22", Smoke),
        new LabButton("Sinais do aparelho", "coletar-sinais", "Coletar sinais", Signals),
        new LabButton("Sinais do aparelho", "snapshot-rasp", "Snapshot com RASP", SnapshotRasp),
        new LabButton("Sinais do aparelho", "snapshot-assinatura-trocada", "Snapshot: assinatura do app trocada (simula repack)", SnapshotWrongSigner),
        new LabButton("Requisicoes assinadas", "post-assinado", "POST assinado valido", SignedOk),
        new LabButton("Requisicoes assinadas", "corpo-adulterado", "Corpo adulterado apos assinar", Tamper),
        new LabButton("Requisicoes assinadas", "replay", "Repetir a mesma requisicao (replay)", Replay),
        new LabButton("Requisicoes assinadas", "rajada-20", "Rajada de 20 assinadas", Burst),
        new LabButton("Requisicoes assinadas", "outro-host", "Assinar para outro host (fora da lista)", WrongHost),
        // Utilitarios: metodos do contrato sem evento de politica; ficam fora do roteiro completo e de E01-E15. So nome e tamanho no log.
        new LabButton("Utilitarios", "selado-configurar", "Selado: configurar (sem texto simples)", SealedConfigure),
        new LabButton("Utilitarios", "selado-bytes", "Selado: ler bytes", SealedBytes),
        new LabButton("Utilitarios", "selado-texto", "Selado: ler texto", SealedText),
        new LabButton("Utilitarios", "reatestar-se-devido", "Reatestar se devido", ReattestIfDue),
    };

    /// <summary>Aperta um botao pelo id: roda a acao e escreve UMA linha (os botoes compostos escrevem tambem uma por passo).</summary>
    public async Task PressAsync(string id)
    {
        var button = Buttons.FirstOrDefault(b => b.Id == id) ?? throw new ArgumentException("botao desconhecido", nameof(id));
        if (Interlocked.CompareExchange(ref _busy, 1, 0) != 0) return;
        try { await Run(button.Id, button.Action).ConfigureAwait(false); }
        finally { Volatile.Write(ref _busy, 0); }
    }

    /// <summary>Disparo sem toque: <see cref="LabTrigger.Auto"/> = roteiro completo; <see cref="LabTrigger.Policy"/> = roteiro e eventos das politicas.</summary>
    public async Task RunTriggerAsync(LabTrigger trigger)
    {
        if (trigger == LabTrigger.None) return;
        _log.Lab("disparo " + (trigger == LabTrigger.Policy ? "policy" : "auto"));
        await PressAsync("roteiro-completo").ConfigureAwait(false);
        if (trigger == LabTrigger.Policy) await PressAsync("politicas").ConfigureAwait(false);
    }

    private async Task Run(string id, Func<Task<LabResult>> action) => await RunResult(id, action).ConfigureAwait(false);

    /// <summary>Como <see cref="Run"/>, mas devolve o resultado do passo (o roteiro completo resume por ele).</summary>
    private async Task<LabResult> RunResult(string id, Func<Task<LabResult>> action)
    {
        var result = await ExecuteResult(action).ConfigureAwait(false);
        _log.Lab(id + " " + result.Format());
        return result;
    }

    private static async Task<LabResult> ExecuteResult(Func<Task<LabResult>> action)
    {
        try { return await action().ConfigureAwait(false); }
        catch (LabStop) { return LabResult.Err("Parou", "falha de ambiente"); }
        catch (Exception e) { return Describe(e); }
    }

    private static async Task<string> Execute(Func<Task<LabResult>> action) => (await ExecuteResult(action).ConfigureAwait(false)).Format();

    private static LabResult Describe(Exception e) => e switch
    {
        SentomaruException s => LabResult.Err(s.Code, RejectionDetail(s.Message) is { Length: > 0 } d ? d : s.Message != s.Code && s.Message.Length > 0 ? Trim(s.Message) : ""),
        LabFailure f => LabResult.Err(f.Code, Trim(f.Message)),
        LabRefusedException r => LabResult.Err("RecusadoNaoHml", Trim(r.Message)),
        LabConfigException c => LabResult.Err("ConfigInvalida", Trim(c.Message)),
        LabNetworkException n => LabResult.Err("Rede", Trim(n.Message)),
        _ => LabResult.Err("Excecao", e.GetType().Name),
    };

    private static string Trim(string text) => text.Length > 80 ? text.Substring(0, 80) : text;

    /// <summary>
    /// 28/11: o bridge acrescenta ` attestation-reason=&lt;token&gt;` (so no 422 hardware-not-proven) e ` server-code=&lt;codigo&gt;` (sempre por ultimo) a
    /// mensagem de ServerRejected. O lab imprime so esses dois tokens limitados, nunca texto livre do servidor; "" quando nao ha nenhum.
    /// </summary>
    public static string RejectionDetail(string message)
    {
        var parts = new List<string>();
        var a = System.Text.RegularExpressions.Regex.Match(message, @"(?:^|\s)attestation-reason=([a-z][a-z0-9_]{2,63})(?=\s|$)");
        if (a.Success) parts.Add("attestation-reason=" + a.Groups[1].Value);
        var c = System.Text.RegularExpressions.Regex.Match(message, @"(?:^|\s)server-code=([a-z][a-z0-9-]{2,63})$");
        if (c.Success) parts.Add("server-code=" + c.Groups[1].Value);
        return string.Join(" ", parts);
    }

    // ---- Ciclo de vida -----------------------------------------------------------------------------------------------
    private Task<LabResult> Init()
    {
        // Regra do laboratorio: so HML. Recusa aqui, antes de criar o SDK (o transporte nativo nem e tocado).
        var cfg = Config;
        cfg.EnsureHmlOnly();
        return InitCore(cfg);
    }

    private async Task<LabResult> InitCore(LabConfig cfg)
    {
        _sdk ??= new SentomaruSdk(new LockingNativeSentomaru(_nativeFactory()));
        await _sdk.InitializeAsync(cfg.Organization, cfg.App, cfg.Environment, cfg.EnrollmentUrl, new[] { cfg.AllowedHost },
            renewalUrl: cfg.RenewalUrl, reattestationChallengeUrl: cfg.ReattestationChallengeUrl,
            reattestationSubmitUrl: cfg.ReattestationSubmitUrl, reattestationMinIntervalSeconds: 60).ConfigureAwait(false);
        return LabResult.Ok();
    }

    private async Task<LabResult> State()
    {
        var st = await Sdk().StateAsync().ConfigureAwait(false);
        var why = await Sdk().ReenrollmentReasonAsync().ConfigureAwait(false);
        return LabResult.Ok("estado=" + st + (why != null ? " motivo=" + why : ""));
    }

    private static bool IsEnrolled(string state) =>
        state.IndexOf("enrolled", StringComparison.OrdinalIgnoreCase) >= 0 && state.IndexOf("not", StringComparison.OrdinalIgnoreCase) < 0;

    /// <summary>POST challengeUrl com X-Demo-User. A resposta vira OBJETO (EnrollmentChallenge); uma string nunca e valida no bridge.</summary>
    private async Task<EnrollmentChallenge> FetchChallenge()
    {
        var cfg = Config;
        var headers = new Dictionary<string, string> { ["Content-Type"] = "application/json", ["X-Demo-User"] = cfg.DemoUser };
        var reply = await _http.PostAsync(cfg.ChallengeUrl, headers, Encoding.UTF8.GetBytes("{}")).ConfigureAwait(false);
        if (reply.Status != 200 && reply.Status != 201) throw new LabFailure("DesafioHttp", "desafio HTTP " + reply.Status);
        return ParseChallenge(reply.Body);
    }

    /// <summary>Campos do backend (<c>challengeId</c>, <c>challenge</c>, <c>attestationChallenge</c>, <c>expiresAt</c> em ISO ou epoch ms) ou os do bridge.</summary>
    public static EnrollmentChallenge ParseChallenge(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new LabFailure("DesafioIncompleto", "resposta do desafio incompleta");
            string? Text(params string[] names)
            {
                foreach (var n in names)
                    if (root.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s) return s;
                return null;
            }
            long? Expiry()
            {
                foreach (var n in new[] { "expiresAt", "expiresAtEpochMs" })
                {
                    if (!root.TryGetProperty(n, out var v)) continue;
                    if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var ms)) return ms;
                    if (v.ValueKind == JsonValueKind.String && v.GetString() is { } t)
                    {
                        if (long.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out var asMs)) return asMs;
                        if (DateTimeOffset.TryParse(t, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var iso)) return iso.ToUnixTimeMilliseconds();
                    }
                }
                return null;
            }
            var id = Text("challengeId", "id"); var token = Text("challenge", "token");
            var att = Text("attestationChallenge", "attestationChallengeB64"); var exp = Expiry();
            if (id == null || token == null || att == null || exp == null) throw new LabFailure("DesafioIncompleto", "resposta do desafio incompleta");
            return new EnrollmentChallenge(id, token, exp.Value, att);
        }
        catch (JsonException) { throw new LabFailure("DesafioIncompleto", "resposta do desafio nao e JSON"); }
    }

    private async Task<LabResult> Enroll()
    {
        var r = await Sdk().EnrollAsync(await FetchChallenge().ConfigureAwait(false)).ConfigureAwait(false);
        return LabResult.Ok("campos=" + string.Join(",", r.Keys));
    }

    private async Task<LabResult> Rotate()
    {
        var r = await Sdk().RotateAsync(await FetchChallenge().ConfigureAwait(false)).ConfigureAwait(false);
        return LabResult.Ok("campos=" + string.Join(",", r.Keys));
    }

    private async Task<LabResult> Renew() { await Sdk().RenewSessionAsync().ConfigureAwait(false); return LabResult.Ok(); }
    private async Task<LabResult> ReattestDue() => LabResult.Ok("devida=" + (await Sdk().ReattestationDueAsync().ConfigureAwait(false) ? "true" : "false"));
    private async Task<LabResult> SealedConfigure() { await Sdk().SealedConfigureAsync(allowPlainFallback: false).ConfigureAwait(false); return LabResult.Ok("configurado, sem fallback em texto simples"); }
    private async Task<LabResult> SealedBytes() => LabResult.Ok("bytes=" + (await Sdk().SealedLoadAsync(Config.SealedKey).ConfigureAwait(false)).Length);
    private async Task<LabResult> SealedText() => LabResult.Ok("caracteres=" + (await Sdk().SealedStringAsync(Config.SealedKey).ConfigureAwait(false)).Length);
    private async Task<LabResult> ReattestIfDue()
    {
        var r = await Sdk().ReattestIfDueAsync().ConfigureAwait(false);
        var outcome = r.TryGetValue("outcome", out var o) && o is string s ? s : "desconhecido";
        var why = outcome == "notNow" && r.TryGetValue("reason", out var reason) && reason is string rs ? " (" + rs + ")"
            : outcome == "refused" && r.TryGetValue("code", out var code) && code is string cs ? " (" + cs + ")" : "";
        return LabResult.Ok("outcome=" + outcome + why);
    }
    private async Task<LabResult> Reset() { await Sdk().ResetAsync().ConfigureAwait(false); return LabResult.Ok("o proximo enroll cria identidade nova"); }

    // ---- Sinais --------------------------------------------------------------------------------------------------------
    private async Task<LabResult> Signals() => LabResult.Ok("itens=" + (await Sdk().CollectSignalsAsync().ConfigureAwait(false)).Count);

    /// <summary>Digest esperado do lab-config nas operacoes normais; so o E05 troca por zeros. Null (lab-config sem o campo) mantem o comportamento anterior.</summary>
    internal IReadOnlyList<string>? ExpectedSigner() => Config.ExpectedSignerDigest is { } d ? new[] { d } : null;

    private async Task<LabResult> SnapshotRasp() => Summarize(await Sdk().CollectSignalsSnapshotAsync(rasp: true, expectedSignerDigests: ExpectedSigner()).ConfigureAwait(false));

    private async Task<LabResult> SnapshotWrongSigner() =>
        Summarize(await Sdk().CollectSignalsSnapshotAsync(rasp: true, expectedSignerDigests: AllZeroSigner).ConfigureAwait(false), " (o sinal de assinatura deve divergir)");

    private static LabResult Summarize(IReadOnlyDictionary<string, object?> reply, string tail = "")
    {
        var snap = SignalsReader.ReadSnapshot(reply);
        var detected = snap.Observations.Where(o => o.State == SignalState.Detected).Select(o => o.CapabilityId).ToArray();
        return LabResult.Ok("observacoes=" + snap.Observations.Count + " detectados=" + (detected.Length == 0 ? "nenhum" : string.Join(",", detected)) + tail);
    }

    // ---- Requisicoes assinadas -------------------------------------------------------------------------------------------
    private Dictionary<string, string> BaseHeaders() => new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["Content-Type"] = "application/json", ["X-Demo-User"] = Config.DemoUser,
    };

    /// <summary>Assina a requisicao (sem enviar). includeSignals: o snapshot vira x-sentomaru-signals, coberto pela assinatura e enviado igual.</summary>
    private async Task<SignedRequest> Sign(string url, string bodyText, string operation, bool includeSignals = false,
        IReadOnlyList<string>? wrongSigner = null, string? operationId = null)
    {
        var body = Encoding.UTF8.GetBytes(bodyText);
        var headers = BaseHeaders();
        IReadOnlyDictionary<string, string>? optional = operationId != null ? new Dictionary<string, string> { ["x-sentomaru-operation-id"] = operationId } : null;
        string? signals = null;
        if (includeSignals)
        {
            signals = await Sdk().SignalsHeaderAsync(true, wrongSigner ?? ExpectedSigner()).ConfigureAwait(false);
            optional = SignalsHeader.MergeOptional(optional, signals);
        }
        var reply = await Sdk().SignAsync("POST", url, operation, body, optional).ConfigureAwait(false);
        foreach (var (name, value) in reply)
        {
            if (value is not string text || text.IndexOf('\r') >= 0 || text.IndexOf('\n') >= 0) throw new SentomaruException("ChannelError", "sign: cabecalho invalido na resposta nativa");
            headers[name] = text;
        }
        if (signals != null) headers[SignalsHeader.Name] = signals;
        if (operationId != null) headers["x-sentomaru-operation-id"] = operationId;
        return new SignedRequest(url, headers, body);
    }

    private string _lastCode = "";

    private async Task<int> Send(string url, IReadOnlyDictionary<string, string> headers, byte[] body)
    {
        var reply = await _http.PostAsync(url, headers, body).ConfigureAwait(false);
        var m = Regex.Match(reply.Body ?? "", "\"code\"\\s*:\\s*\"([A-Za-z0-9_:.-]{1,60})\"");
        _lastCode = m.Success ? " [" + m.Groups[1].Value + "]" : "";
        return reply.Status;
    }

    private async Task<int> SignAndSend(string url, string bodyText, string operation, bool includeSignals = false,
        IReadOnlyList<string>? wrongSigner = null, string? operationId = null, bool remember = false)
    {
        var req = await Sign(url, bodyText, operation, includeSignals, wrongSigner, operationId).ConfigureAwait(false);
        if (remember) _last = req;
        return await Send(req.Url, req.Headers, req.Body).ConfigureAwait(false);
    }

    private async Task<LabResult> SignedOk()
    {
        var cfg = Config;
        var status = await SignAndSend(cfg.SignedUrl, "{\"lab\":\"ok\"}", cfg.Operation, remember: true).ConfigureAwait(false);
        return LabResult.Http(status, "cabecalhos=" + string.Join(",", _last!.Headers.Keys));
    }

    private async Task<LabResult> Tamper()
    {
        if (_last == null) return LabResult.Err("SemRequisicao", "rode antes o POST assinado valido");
        var status = await Send(_last.Url, _last.Headers, Encoding.UTF8.GetBytes("{\"lab\":\"ADULTERADO\"}")).ConfigureAwait(false);
        return LabResult.Http(status, "esperado: recusa (assinatura invalida)");
    }

    private async Task<LabResult> Replay()
    {
        if (_last == null) return LabResult.Err("SemRequisicao", "rode antes o POST assinado valido");
        var status = await Send(_last.Url, _last.Headers, _last.Body).ConfigureAwait(false);
        return LabResult.Http(status, "esperado: recusa por repeticao");
    }

    private async Task<LabResult> Burst()
    {
        var cfg = Config;
        int ok = 0, refused = 0;
        for (var i = 0; i < 20; i++)
        {
            var code = await SignAndSend(cfg.SignedUrl, "{\"lab\":\"burst" + i.ToString(CultureInfo.InvariantCulture) + "\"}", cfg.Operation).ConfigureAwait(false);
            if (code >= 200 && code < 300) ok++; else refused++;
        }
        return LabResult.Ok(ok + " aceitas, " + refused + " recusadas");
    }

    private async Task<LabResult> WrongHost()
    {
        await Sign("https://example.com/lab", "{}", Config.Operation).ConfigureAwait(false);
        return LabResult.Err("AssinouInesperado", "esperado: HostNotAllowed (o SDK recusa antes de assinar)");
    }

    // ---- Roteiro completo -------------------------------------------------------------------------------------------------
    private async Task<LabResult> RunAll()
    {
        var steps = new (string, Func<Task<LabResult>>)[]
        {
            ("inicializar", Init), ("estado", State), ("enroll", Enroll), ("estado", State), ("coletar-sinais", Signals),
            ("snapshot-rasp", SnapshotRasp), ("snapshot-assinatura-trocada", SnapshotWrongSigner), ("renovar", Renew),
            ("reatestacao-devida", ReattestDue), ("post-assinado", SignedOk), ("corpo-adulterado", Tamper),
            ("replay", Replay), ("rajada-20", Burst), ("outro-host", WrongHost), ("rotacionar", Rotate),
        };
        var errors = new List<string>();
        var na = 0;
        foreach (var (name, step) in steps)
        {
            var r = await RunResult(name, step).ConfigureAwait(false);
            // "outro-host" termina em ERRO HostNotAllowed quando o SDK recusa antes de assinar: é o resultado esperado.
            if (name == "outro-host" && r.Kind == LabResultKind.Err && r.Code == "HostNotAllowed") continue;
            if (r.Kind == LabResultKind.Err && r.Code == "Unimplemented") na++;
            else if (r.Kind == LabResultKind.Err) errors.Add(name);
        }
        // Só OK quando nenhum passo está em ERRO; lista os passos em ERRO e conta os N/A (Unimplemented no iOS).
        return errors.Count == 0
            ? LabResult.Ok("passos=" + steps.Length + " N/A=" + na)
            : LabResult.Err("Roteiro", "passos em ERRO: " + string.Join(", ", errors) + "; N/A=" + na);
    }

    // ---- Fumaca D22 --------------------------------------------------------------------------------------------------------
    // Subconjunto offline do contrato; as linhas sao as que ops/devices/a9-d22-hibridos.sh avalia (so nome do metodo e resultado).
    private async Task<LabResult> Smoke()
    {
        var failed = 0;
        async Task Step(string method, Func<Task> call)
        {
            try { await call().ConfigureAwait(false); _log.Smoke("SMOKE " + FrameworkName + " " + method + " OK"); }
            catch (Exception e) { failed++; _log.Smoke("SMOKE " + FrameworkName + " " + method + " FAIL " + (Describe(e).Code is { Length: > 0 } c ? c : "ERRO")); }
        }
        await Step("initialize", () => Init()).ConfigureAwait(false);
        await Step("state", async () => { await Sdk().StateAsync().ConfigureAwait(false); }).ConfigureAwait(false);
        await Step("collectSignals", async () => { await Sdk().CollectSignalsAsync().ConfigureAwait(false); }).ConfigureAwait(false);
        await Step("collectSignalsSnapshot", async () => { await Sdk().CollectSignalsSnapshotAsync().ConfigureAwait(false); }).ConfigureAwait(false);
        await Step("sessionId", async () => { await Sdk().SessionIdAsync().ConfigureAwait(false); }).ConfigureAwait(false);
        _log.Smoke("SMOKE " + FrameworkName + " DONE");
        return failed == 0 ? LabResult.Ok("metodos=5") : LabResult.Err("FumacaFalhou", "falhas=" + failed);
    }

    // ---- Eventos das politicas (E01-E15) -------------------------------------------------------------------------------------
    // Cada passo dispara uma decisao que o Console de HML deve capturar. Registra so o HTTP, o codigo da recusa e o esperado.
    private Task<int> PostOp(string route, string operation, bool signed, bool includeSignals = false, IReadOnlyList<string>? wrongSigner = null, string? operationId = null)
    {
        var url = Config.LabBase + "/" + route;
        var bodyText = "{\"lab\":\"" + operation + "\"}";
        return signed
            ? SignAndSend(url, bodyText, operation, includeSignals, wrongSigner, operationId)
            : Send(url, BaseHeaders(), Encoding.UTF8.GetBytes(bodyText));
    }

    private static bool StopsRun(Exception e) => e is LabNetworkException or LabConfigException or LabRefusedException
        || e is SentomaruException { Code: "NotInitialized" or "ConfigurationError" or "ChannelError" }
        || e is LabFailure { Code: "SemConfig" or "NaoInicializado" or "DesafioHttp" or "DesafioIncompleto" };

    private async Task Event(string id, string expected, Func<Task<LabResult>> run)
    {
        LabResult result; var stop = false;
        _lastCode = "";
        try
        {
            result = await run().ConfigureAwait(false);
            if (result.Kind == LabResultKind.Http && _lastCode.Length > 0) result = result with { Detail = _lastCode.Trim() };
        }
        catch (Exception e) { result = Describe(e); stop = StopsRun(e); }
        _log.Lab(id + " " + result.Format() + " (esperado: " + expected + ")");
        if (stop) throw new LabStop();
    }

    /// <summary>Inicializa e inscreve sozinho se preciso; qualquer falha aqui e de ambiente e para o teste.</summary>
    private async Task EnsureReady()
    {
        if (_sdk == null) await Run("inicializar", Init).ConfigureAwait(false);
        string state;
        try { state = await Sdk().StateAsync().ConfigureAwait(false); }
        catch (Exception e) { _log.Lab("estado " + Describe(e).Format()); throw new LabStop(); }
        if (!IsEnrolled(state)) await Run("enroll", Enroll).ConfigureAwait(false);
        try { state = await Sdk().StateAsync().ConfigureAwait(false); }
        catch (Exception e) { _log.Lab("estado " + Describe(e).Format()); throw new LabStop(); }
        if (!IsEnrolled(state)) { _log.Lab("politicas ERRO NaoInscrito inscricao nao concluida; teste parado"); throw new LabStop(); }
    }

    private async Task<LabResult> RunPolicyEvents()
    {
        _log.Lab("== EVENTOS DAS POLITICAS: confira cada um no Console de HML (Confianca/Politicas) ==");
        await EnsureReady().ConfigureAwait(false);
        LabResult H(int status) => LabResult.Http(status);
        await Event("E01", "401 proof-required", async () => H(await PostOp("basica", "lab_basica", false).ConfigureAwait(false))).ConfigureAwait(false);
        await Event("E02", "200, registrada como desprotegida", async () => H(await PostOp("observar", "lab_observar", false).ConfigureAwait(false))).ConfigureAwait(false);
        await Event("E03", "200 (allow) ou regra que exige sinais", async () => H(await PostOp("basica", "lab_basica", true).ConfigureAwait(false))).ConfigureAwait(false);
        await Event("E04", "200 em aparelho saudavel; deny se root/debug/emulador", async () => H(await PostOp("basica", "lab_basica", true, includeSignals: true).ConfigureAwait(false))).ConfigureAwait(false);
        await Event("E05", "403 APP_SIGNING_DIGEST_MISMATCH", async () => H(await PostOp("basica", "lab_basica", true, includeSignals: true, wrongSigner: AllZeroSigner).ConfigureAwait(false))).ConfigureAwait(false);
        await Event("E06", "200 com hardware/App Attest; 403 HARDWARE_ATTESTATION_REQUIRED sem", async () => H(await PostOp("sensivel", "lab_sensivel", true, includeSignals: true).ConfigureAwait(false))).ConfigureAwait(false);
        await Event("E07", "200 ou challenge conforme a politica", async () => H(await PostOp("transferir", "lab_transferir", true, includeSignals: true).ConfigureAwait(false))).ConfigureAwait(false);
        var opId = "lab-" + Guid.NewGuid().ToString("N").Substring(0, 12);
        await Event("E08a", "200 primeiraAdmissao=true", async () => H(await PostOp("repetivel", "lab_repetivel", true, operationId: opId).ConfigureAwait(false))).ConfigureAwait(false);
        await Event("E08b", "200 primeiraAdmissao=false", async () => H(await PostOp("repetivel", "lab_repetivel", true, operationId: opId).ConfigureAwait(false))).ConfigureAwait(false);
        await Event("E09", "401 assinatura invalida", async () =>
        {
            var req = await Sign(Config.LabBase + "/basica", "{\"lab\":\"x\"}", "lab_basica").ConfigureAwait(false);
            return H(await Send(req.Url, req.Headers, Encoding.UTF8.GetBytes("{\"lab\":\"ADULTERADO\"}")).ConfigureAwait(false));
        }).ConfigureAwait(false);
        await Event("E10", "409 replay", async () =>
        {
            var req = await Sign(Config.LabBase + "/basica", "{\"lab\":\"r\"}", "lab_basica").ConfigureAwait(false);
            var first = await Send(req.Url, req.Headers, req.Body).ConfigureAwait(false);
            var second = await Send(req.Url, req.Headers, req.Body).ConfigureAwait(false);
            return LabResult.Http(second, "1a=" + first.ToString(CultureInfo.InvariantCulture) + " reenvio=" + second.ToString(CultureInfo.InvariantCulture));
        }).ConfigureAwait(false);
        await Event("E11", "aceitas; limite do servidor pode recusar", async () =>
        {
            int ok = 0, no = 0;
            for (var i = 0; i < 20; i++) { var c = await PostOp("basica", "lab_basica", true).ConfigureAwait(false); if (c >= 200 && c < 300) ok++; else no++; }
            return LabResult.Ok(ok + " aceitas, " + no + " recusadas");
        }).ConfigureAwait(false);
        await Event("E12", "HostNotAllowed (SDK recusa)", async () =>
        {
            await Sign("https://example.com/lab", "{}", Config.Operation).ConfigureAwait(false);
            return LabResult.Ok("assinou (inesperado)");
        }).ConfigureAwait(false);
        await Event("E13", "OK, nova chave", async () => { await Sdk().RotateAsync(await FetchChallenge().ConfigureAwait(false)).ConfigureAwait(false); return LabResult.Ok(); }).ConfigureAwait(false);
        await Event("E14", "3 instalacoes novas; regra de volume pode agir", async () =>
        {
            for (var i = 0; i < 3; i++) { await Sdk().ResetAsync().ConfigureAwait(false); await Sdk().EnrollAsync(await FetchChallenge().ConfigureAwait(false)).ConfigureAwait(false); }
            return LabResult.Ok("3 enrolls");
        }).ConfigureAwait(false);
        await Event("E15", "OK ou Unimplemented (iOS)", async () =>
        {
            var r = await Sdk().ReattestAsync().ConfigureAwait(false);
            return LabResult.Ok(r.TryGetValue("outcome", out var o) && o is string s ? "outcome=" + s : "");
        }).ConfigureAwait(false);
        _log.Lab("== FIM. Eventos que dependem do aparelho (root, depurador, emulador, hook): ver a lista do roteiro. ==");
        return LabResult.Ok("eventos=15");
    }
}

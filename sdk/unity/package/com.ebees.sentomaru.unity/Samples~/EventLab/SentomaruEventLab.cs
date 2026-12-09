#nullable enable
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;
using Sentomaru.Hybrid;
using Sentomaru.Unity;
using UnityEngine;
using UnityEngine.Networking;

// Laboratorio de eventos: um botao por evento que o Sentomaru monitora ou que o app pode provocar.
// Registra so NOMES e RESULTADOS: nunca valor de sinal, sessionId, chave, assinatura ou token.
// Uso: coloque num GameObject de uma cena vazia e preencha os campos para o app de HML (nunca producao).
public class SentomaruEventLab : MonoBehaviour
{
    [Header("App de HML")]
    public string organization = "ebees";
    public string app = "demo";
    public string environment = "hml";
    public string enrollmentUrl = "https://api.hml.example/v1/ebees/demo/hml/installations";
    public string allowedHost = "api.hml.example";
    [Tooltip("De onde o app pede o desafio de enroll (POST, com o cabecalho X-Demo-User).")]
    public string challengeUrl = "https://api.hml.example/integrity/challenges";
    public string demoUser = "lab";
    // Android: digest SHA-256 (hex) do certificado do app. Liga o detector opt-in app_signer_mismatch; sem ele, uma politica que cita esse sinal
    // trata a operacao sensivel como SIGNALS_MISSING (challenge). Vem de lab-config.json; nunca fica no repositorio.
    public string expectedSignerDigest = "";
    [Tooltip("Base das rotas /lab/* do backend de exemplo.")]
    public string labBase = "https://api.hml.example/lab";
    public string operation = "lab_basica";
    [Tooltip("Endpoint assinado que a API de HML aceita (POST).")]
    public string signedUrl = "https://api.hml.example/v1/ping";

    private SentomaruSdk? _sdk;
    private readonly List<string> _log = new();
    private Vector2 _scroll;
    private bool _busy;
    private byte[] _lastBody = Array.Empty<byte>();
    private Dictionary<string, string>? _lastHeaders;

    // lab-config.json em Application.persistentDataPath (fora do repositorio): mesmos nomes dos campos publicos abaixo.
    // O repositorio traz so lab-config.example.json.
    private void LoadLocalConfig()
    {
        try
        {
            var path = System.IO.Path.Combine(Application.persistentDataPath, "lab-config.json");
            if (System.IO.File.Exists(path)) { JsonUtility.FromJsonOverwrite(System.IO.File.ReadAllText(path), this); Log("Configuracao local carregada (valores nao exibidos)."); }
            else Log("Sem lab-config.json em persistentDataPath; usando os campos do Inspector.");
        }
        catch (Exception e) { Log("lab-config.json invalido: " + e.GetType().Name); }
    }

    private void Start()
    {
        LoadLocalConfig();
        Log("Laboratorio pronto. Comece por Inicializar.");
        foreach (var a in Environment.GetCommandLineArgs()) if ((a == "-labauto" || a == "-labpolicy") && string.IsNullOrEmpty(expectedSignerDigest))
            Log("!!! ATENCAO: expectedSignerDigest vazio. Operacoes normais vao sem a lista de assinantes esperados (E04/E06/E07 podem dar challenge-required por isso). Preencha no lab-config.json. !!!");
        foreach (var a in Environment.GetCommandLineArgs()) { if (a == "-labauto") { _ = RunAll(); break; } if (a == "-labpolicy") { _ = RunBoth(); break; } if (a == "-labgeo") { _ = RunGeoAlert(); break; } }
    }

    private async Task RunBoth() { await RunAll(); await RunPolicyEvents(); }

    // Roteiro completo na ordem do contrato; o servidor decide as recusas esperadas.
    private async Task RunAll()
    {
        var steps = new (string, Func<Task>)[]
        {
            ("Inicializar", Init), ("Estado", State), ("Enroll", Enroll), ("Estado", State), ("Coletar sinais", Signals),
            ("Snapshot RASP", SnapshotRasp), ("Snapshot assinatura trocada", SnapshotWrongSigner), ("Renovar sessao", Renew),
            ("Reatestacao devida", ReattestDue), ("POST assinado valido", SignedOk), ("Corpo adulterado", Tamper),
            ("Replay", Replay), ("Rajada 20", Burst), ("Outro host", WrongHost), ("Rotacionar chave", Rotate),
        };
        var erros = new List<string>(); var na = 0;
        foreach (var (n, f) in steps)
        {
            var r = await Run(n, f);
            if (r == StepOutcome.Erro) erros.Add(n); else if (r == StepOutcome.NaoAplicavel) na++;
        }
        // So OK quando nenhum passo falhou; lista os passos em ERRO e conta os N/A.
        Log(erros.Count == 0 ? "ROTEIRO COMPLETO OK N/A=" + na : "ROTEIRO COMPLETO ERRO passos em ERRO: " + string.Join(", ", erros) + "; N/A=" + na);
    }

    private void Update()
    {
        if (Input.touchCount == 1 && Input.GetTouch(0).phase == TouchPhase.Moved)
            _scroll.y += Input.GetTouch(0).deltaPosition.y * 2f;
    }

    private void OnGUI()
    {
        float s = Mathf.Max(1f, Screen.width / 540f);
        GUI.matrix = Matrix4x4.Scale(new Vector3(s, s, 1f));
        float w = Screen.width / s, h = Screen.height / s;
        var btn = new GUIStyle(GUI.skin.button) { fontSize = 15, wordWrap = true };
        var lbl = new GUIStyle(GUI.skin.label) { fontSize = 12, wordWrap = true };
        GUILayout.BeginArea(new Rect(6, 28, w - 12, h - 34));
        _scroll = GUILayout.BeginScrollView(_scroll, false, false);
        GUI.enabled = !_busy;

        Group("Ciclo de vida", btn, new (string, Func<Task>)[]
        {
            ("Inicializar", Init), ("Estado / motivo de re-enroll", State),
            ("Enroll (desafio)", Enroll), ("Rotacionar chave", Rotate),
            ("Renovar sessao", Renew), ("Reatestacao devida?", ReattestDue),
            ("Resetar (apaga o estado)", Reset), ("Executar roteiro completo", RunAll),
            ("Executar TODOS os eventos das politicas", RunPolicyEvents), ("Validar alerta geografico", RunGeoAlert), ("Executar fumaca D22", Smoke),
        });
        Group("Sinais do aparelho (root/jailbreak, debugger, emulador, hook)", btn, new (string, Func<Task>)[]
        {
            ("Coletar sinais", Signals), ("Snapshot com RASP", SnapshotRasp),
            ("Snapshot: assinatura do app trocada (simula repack)", SnapshotWrongSigner),
        });
        Group("Requisicoes assinadas (servidor decide)", btn, new (string, Func<Task>)[]
        {
            ("POST assinado valido", SignedOk), ("Corpo adulterado apos assinar", Tamper),
            ("Repetir a mesma requisicao (replay)", Replay), ("Rajada de 20 assinadas", Burst),
            ("Assinar para outro host (fora da lista)", WrongHost),
        });
        GUI.enabled = true;

        GUILayout.Label(_busy ? "<executando…>" : " ", lbl);
        var sb = new StringBuilder();
        for (int i = Math.Max(0, _log.Count - 40); i < _log.Count; i++) sb.AppendLine(_log[i]);
        GUILayout.Label(sb.ToString(), lbl);
        GUILayout.EndScrollView();
        GUILayout.EndArea();
    }

    private void Group(string title, GUIStyle btn, (string name, Func<Task> run)[] items)
    {
        GUILayout.Label("<b>" + title + "</b>", new GUIStyle(GUI.skin.label) { fontSize = 13, richText = true, wordWrap = true });
        for (int i = 0; i < items.Length; i += 2)
        {
            GUILayout.BeginHorizontal();
            for (int j = i; j < Math.Min(i + 2, items.Length); j++)
                if (GUILayout.Button(items[j].name, btn, GUILayout.MinHeight(52))) _ = Run(items[j].name, items[j].run);
            GUILayout.EndHorizontal();
        }
    }

    private void Log(string line)
    {
        _log.Add(DateTime.Now.ToString("HH:mm:ss") + " " + line); Debug.Log("SentomaruLab " + line);
        // Copia em arquivo (puxavel com devicectl/adb); so nomes e resultados, como o resto do log.
        try { System.IO.File.AppendAllText(System.IO.Path.Combine(Application.persistentDataPath, "lab.log"), DateTime.UtcNow.ToString("o") + " " + line + "\n"); } catch { }
    }

    private enum StepOutcome { Ok, Erro, NaoAplicavel }

    private async Task<StepOutcome> Run(string name, Func<Task> action)
    {
        _busy = true;
        Log("[inicio] " + name);
        try { await action(); return StepOutcome.Ok; }
        catch (SentomaruException e)
        {
            var m = e.Message ?? ""; Log(name + " -> ERRO " + e.Code + " " + (m.Length > 160 ? m.Substring(0, 160) : m));
            var code = e.Code.ToString();
            // "Outro host" termina em ERRO HostNotAllowed quando o SDK recusa antes de assinar: e o resultado esperado.
            if (name == "Outro host" && code == "HostNotAllowed") return StepOutcome.Ok;
            return code == "Unimplemented" ? StepOutcome.NaoAplicavel : StepOutcome.Erro;
        }
        catch (Exception e) { Log(name + " -> excecao " + e.GetType().Name); return StepOutcome.Erro; }
        finally { _busy = false; }
    }

    private SentomaruSdk Sdk() => _sdk ?? throw new InvalidOperationException("nao inicializado");

    private async Task Init()
    {
        // Regra do laboratorio: so HML. Qualquer outro ambiente e recusado aqui, antes de criar o SDK.
        if (environment != "hml") { Log("Inicializar -> RECUSADO: o laboratorio so roda em hml"); throw new InvalidOperationException("ambiente diferente de hml"); }
        _sdk = SentomaruUnity.Create();
        var baseUrl = enrollmentUrl.EndsWith("/installations") ? enrollmentUrl.Substring(0, enrollmentUrl.Length - "/installations".Length) : enrollmentUrl;
        await _sdk.InitializeAsync(organization, app, environment, enrollmentUrl, new[] { allowedHost },
            renewalUrl: baseUrl + "/sessions", reattestationChallengeUrl: baseUrl + "/reattestations/challenges",
            reattestationSubmitUrl: baseUrl + "/reattestations", reattestationMinIntervalSeconds: 60);
        Log("Inicializar -> OK");
    }

    private async Task State()
    {
        var st = await Sdk().StateAsync();
        var why = await Sdk().ReenrollmentReasonAsync();
        Log("Estado -> " + st + (why != null ? " (motivo de re-enroll: " + why + ")" : ""));
    }

    // Pede um desafio novo ao backend de exemplo. Nunca registra o valor.
    private async Task<EnrollmentChallenge> FetchChallenge()
    {
        using var req = new UnityWebRequest(challengeUrl, "POST") { uploadHandler = new UploadHandlerRaw(Encoding.UTF8.GetBytes("{}")), downloadHandler = new DownloadHandlerBuffer() };
        req.SetRequestHeader("Content-Type", "application/json");
        req.SetRequestHeader("X-Demo-User", demoUser);
        var op = req.SendWebRequest();
        while (!op.isDone) await Task.Yield();
        if (req.responseCode != 201) throw new InvalidOperationException("desafio HTTP " + req.responseCode);
        var json = req.downloadHandler.text;
        string? Field(string name) { var m = System.Text.RegularExpressions.Regex.Match(json, "\"" + name + "\"\\s*:\\s*\"([^\"]+)\""); return m.Success ? m.Groups[1].Value : null; }
        var id = Field("challengeId"); var token = Field("challenge"); var att = Field("attestationChallenge"); var exp = Field("expiresAt");
        if (id == null || token == null || att == null || exp == null) throw new InvalidOperationException("resposta do desafio incompleta");
        Log("Desafio -> HTTP 201 (valores nao exibidos)");
        return EnrollmentChallenge.FromBackendResponse(id, token, att, DateTimeOffset.Parse(exp, System.Globalization.CultureInfo.InvariantCulture));
    }

    private async Task Enroll()
    {
        var r = await Sdk().EnrollAsync(await FetchChallenge());
        Log("Enroll -> OK, chaves da resposta: " + string.Join(",", r.Keys));
    }

    private async Task Rotate()
    {
        var r = await Sdk().RotateAsync(await FetchChallenge());
        Log("Rotacionar -> OK, chaves: " + string.Join(",", r.Keys));
    }

    private async Task Renew() { await Sdk().RenewSessionAsync(); Log("Renovar sessao -> OK"); }
    private async Task ReattestDue() { Log("Reatestacao devida -> " + await Sdk().ReattestationDueAsync()); }
    private async Task Reset() { await Sdk().ResetAsync(); Log("Reset -> OK (proximo enroll cria identidade nova)"); }

    private async Task Signals()
    {
        var l = await Sdk().CollectSignalsAsync();
        Log("Sinais coletados -> " + l.Count + " item(ns)");
    }

    private async Task SnapshotRasp()
    {
        var r = await Sdk().CollectSignalsSnapshotAsync(rasp: true);
        Log("Snapshot RASP -> campos: " + string.Join(",", r.Keys));
        LogDebuggerObservation(r);
    }

    // E04 (lab_basica) may come back challenge-required because a DEVELOPMENT build is debuggable (rule_challenge_debugger). Print only the debugger
    // observation's state words (whitelisted keys, short values): never a signal value.
    private void LogDebuggerObservation(IReadOnlyDictionary<string, object?> snapshot)
    {
        try
        {
            if (!snapshot.TryGetValue("observations", out var raw) || !(raw is System.Collections.IEnumerable list)) return;
            foreach (var o in list)
            {
                if (!(o is System.Collections.IDictionary d)) continue;
                var text = new StringBuilder();
                foreach (System.Collections.DictionaryEntry kv in d)
                    if (kv.Key is string k && kv.Value is string v && v.Length <= 40) text.Append(k).Append('=').Append(v).Append(' ');
                var line = text.ToString();
                if (line.IndexOf("debug", StringComparison.OrdinalIgnoreCase) >= 0) Log("Observacao do depurador/app depuravel -> " + line.Trim() + " | app_debuggable=" + (d.Contains("detail") && d["detail"] is System.Collections.IDictionary dd && dd.Contains("app_debuggable") ? dd["app_debuggable"] : "?") + " | build de desenvolvimento=" + Debug.isDebugBuild);
            }
        }
        catch (Exception e) { Log("Observacao do depurador nao lida: " + e.GetType().Name); }
    }

    private async Task SnapshotWrongSigner()
    {
        var r = await Sdk().CollectSignalsSnapshotAsync(rasp: true, expectedSignerDigests: new[] { new string('0', 64) });
        Log("Snapshot (assinatura esperada errada) -> campos: " + string.Join(",", r.Keys) + " (o sinal de assinatura deve divergir)");
    }

    // Signs `req` and returns EVERY header the SDK produced (signature, signature-input, content-digest, authorization, signals and the signed
    // x-sentomaru-* context headers). A resend must carry all of them: with fewer, the server refuses on the header count (401 proof-invalid)
    // before it looks at the content digest or the nonce, so a replay/tamper test would prove nothing.
    private async Task<Dictionary<string, string>> SignKeepAll(UnityWebRequest req, string op)
    {
        var reply = await Sdk().SignAsync(req.method, req.url, op, req.uploadHandler?.data);
        var all = new Dictionary<string, string>(SignedRequestHeaders.FromReply(reply));
        SignedRequestHeaders.Apply(all, req.SetRequestHeader);
        return all;
    }

    private async Task<long> Post(string url, byte[] body, bool signed, Dictionary<string, string>? reuse = null)
    {
        using var req = new UnityWebRequest(url, "POST") { uploadHandler = new UploadHandlerRaw(body), downloadHandler = new DownloadHandlerBuffer() };
        req.SetRequestHeader("Content-Type", "application/json");
        req.SetRequestHeader("X-Demo-User", demoUser);
        if (reuse != null) foreach (var kv in reuse) req.SetRequestHeader(kv.Key, kv.Value);
        else if (signed) await SentomaruUnityWebRequest.SignAsync(Sdk(), req, operation);
        var op = req.SendWebRequest();
        while (!op.isDone) await Task.Yield();
        var m = System.Text.RegularExpressions.Regex.Match(req.downloadHandler?.text ?? "", "\"code\"\\s*:\\s*\"([A-Za-z0-9_:.-]{1,60})\"");
        _lastCode = m.Success ? " [" + m.Groups[1].Value + "]" : "";   // the code member only, never a value
        return req.responseCode;
    }

    private async Task SignedOk()
    {
        // Assina a MESMA requisicao que envia, guarda os cabecalhos assinados (so os nomes aparecem no log) para replay/adulteracao.
        _lastBody = Encoding.UTF8.GetBytes("{\"lab\":\"ok\"}");
        using var req = new UnityWebRequest(signedUrl, "POST") { uploadHandler = new UploadHandlerRaw(_lastBody), downloadHandler = new DownloadHandlerBuffer() };
        req.SetRequestHeader("Content-Type", "application/json");
        req.SetRequestHeader("X-Demo-User", demoUser);
        _lastHeaders = await SignKeepAll(req, operation);
        var op = req.SendWebRequest();
        while (!op.isDone) await Task.Yield();
        Log("POST assinado -> HTTP " + req.responseCode + " (cabecalhos: " + string.Join(",", _lastHeaders.Keys) + ")");
    }

    private async Task Tamper()
    {
        if (_lastHeaders == null) { Log("Rode antes o POST assinado valido."); return; }
        var altered = Encoding.UTF8.GetBytes("{\"lab\":\"ADULTERADO\"}");
        var code = await Post(signedUrl, altered, signed: false, reuse: _lastHeaders);
        Log("Corpo adulterado com a assinatura antiga -> HTTP " + code + _lastCode + " (esperado: recusa)");
    }

    private async Task Replay()
    {
        if (_lastHeaders == null) { Log("Rode antes o POST assinado valido."); return; }
        var code = await Post(signedUrl, _lastBody, signed: false, reuse: _lastHeaders);
        Log("Mesma requisicao reenviada -> HTTP " + code + _lastCode + " (esperado: recusa por repeticao)");
    }

    private async Task Burst()
    {
        int ok = 0, refused = 0;
        for (int i = 0; i < 20; i++)
        {
            var code = await Post(signedUrl, Encoding.UTF8.GetBytes("{\"lab\":\"burst" + i + "\"}"), signed: true);
            if (code >= 200 && code < 300) ok++; else refused++;
        }
        Log("Rajada de 20 -> " + ok + " aceitas, " + refused + " recusadas");
    }

    private async Task WrongHost()
    {
        var code = await Post("https://example.com/lab", Encoding.UTF8.GetBytes("{}"), signed: true);
        Log("Assinar para host fora da lista -> HTTP " + code + " (esperado: o SDK recusa antes de assinar)");
        throw new InvalidOperationException("assinou-inesperado"); // so chega aqui se o SDK NAO recusou: o roteiro conta como ERRO
    }

    // ---- Eventos de politica -------------------------------------------------------------------------------------
    // Cada passo dispara uma decisao que o Console de HML deve capturar. Registra so o HTTP e o esperado.
    private static string Json(object? v) => v switch
    {
        null => "null",
        bool b => b ? "true" : "false",
        string t => Quote(t),
        System.Collections.IDictionary d => "{" + string.Join(",", Entries(d)) + "}",
        System.Collections.IEnumerable l => "[" + string.Join(",", ListItems(l)) + "]",
        IFormattable n => n.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
        _ => Quote(v.ToString() ?? ""),
    };
    private static IEnumerable<string> Entries(System.Collections.IDictionary d)
    { foreach (System.Collections.DictionaryEntry e in d) yield return Quote(e.Key.ToString() ?? "") + ":" + Json(e.Value); }
    private static IEnumerable<string> ListItems(System.Collections.IEnumerable l) { foreach (var i in l) yield return Json(i); }
    private static string Quote(string t)
    {
        var sb = new StringBuilder("\"");
        foreach (var c in t) { if (c == '"') sb.Append("\\\""); else if (c == '\\') sb.Append("\\\\"); else if (c < 0x20 || c > 0x7E) sb.Append("\\u" + ((int)c).ToString("x4")); else sb.Append(c); }
        return sb.Append('"').ToString();
    }

    // Cabecalho x-sentomaru-signals montado do snapshot (o SDK hibrido ainda nao o monta sozinho: lacuna registrada).
    private async Task<string> SignalsHeader(string[]? wrongSigner = null)
    {
        if (wrongSigner == null && !string.IsNullOrEmpty(expectedSignerDigest)) wrongSigner = new[] { expectedSignerDigest };
        var snap = wrongSigner == null ? await Sdk().CollectSignalsSnapshotAsync(rasp: true)
                                       : await Sdk().CollectSignalsSnapshotAsync(rasp: true, expectedSignerDigests: wrongSigner);
        // O servidor espera o formato do cabecalho dos SDKs nativos: state em MAIUSCULAS, "detail" (o hibrido chama "data"),
        // instantes ISO-8601 em UTC com milissegundos. Converte do mapa que o bridge devolve.
        var obs = new List<object?>();
        if (snap.TryGetValue("observations", out var raw) && raw is System.Collections.IEnumerable items)
            foreach (var it in items)
                if (it is System.Collections.IDictionary m)
                    obs.Add(new Dictionary<string, object?>
                    {
                        ["capabilityId"] = m["capabilityId"], ["version"] = m["version"],
                        ["state"] = (m["state"]?.ToString() ?? "").ToUpperInvariant(), ["source"] = m["source"],
                        ["observedAt"] = Iso(m["observedAt"]),
                        ["detail"] = m.Contains("data") ? m["data"] : new Dictionary<string, object?>(),
                    });
        var d = new Dictionary<string, object?>
        {
            ["catalogVersion"] = "1.22.0", ["collectedAt"] = Iso(snap["collectedAt"]), ["durationMs"] = snap["durationMs"], ["observations"] = obs,
        };
        return Json(d);
    }

    private string _lastCode = "";
    private static string Iso(object? v)
    {
        DateTimeOffset t = v switch
        {
            DateTimeOffset o => o,
            DateTime dt => new DateTimeOffset(dt.ToUniversalTime()),
            long ms => DateTimeOffset.FromUnixTimeMilliseconds(ms),
            double ms => DateTimeOffset.FromUnixTimeMilliseconds((long)ms),
            int ms => DateTimeOffset.FromUnixTimeMilliseconds(ms),
            string str when DateTimeOffset.TryParse(str, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var p) => p,
            _ => DateTimeOffset.UtcNow,
        };
        return t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture);
    }

    private async Task<long> PostOp(string route, string operation, bool signed, string? signals = null, string? operationId = null, string? location = null)
    {
        var body = Encoding.UTF8.GetBytes("{\"lab\":\"" + operation + "\"}");
        using var req = new UnityWebRequest(labBase + "/" + route, "POST") { uploadHandler = new UploadHandlerRaw(body), downloadHandler = new DownloadHandlerBuffer() };
        req.SetRequestHeader("Content-Type", "application/json");
        req.SetRequestHeader("X-Demo-User", demoUser);
        // Lugar declarado: em requisicao assinada vai em `optional` e a assinatura o cobre (integridade em transito, nunca prova de lugar);
        // o proprio SignAsync poe o cabecalho. Sem assinatura, vai como cabecalho comum.
        if (location != null && !signed) req.SetRequestHeader("x-sentomaru-location", location);
        if (signed)
        {
            var opt = new Dictionary<string, string>();
            if (signals != null) opt["x-sentomaru-signals"] = signals;
            if (operationId != null) opt["x-sentomaru-operation-id"] = operationId;
            if (location != null) opt["x-sentomaru-location"] = location;
            await SentomaruUnityWebRequest.SignAsync(Sdk(), req, operation, opt.Count > 0 ? opt : null);
        }
        var op = req.SendWebRequest();
        while (!op.isDone) await Task.Yield();
        var m = System.Text.RegularExpressions.Regex.Match(req.downloadHandler?.text ?? "", "\"code\"\\s*:\\s*\"([A-Za-z0-9_:.-]{1,60})\"");
        _lastCode = m.Success ? " [" + m.Groups[1].Value + "]" : "";
        return req.responseCode;
    }

    // Subconjunto offline do contrato; imprime as linhas que o script de aparelho le (so nome do metodo e resultado).
    private async Task Smoke()
    {
        async Task Step(string method, Func<Task> call)
        {
            try { await call(); Debug.Log("SentomaruSmoke: SMOKE unity " + method + " OK"); }
            catch (SentomaruException e) { Debug.Log("SentomaruSmoke: SMOKE unity " + method + " FAIL " + e.Code); }
            catch (Exception e) { Debug.Log("SentomaruSmoke: SMOKE unity " + method + " FAIL " + e.GetType().Name); }
        }
        await Step("initialize", Init);
        await Step("state", async () => { await Sdk().StateAsync(); });
        await Step("collectSignals", async () => { await Sdk().CollectSignalsAsync(); });
        await Step("collectSignalsSnapshot", async () => { await Sdk().CollectSignalsSnapshotAsync(); });
        await Step("sessionId", async () => { await Sdk().SessionIdAsync(); });
        Debug.Log("SentomaruSmoke: SMOKE unity DONE");
        Log("Fumaca D22 -> concluida (ver o log do aparelho)");
    }

    private async Task Event(string id, string what, string expected, Func<Task<string>> run)
    {
        string got; _lastCode = "";
        try { got = await run(); if (got.StartsWith("HTTP")) got += _lastCode; }
        catch (SentomaruException e) { got = "ERRO " + e.Code; }
        catch (Exception e) { got = "excecao " + e.GetType().Name; }
        Log(id + " " + what + " -> " + got + " (esperado: " + expected + ")");
    }

    // Alerta geografico (regra rule_alert_geo, stage observe): o lugar vai em x-sentomaru-location, coberto pela assinatura. Em observe
    // a regra so conta (rulesMatched no Console); a resposta HTTP nao muda. A avaliacao registra em reasonCodes GEO_COORDINATE_SIGNED
    // (ou GEO_COORDINATE_UNSIGNED, se vier fora da assinatura). O app declara a coordenada; o laboratorio usa pontos fixos. Precisa de um
    // SDK nativo que cubra este cabecalho; um anterior recusa a assinatura (InvalidRequest:HEADER_NAME).
    private async Task RunGeoAlert()
    {
        Log("== ALERTA GEOGRAFICO: area permitida = Sao Paulo, 50 km; confira rule_alert_geo no Console (Politicas/Confianca) ==");
        try
        {
            if (_sdk == null) await Init();
            if (await Sdk().StateAsync() != "Enrolled")
            {
                // Apos reinstalar, o estado pode pedir nova inscricao e o enroll direto recusa (EnrollmentRequired): limpa a identidade e inscreve de novo.
                try { await Enroll(); }
                catch (SentomaruException) { await Sdk().ResetAsync(); await Enroll(); }
            }
        }
        catch (Exception e) { Log("Preparacao falhou: " + (e is SentomaruException se ? se.Code : e.GetType().Name)); }
        await Event("G1", "dentro da area (Sao Paulo)", "200, regra nao casa", async () => "HTTP " + await PostOp("basica", "lab_basica", true, await SignalsHeader(), null, "{\"latitude\":-23.5505,\"longitude\":-46.6333,\"accuracyMeters\":25}"));
        await Event("G2", "fora da area (Toquio)", "200 em observe; rule_alert_geo conta no Console", async () => "HTTP " + await PostOp("basica", "lab_basica", true, await SignalsHeader(), null, "{\"latitude\":35.6762,\"longitude\":139.6503,\"accuracyMeters\":25}"));
        await Event("G3", "fora da area (Lisboa)", "200 em observe; rule_alert_geo conta no Console", async () => "HTTP " + await PostOp("basica", "lab_basica", true, await SignalsHeader(), null, "{\"latitude\":38.7223,\"longitude\":-9.1393,\"accuracyMeters\":25}"));
        await Event("G4", "sem lugar declarado", "200, regra nao casa (GEO_UNKNOWN)", async () => "HTTP " + await PostOp("basica", "lab_basica", true, await SignalsHeader()));
        Log("== fim do alerta geografico: G2 e G3 devem aparecer como regra casada; G1 e G4 nao ==");
    }

    private async Task RunPolicyEvents()
    {
        Log("== EVENTOS DAS POLITICAS: confira cada um no Console de HML (Confianca/Politicas) ==");
        // Pre-requisito: SDK inicializado e aparelho inscrito (o botao se prepara sozinho).
        try
        {
            if (_sdk == null) await Init();
            if (await Sdk().StateAsync() != "Enrolled")
            {
                // Apos reinstalar, o estado pode pedir nova inscricao e o enroll direto recusa (EnrollmentRequired): limpa a identidade e inscreve de novo.
                try { await Enroll(); }
                catch (SentomaruException) { await Sdk().ResetAsync(); await Enroll(); }
            }
        }
        catch (Exception e) { Log("Preparacao falhou: " + (e is SentomaruException se ? se.Code : e.GetType().Name) + "; os eventos abaixo podem falhar"); }
        await Event("E01", "sem prova em operacao ZeroTrust", "401 proof-required", async () => "HTTP " + await PostOp("basica", "lab_basica", false));
        await Event("E02", "telemetria sem prova (Observe)", "200, registrada como desprotegida", async () => "HTTP " + await PostOp("observar", "lab_observar", false));
        await Event("E03", "assinada valida, sem sinais", "200 (allow) ou regra que exige sinais", async () => "HTTP " + await PostOp("basica", "lab_basica", true));
        string? sig = null;
        await Event("E04", "assinada com sinais RASP", "200 em aparelho saudavel; deny se root/debug/emulador", async () => { sig = await SignalsHeader(); return "HTTP " + await PostOp("basica", "lab_basica", true, sig); });
        await Event("E05", "assinatura do app trocada nos sinais (repack)", "403 APP_SIGNING_DIGEST_MISMATCH", async () => "HTTP " + await PostOp("basica", "lab_basica", true, await SignalsHeader(new[] { new string('0', 64) })));
        await Event("E06", "operacao sensivel com sinais", "200 com hardware/App Attest; 403 HARDWARE_ATTESTATION_REQUIRED sem", async () => "HTTP " + await PostOp("sensivel", "lab_sensivel", true, sig ?? await SignalsHeader()));
        await Event("E07", "alto valor (transferir) com sinais", "200 ou challenge conforme a politica", async () => "HTTP " + await PostOp("transferir", "lab_transferir", true, sig ?? await SignalsHeader()));
        var opId = "lab-" + Guid.NewGuid().ToString("N").Substring(0, 12);
        await Event("E08a", "repetivel, 1a admissao", "200 primeiraAdmissao=true", async () => "HTTP " + await PostOp("repetivel", "lab_repetivel", true, null, opId));
        await Event("E08b", "repetivel, mesma operacao (replay legitimo)", "200 primeiraAdmissao=false", async () => "HTTP " + await PostOp("repetivel", "lab_repetivel", true, null, opId));
        await Event("E09", "corpo adulterado apos assinar", "401 assinatura invalida", Tamper2);
        await Event("E10", "mesma requisicao reenviada (replay)", "409 replay", Replay2);
        await Event("E11", "rajada de 20 assinadas", "aceitas; limite do servidor pode recusar", async () => { int ok = 0, no = 0; for (int i = 0; i < 20; i++) { var c = await PostOp("basica", "lab_basica", true); if (c >= 200 && c < 300) ok++; else no++; } return ok + " aceitas, " + no + " recusadas"; });
        await Event("E12", "assinar para host fora da lista", "HostNotAllowed (SDK recusa)", async () => { using var r = new UnityWebRequest("https://example.com/lab", "POST") { uploadHandler = new UploadHandlerRaw(new byte[] { 123, 125 }) }; await SentomaruUnityWebRequest.SignAsync(Sdk(), r, operation); return "assinou (inesperado)"; });
        await Event("E13", "rotacao de chave", "OK, nova chave", async () => { await Sdk().RotateAsync(await FetchChallenge()); return "OK"; });
        await Event("E14", "reset + novo enroll (rotatividade de instalacao) x3", "3 instalacoes novas; regra de volume pode agir", async () =>
        { for (int i = 0; i < 3; i++) { await Sdk().ResetAsync(); await Sdk().EnrollAsync(await FetchChallenge()); } return "3 enrolls OK"; });
        await Event("E15", "reatestacao", "outcome=completed no Android (notNow e refused trazem o motivo); Unimplemented no iOS", async () => SentomaruReattestation.Describe(await Sdk().ReattestAsync()));
        Log("== FIM. Eventos que dependem do aparelho (root, depurador, emulador, hook): ver a lista do roteiro. ==");
    }

    private async Task<string> Tamper2()
    {
        var body = Encoding.UTF8.GetBytes("{\"lab\":\"x\"}");
        using var probe = new UnityWebRequest(labBase + "/basica", "POST") { uploadHandler = new UploadHandlerRaw(body) };
        probe.SetRequestHeader("Content-Type", "application/json");
        var hs = await SignKeepAll(probe, "lab_basica");
        _lastHeaders = hs; _lastBody = body;
        var c = await Post(labBase + "/basica", Encoding.UTF8.GetBytes("{\"lab\":\"ADULTERADO\"}"), signed: false, reuse: hs);
        return "HTTP " + c + _lastCode + " (" + hs.Count + " cabecalhos reenviados)";
    }

    private async Task<string> Replay2()
    {
        var body = Encoding.UTF8.GetBytes("{\"lab\":\"r\"}");
        using var req = new UnityWebRequest(labBase + "/basica", "POST") { uploadHandler = new UploadHandlerRaw(body), downloadHandler = new DownloadHandlerBuffer() };
        req.SetRequestHeader("Content-Type", "application/json"); req.SetRequestHeader("X-Demo-User", demoUser);
        var hs = await SignKeepAll(req, "lab_basica");
        var op = req.SendWebRequest(); while (!op.isDone) await Task.Yield();
        var first = req.responseCode;
        var second = await Post(labBase + "/basica", body, signed: false, reuse: hs);
        return "1a HTTP " + first + ", reenvio HTTP " + second + _lastCode + " (" + hs.Count + " cabecalhos reenviados)";
    }
}

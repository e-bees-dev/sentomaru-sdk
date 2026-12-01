using Sentomaru.Hybrid;
using Sentomaru.Hybrid.Maui.Lab.Core;
using Xunit;

namespace Sentomaru.Hybrid.Maui.Lab.Core.Tests;

public class EventLabTests
{
    private static async Task Ready(EventLab lab) { await lab.PressAsync("inicializar"); await lab.PressAsync("enroll"); }

    // ---- botao -> chamada ------------------------------------------------------------------------------------------------
    public static IEnumerable<object[]> Mapping() => new[]
    {
        new object[] { "estado", "state,reenrollmentReason" },
        new object[] { "rotacionar", "rotate" },
        new object[] { "renovar", "renewSession" },
        new object[] { "reatestacao-devida", "reattestationDue" },
        new object[] { "resetar", "reset" },
        new object[] { "coletar-sinais", "collectSignals" },
        new object[] { "snapshot-rasp", "collectSignalsSnapshot" },
        new object[] { "snapshot-assinatura-trocada", "collectSignalsSnapshot" },
        new object[] { "post-assinado", "sign" },
    };

    [Theory, MemberData(nameof(Mapping))]
    public async Task Button_calls_the_expected_native_methods(string id, string expected)
    {
        var r = Rig.Make();
        await Ready(r.Lab);
        r.Native.Calls.Clear();
        await r.Lab.PressAsync(id);
        Assert.Equal(expected.Split(','), r.Native.Methods.Where(m => m is not "state" || expected.Contains("state")).ToArray());
    }

    [Fact]
    public async Task Initialize_sends_the_derived_urls_and_the_allowed_host_only()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("inicializar");
        var args = Assert.Single(r.Native.Calls).Args;
        Assert.Equal("hml", args["environment"]);
        Assert.Equal("https://hml.example/android/integrity/v1/poc-eval/lab-android/hml/sessions", args["renewalUrl"]);
        Assert.Equal("https://hml.example/android/integrity/v1/poc-eval/lab-android/hml/reattestations/challenges", args["reattestationChallengeUrl"]);
        Assert.Equal("https://hml.example/android/integrity/v1/poc-eval/lab-android/hml/reattestations", args["reattestationSubmitUrl"]);
        Assert.Equal(new[] { "hml.example" }, (IEnumerable<string>)args["allowedHosts"]!);
    }

    [Fact]
    public async Task Snapshot_with_wrong_signer_passes_64_zeros_and_rasp()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("inicializar");
        await r.Lab.PressAsync("snapshot-assinatura-trocada");
        var args = r.Native.Calls.Last().Args;
        Assert.Equal(true, args["rasp"]);
        Assert.Equal(new[] { new string('0', 64) }, (IEnumerable<string>)args["expectedSignerDigests"]!);
    }

    [Fact]
    public async Task Every_button_has_a_unique_id_and_the_four_groups_exist()
    {
        var r = Rig.Make();
        Assert.Equal(r.Lab.Buttons.Count, r.Lab.Buttons.Select(b => b.Id).Distinct().Count());
        Assert.Equal(4, r.Lab.Buttons.Select(b => b.Group).Distinct().Count());
        Assert.All(new[] { "roteiro-completo", "politicas", "fumaca-d22", "rajada-20", "outro-host", "replay", "corpo-adulterado" }, id => Assert.Contains(r.Lab.Buttons, b => b.Id == id));
        await Task.CompletedTask;
    }

    // ---- enroll: desafio objeto ---------------------------------------------------------------------------------------
    [Fact]
    public async Task Enroll_fetches_the_challenge_with_demo_user_and_passes_an_object()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("inicializar");
        await r.Lab.PressAsync("enroll");
        var req = Assert.Single(r.Http.Requests);
        Assert.Equal("https://hml.example/android/integrity/challenges", req.Url);
        Assert.Equal("lab", req.Headers["X-Demo-User"]);
        var challenge = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object?>>(r.Native.Calls.Single(c => c.Method == "enroll").Args["challenge"]);
        Assert.Equal(new[] { "attestationChallengeB64", "expiresAtEpochMs", "id", "token" }, challenge.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());
        Assert.Equal("c-1", challenge["id"]);
        Assert.Equal(DateTimeOffset.Parse("2026-11-18T12:00:00Z").ToUnixTimeMilliseconds(), challenge["expiresAtEpochMs"]);
    }

    [Fact]
    public void Challenge_accepts_iso_or_epoch_milliseconds()
    {
        Assert.Equal(1_800_000_000_000, EventLab.ParseChallenge("{\"challengeId\":\"a\",\"challenge\":\"b\",\"attestationChallenge\":\"c\",\"expiresAt\":1800000000000}").ExpiresAtEpochMs);
        Assert.Equal(1_800_000_000_000, EventLab.ParseChallenge("{\"challengeId\":\"a\",\"challenge\":\"b\",\"attestationChallenge\":\"c\",\"expiresAt\":\"1800000000000\"}").ExpiresAtEpochMs);
        Assert.Equal(1_767_225_600_000, EventLab.ParseChallenge("{\"challengeId\":\"a\",\"challenge\":\"b\",\"attestationChallenge\":\"c\",\"expiresAt\":\"2026-01-01T00:00:00Z\"}").ExpiresAtEpochMs);
        Assert.Throws<LabFailure>(() => EventLab.ParseChallenge("{\"challengeId\":\"a\"}"));
        Assert.Throws<LabFailure>(() => EventLab.ParseChallenge("\"just-a-string\""));
    }

    [Fact]
    public async Task Challenge_refused_by_the_server_is_an_error_line_without_the_body()
    {
        var r = Rig.Make();
        r.Http.Handler = _ => new LabHttpResponse(503, "{\"detail\":\"" + Secrets.Token + "\"}");
        await r.Lab.PressAsync("inicializar");
        await r.Lab.PressAsync("enroll");
        Assert.Equal("SentomaruLab enroll ERRO DesafioHttp desafio HTTP 503", r.Log.All().Last());
    }

    // ---- so HML -------------------------------------------------------------------------------------------------------
    [Theory, InlineData("prod"), InlineData("production"), InlineData("HML")]
    public async Task Non_hml_environment_is_refused_before_the_sdk_is_created(string environment)
    {
        var json = Rig.ConfigJson.Replace("\"environment\":\"hml\"", "\"environment\":\"" + environment + "\"");
        var r = Rig.Make(json);
        await r.Lab.PressAsync("inicializar");
        await r.Lab.PressAsync("fumaca-d22");
        await r.Lab.PressAsync("politicas");
        Assert.Equal(0, r.Created());
        Assert.False(r.Lab.SdkCreated);
        Assert.Empty(r.Native.Calls);
        Assert.Empty(r.Http.Requests);
        Assert.Contains("SentomaruLab inicializar ERRO RecusadoNaoHml o laboratorio so roda em hml", r.Log.All());
    }

    [Fact]
    public async Task Urls_outside_the_allowed_host_or_without_https_are_refused()
    {
        var r = Rig.Make(Rig.ConfigJson.Replace("https://hml.example/android/lab", "http://hml.example/android/lab"));
        await r.Lab.PressAsync("inicializar");
        Assert.Equal(0, r.Created());
        Assert.Contains(r.Log.All(), l => l.Contains("ERRO ConfigInvalida"));
        var other = Rig.Make(Rig.ConfigJson.Replace("https://hml.example/android/integrity/challenges", "https://other.example/c"));
        await other.Lab.PressAsync("inicializar");
        Assert.Equal(0, other.Created());
    }

    [Fact]
    public async Task Without_config_buttons_answer_SemConfig()
    {
        var r = Rig.Make(null);
        await r.Lab.PressAsync("inicializar");
        Assert.Equal("SentomaruLab inicializar ERRO SemConfig lab-config.json ausente", r.Log.All().Single());
        Assert.Equal(0, r.Created());
    }

    // ---- log ------------------------------------------------------------------------------------------------------------
    [Fact]
    public async Task One_line_per_button_with_the_agreed_format()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("inicializar");
        await r.Lab.PressAsync("estado");
        await r.Lab.PressAsync("enroll");
        await r.Lab.PressAsync("reatestacao-devida");
        await r.Lab.PressAsync("coletar-sinais");
        Assert.Equal(new[]
        {
            "SentomaruLab inicializar OK",
            "SentomaruLab estado OK estado=NotEnrolled",
            "SentomaruLab enroll OK campos=installationId,keyId,sessionId,hardwareStatus,attestationStatus",
            "SentomaruLab reatestacao-devida OK devida=false",
            "SentomaruLab coletar-sinais OK itens=2",
        }, r.Log.All());
        Assert.All(r.Sink.Writes, w => Assert.Equal("SentomaruLab", w.Tag));
    }

    [Fact]
    public async Task A_native_failure_is_logged_with_its_stable_code()
    {
        var r = Rig.Make();
        r.Native.Fail = m => m == "renewSession" ? new SentomaruException("RenewalBackoff", "RenewalBackoff") : null;
        await r.Lab.PressAsync("inicializar");
        await r.Lab.PressAsync("renovar");
        Assert.Equal("SentomaruLab renovar ERRO RenewalBackoff", r.Log.All().Last());
    }

    [Fact]
    public async Task Whole_run_never_logs_a_secret_value()
    {
        var r = Rig.Make();
        await r.Lab.RunTriggerAsync(LabTrigger.Policy);
        await r.Lab.PressAsync("fumaca-d22");
        var text = string.Join("\n", r.Log.All()) + "\n" + string.Join("\n", r.Sink.Writes.Select(w => w.Tag + " " + w.Message));
        Assert.True(r.Log.All().Count > 30);
        foreach (var secret in Secrets.All) Assert.DoesNotContain(secret, text);
    }

    [Theory]
    [InlineData("sessionId=9b2e4c1a-77d3-4f10-8a5e-0c6f1d2b3a49")]
    [InlineData("Bearer abc.def.ghi")]
    [InlineData("chave a3f1c2d4e5b60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90 fim")]
    [InlineData("sig1=:MEUCIQDk2m0h7Yw3d1pRz9XvB5nJq8Lc4aTe6UfGhOiKjNl=:")]
    [InlineData("token: tok_9f8e7d6c5b4a39281706f5e4d3c2b1a0")]
    public void Redact_hides_values_that_look_secret(string text)
    {
        var redacted = LabLog.Redact(text);
        Assert.Contains("[oculto]", redacted);
        Assert.DoesNotContain("9b2e4c1a", redacted);
        Assert.DoesNotContain("a3f1c2d4", redacted);
        Assert.DoesNotContain("MEUCIQ", redacted);
        Assert.DoesNotContain("tok_9f8e", redacted);
    }

    [Theory]
    [InlineData("E05 HTTP 403 [APP_SIGNING_DIGEST_MISMATCH] (esperado: 403 APP_SIGNING_DIGEST_MISMATCH)")]
    [InlineData("E06 HTTP 403 [HARDWARE_ATTESTATION_REQUIRED]")]
    [InlineData("E01 HTTP 401 [proof-required]")]
    public void Redact_keeps_error_codes(string text) => Assert.Equal(text, LabLog.Redact(text));

    [Fact]
    public void Log_keeps_the_last_40_lines_for_the_screen()
    {
        var log = new LabLog();
        for (var i = 0; i < 100; i++) log.Lab("linha" + i);
        var recent = log.Recent(40);
        Assert.Equal(40, recent.Count);
        Assert.Equal("SentomaruLab linha99", recent[^1]);
        Assert.Equal(100, log.All().Count);
    }

    [Fact]
    public void File_sink_appends_to_lab_log()
    {
        var path = Path.Combine(Path.GetTempPath(), "lab-" + Guid.NewGuid().ToString("N") + ".log");
        try
        {
            var log = new LabLog(new FileLabSink(path));
            log.Lab("estado OK");
            log.Smoke("SMOKE maui DONE");
            Assert.Equal(new[] { "SentomaruLab estado OK", "SentomaruSmoke: SMOKE maui DONE" }, File.ReadAllLines(path));
        }
        finally { File.Delete(path); }
    }

    // ---- requisicoes assinadas --------------------------------------------------------------------------------------------
    [Fact]
    public async Task Signed_post_signs_the_exact_bytes_it_sends_and_replay_reuses_the_same_headers()
    {
        var r = Rig.Make();
        await Ready(r.Lab);
        r.Http.Requests.Clear();
        await r.Lab.PressAsync("post-assinado");
        await r.Lab.PressAsync("corpo-adulterado");
        await r.Lab.PressAsync("replay");
        var sign = r.Native.Calls.Single(c => c.Method == "sign").Args;
        Assert.Equal("POST", sign["method"]);
        var signedBody = (byte[])sign["body"]!;
        var sent = r.Http.Requests[0];
        Assert.Equal(signedBody, sent.Body);
        Assert.Equal(Secrets.SignatureValue, sent.Headers["Signature"]);
        Assert.NotEqual(sent.Body, r.Http.Requests[1].Body);          // adulterado: outro corpo, mesma assinatura
        Assert.Equal(sent.Headers["Signature"], r.Http.Requests[1].Headers["Signature"]);
        Assert.Equal(sent.Body, r.Http.Requests[2].Body);              // replay: tudo igual
        Assert.Equal(sent.Headers["Content-Digest"], r.Http.Requests[2].Headers["Content-Digest"]);
    }

    [Fact]
    public async Task Tamper_and_replay_ask_for_a_valid_post_first()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("corpo-adulterado");
        await r.Lab.PressAsync("replay");
        Assert.All(r.Log.All(), l => Assert.Contains("ERRO SemRequisicao", l));
    }

    [Fact]
    public async Task Signals_header_is_built_from_the_snapshot_signed_in_optional_and_sent_unchanged()
    {
        var r = Rig.Make();
        await Ready(r.Lab);
        r.Http.Requests.Clear(); r.Native.Calls.Clear();
        await r.Lab.PressAsync("politicas");
        // E04 (4o POST a /lab): assinado com sinais
        var e04 = r.Http.Requests.Where(q => q.Url.EndsWith("/lab/basica", StringComparison.Ordinal)).ElementAt(2);
        var header = e04.Headers[SignalsHeader.Name];
        Assert.StartsWith("{\"catalogVersion\":", header);
        Assert.Contains("\"state\":\"DETECTED\"", header);
        var signCall = r.Native.Calls.Where(c => c.Method == "sign").ElementAt(2).Args;
        var optional = Assert.IsAssignableFrom<IReadOnlyDictionary<string, string>>(signCall["optional"]);
        Assert.Equal(header, optional[SignalsHeader.Name]);
    }

    [Fact]
    public async Task Wrong_host_is_refused_by_the_sdk_before_anything_is_sent()
    {
        var r = Rig.Make();
        await Ready(r.Lab);
        r.Native.Fail = m => m == "sign" ? new SentomaruException("HostNotAllowed", "HostNotAllowed") : null;
        r.Http.Requests.Clear();
        await r.Lab.PressAsync("outro-host");
        Assert.Equal("SentomaruLab outro-host ERRO HostNotAllowed", r.Log.All().Last());
        Assert.Empty(r.Http.Requests);
    }

    [Fact]
    public async Task Burst_sends_20_and_counts()
    {
        var r = Rig.Make();
        await Ready(r.Lab);
        var n = 0;
        r.Http.Handler = _ => new LabHttpResponse(++n <= 15 ? 200 : 429, "{}");
        await r.Lab.PressAsync("rajada-20");
        Assert.Equal("SentomaruLab rajada-20 OK 15 aceitas, 5 recusadas", r.Log.All().Last());
    }

    // ---- E01-E15 --------------------------------------------------------------------------------------------------------
    [Fact]
    public async Task Policy_events_run_E01_to_E15_in_order_after_auto_init_and_enroll()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("politicas");
        var ids = r.Log.All().Select(l => l.Split(' ')).Where(p => p.Length > 1 && System.Text.RegularExpressions.Regex.IsMatch(p[1], @"^E\d\d[ab]?$")).Select(p => p[1]).ToArray();
        Assert.Equal(new[] { "E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08a", "E08b", "E09", "E10", "E11", "E12", "E13", "E14", "E15" }, ids);
        Assert.Equal(new[] { "initialize", "state" }, r.Native.Methods.Take(2));
        Assert.Contains("enroll", r.Native.Methods);
        Assert.Contains(r.Log.All(), l => l == "SentomaruLab inicializar OK");
        Assert.Contains(r.Log.All(), l => l.StartsWith("SentomaruLab enroll OK"));
    }

    [Fact]
    public async Task Policy_events_hit_the_documented_routes_and_modes()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("politicas");
        var posts = r.Http.Requests.Where(q => q.Url.Contains("/lab/", StringComparison.Ordinal)).ToList();
        Assert.Equal(new[] { "basica", "observar", "basica", "basica", "basica", "sensivel", "transferir", "repetivel", "repetivel", "basica", "basica", "basica" },
            posts.Take(12).Select(q => q.Url.Substring(q.Url.LastIndexOf('/') + 1)).ToArray());
        Assert.False(posts[0].Headers.ContainsKey("Signature"));     // E01 sem prova
        Assert.False(posts[1].Headers.ContainsKey("Signature"));     // E02 sem prova
        Assert.True(posts[2].Headers.ContainsKey("Signature"));      // E03 assinada
        Assert.False(posts[2].Headers.ContainsKey(SignalsHeader.Name));
        Assert.True(posts[3].Headers.ContainsKey(SignalsHeader.Name));
        // E08a/b: mesmo id de operacao
        Assert.Equal(posts[7].Headers["x-sentomaru-operation-id"], posts[8].Headers["x-sentomaru-operation-id"]);
        // E05: assinatura esperada errada vai no snapshot
        var snaps = r.Native.Calls.Where(c => c.Method == "collectSignalsSnapshot").ToList();
        Assert.Contains(snaps, s => s.Args["expectedSignerDigests"] is IEnumerable<string> d && d.Single() == new string('0', 64));
        // E14 = 3 resets + 3 enrolls; E13 = rotate; E15 = reattest
        Assert.Equal(1, r.Native.Methods.Count(m => m == "rotate"));
        Assert.Equal(3, r.Native.Methods.Count(m => m == "reset"));
        Assert.Equal("reattest", r.Native.Methods.Last());
    }

    private const string SignerDigest = "078af1bc8383ba1177988d23dfa4321dddf77f8b1d256967e069e12c1e5411f2";

    private static IReadOnlyList<string>? Expected(IReadOnlyDictionary<string, object?> args) =>
        args.TryGetValue("expectedSignerDigests", out var v) && v is IEnumerable<string> d ? d.ToList() : null;

    [Fact]
    public async Task Normal_operations_pass_the_configured_signer_digest_and_only_E05_uses_zeros()
    {
        var r = Rig.Make(Rig.ConfigJson.Replace("\"labBase\"", "\"expectedSignerDigest\":\"" + SignerDigest.ToUpperInvariant() + "\",\"labBase\""));
        await r.Lab.PressAsync("politicas");
        var snaps = r.Native.Calls.Where(c => c.Method == "collectSignalsSnapshot").Select(c => Expected(c.Args)).ToList();
        // E04, E05, E06, E07 pedem sinais: tres com o digest do lab-config (minusculo), um com zeros
        Assert.Equal(3, snaps.Count(d => d != null && d.Single() == SignerDigest));
        Assert.Equal(1, snaps.Count(d => d != null && d.Single() == new string('0', 64)));
        Assert.DoesNotContain(snaps, d => d == null);
    }

    [Fact]
    public async Task Without_expectedSignerDigest_normal_operations_keep_sending_no_list()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("politicas");
        var snaps = r.Native.Calls.Where(c => c.Method == "collectSignalsSnapshot").Select(c => Expected(c.Args)).ToList();
        Assert.Equal(1, snaps.Count(d => d != null));
        Assert.Equal(new string('0', 64), snaps.Single(d => d != null)!.Single());
    }

    [Fact]
    public async Task Snapshot_button_passes_the_configured_signer_digest()
    {
        var r = Rig.Make(Rig.ConfigJson.Replace("\"labBase\"", "\"expectedSignerDigest\":\"" + SignerDigest + "\",\"labBase\""));
        await Ready(r.Lab);
        r.Native.Calls.Clear();
        await r.Lab.PressAsync("snapshot-rasp");
        Assert.Equal(SignerDigest, Expected(r.Native.Calls.Single(c => c.Method == "collectSignalsSnapshot").Args)!.Single());
    }

    [Theory]
    [InlineData("\"expectedSignerDigest\":\"abc\",")]
    [InlineData("\"expectedSignerDigest\":\"zz61445520 5e0a560a442b13eb2363a0d83e084ec88aa5e540cc0zzzzzzzzzzzzzzz\",")]
    public void Invalid_expectedSignerDigest_is_ignored(string field)
    {
        Assert.Null(LabConfig.Parse(Rig.ConfigJson.Replace("\"labBase\"", field + "\"labBase\"")).ExpectedSignerDigest);
    }

    [Fact]
    public async Task Policy_event_line_carries_status_server_code_and_expected()
    {
        var r = Rig.Make();
        r.Http.Handler = q => q.Url.EndsWith("/integrity/challenges", StringComparison.Ordinal)
            ? new LabHttpResponse(201, "{\"challengeId\":\"c\",\"challenge\":\"t\",\"attestationChallenge\":\"a\",\"expiresAt\":1800000000000}")
            : q.Headers.ContainsKey("Signature") ? new LabHttpResponse(403, "{\"code\":\"APP_SIGNING_DIGEST_MISMATCH\"}") : new LabHttpResponse(401, "{\"code\":\"proof-required\"}");
        await r.Lab.PressAsync("politicas");
        Assert.Contains("SentomaruLab E01 HTTP 401 [proof-required] (esperado: 401 proof-required)", r.Log.All());
        Assert.Contains("SentomaruLab E05 HTTP 403 [APP_SIGNING_DIGEST_MISMATCH] (esperado: 403 APP_SIGNING_DIGEST_MISMATCH)", r.Log.All());
    }

    [Fact]
    public async Task Policy_events_stop_at_the_first_environment_failure()
    {
        var r = Rig.Make();
        r.Http.Handler = q => q.Url.Contains("/lab/", StringComparison.Ordinal) && !q.Headers.ContainsKey("Signature") && q.Url.EndsWith("/observar", StringComparison.Ordinal)
            ? throw new LabNetworkException("rede: HttpRequestException")
            : q.Url.EndsWith("/integrity/challenges", StringComparison.Ordinal) ? new LabHttpResponse(201, "{\"challengeId\":\"c\",\"challenge\":\"t\",\"attestationChallenge\":\"a\",\"expiresAt\":1800000000000}") : new LabHttpResponse(200, "{}");
        await r.Lab.PressAsync("politicas");
        var lines = r.Log.All();
        Assert.Contains(lines, l => l.StartsWith("SentomaruLab E02 ERRO Rede"));
        Assert.DoesNotContain(lines, l => l.StartsWith("SentomaruLab E03"));
        Assert.Contains(lines, l => l == "SentomaruLab politicas ERRO Parou falha de ambiente");
    }

    [Fact]
    public async Task Policy_events_stop_when_enroll_is_refused()
    {
        var r = Rig.Make();
        r.Native.Fail = m => m == "enroll" ? new SentomaruException("ChallengeRejected") : null;
        await r.Lab.PressAsync("politicas");
        Assert.Contains("SentomaruLab enroll ERRO ChallengeRejected", r.Log.All());
        Assert.DoesNotContain(r.Log.All(), l => l.StartsWith("SentomaruLab E01"));
    }

    // ---- fumaca D22 ---------------------------------------------------------------------------------------------------------
    [Fact]
    public async Task Smoke_prints_the_protocol_lines_the_device_script_reads()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("fumaca-d22");
        var smoke = r.Sink.Writes.Where(w => w.Tag == "SentomaruSmoke").Select(w => w.Message).ToArray();
        Assert.Equal(new[]
        {
            "SMOKE maui initialize OK", "SMOKE maui state OK", "SMOKE maui collectSignals OK",
            "SMOKE maui collectSignalsSnapshot OK", "SMOKE maui sessionId OK", "SMOKE maui DONE",
        }, smoke);
        Assert.Empty(r.Http.Requests);   // offline: nada de rede
        Assert.Equal("SentomaruLab fumaca-d22 OK metodos=5", r.Log.All().Last());
    }

    [Fact]
    public async Task Smoke_reports_FAIL_with_the_code_and_still_finishes()
    {
        var r = Rig.Make();
        r.Native.Fail = m => m == "collectSignals" ? new SentomaruException("ChannelError") : null;
        await r.Lab.PressAsync("fumaca-d22");
        var smoke = r.Sink.Writes.Where(w => w.Tag == "SentomaruSmoke").Select(w => w.Message).ToArray();
        Assert.Contains("SMOKE maui collectSignals FAIL ChannelError", smoke);
        Assert.Equal("SMOKE maui DONE", smoke[^1]);
    }

    // ---- roteiro e disparo sem toque ---------------------------------------------------------------------------------------
    [Fact]
    public async Task Full_script_runs_the_steps_in_contract_order()
    {
        var r = Rig.Make();
        await r.Lab.PressAsync("roteiro-completo");
        var steps = r.Log.All().Select(l => l.Split(' ')[1]).ToArray();
        Assert.Equal(new[] { "inicializar", "estado", "enroll", "estado", "coletar-sinais", "snapshot-rasp", "snapshot-assinatura-trocada", "renovar",
            "reatestacao-devida", "post-assinado", "corpo-adulterado", "replay", "rajada-20", "outro-host", "rotacionar", "roteiro-completo" }, steps);
    }

    [Fact]
    public async Task Full_script_summary_is_ok_only_without_a_step_in_error()
    {
        var good = Rig.Make();
        good.Native.Fail = m => m == "sign" && good.Native.Calls.Last().Args.Values.Any(v => v is string t && t.Contains("example.com")) ? new SentomaruException("HostNotAllowed", "HostNotAllowed") : null;
        await good.Lab.PressAsync("roteiro-completo");
        Assert.Matches(@"^SentomaruLab roteiro-completo OK .*N/A=\d+", good.Log.All().Last());
        var bad = Rig.Make();
        bad.Native.Fail = m => m == "renewSession" ? new SentomaruException("RenewalBackoff", "RenewalBackoff") : null;
        await bad.Lab.PressAsync("roteiro-completo");
        var last = bad.Log.All().Last();
        Assert.StartsWith("SentomaruLab roteiro-completo ERRO", last);
        Assert.Contains("passos em ERRO: renovar", last);
        Assert.Matches(@"N/A=\d+", last);
    }

    [Theory, InlineData("auto", LabTrigger.Auto), InlineData("policy", LabTrigger.Policy), InlineData(null, LabTrigger.None), InlineData("outro", LabTrigger.None)]
    public void Intent_extra_maps_to_a_trigger(string? extra, LabTrigger expected) => Assert.Equal(expected, LabTriggerParser.FromIntentExtra(extra));

    [Fact]
    public void Launch_arguments_map_to_a_trigger()
    {
        Assert.Equal(LabTrigger.Auto, LabTriggerParser.FromArguments(new[] { "app", "-labauto" }));
        Assert.Equal(LabTrigger.Policy, LabTriggerParser.FromArguments(new[] { "-labauto", "-labpolicy" }));
        Assert.Equal(LabTrigger.None, LabTriggerParser.FromArguments(null));
        Assert.Equal("labmode", LabTriggerParser.IntentExtra);
    }

    [Fact]
    public async Task Auto_trigger_runs_the_script_without_policy_events_and_policy_trigger_runs_both()
    {
        var auto = Rig.Make();
        await auto.Lab.RunTriggerAsync(LabTrigger.Auto);
        Assert.Contains("SentomaruLab disparo auto", auto.Log.All());
        Assert.Contains(auto.Log.All(), l => l.StartsWith("SentomaruLab roteiro-completo"));
        Assert.DoesNotContain(auto.Log.All(), l => l.StartsWith("SentomaruLab E01"));
        var policy = Rig.Make();
        await policy.Lab.RunTriggerAsync(LabTrigger.Policy);
        Assert.Contains(policy.Log.All(), l => l.StartsWith("SentomaruLab E15"));
        var none = Rig.Make();
        await none.Lab.RunTriggerAsync(LabTrigger.None);
        Assert.Empty(none.Log.All());
    }

    // ---- configuracao ------------------------------------------------------------------------------------------------------------
    [Fact]
    public void Example_config_parses_and_passes_the_hml_rules()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Sentomaru.Hybrid.Maui.Lab", "lab-config.example.json"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var path = Path.Combine(dir!.FullName, "Sentomaru.Hybrid.Maui.Lab", "lab-config.example.json");
        var config = LabConfig.Parse(File.ReadAllText(path));
        config.EnsureHmlOnly();
        Assert.Equal("hml", config.Environment);
        Assert.EndsWith(".example", config.AllowedHost);   // so valores de exemplo no repositorio
        // o servidor avalia /lab/basica com a operacao lab_basica; concluir_pedido da 403 operation-context
        Assert.Equal("lab_basica", config.Operation);
        Assert.EndsWith("/lab/basica", config.SignedUrl);
        Assert.Contains("lab-config.json", File.ReadAllText(Path.Combine(dir.FullName, "Sentomaru.Hybrid.Maui.Lab", ".gitignore")));
    }

    [Fact]
    public void Config_requires_its_fields_and_valid_json()
    {
        Assert.Throws<LabConfigException>(() => LabConfig.Parse("not json"));
        Assert.Throws<LabConfigException>(() => LabConfig.Parse("[]"));
        Assert.Throws<LabConfigException>(() => LabConfig.Parse("{\"organization\":\"x\"}"));
    }

    // ---- utilitarios (sealed* e reattestIfDue), fora de E01-E15 ----------------------------------------------------------
    [Fact]
    public async Task Utility_buttons_call_the_contract_methods_log_only_names_and_sizes_and_stay_out_of_the_scripts()
    {
        var r = Rig.Make();
        var ids = new[] { "selado-configurar", "selado-bytes", "selado-texto", "reatestar-se-devido" };
        Assert.Equal(ids, r.Lab.Buttons.Where(b => b.Group == "Utilitarios").Select(b => b.Id));
        await r.Lab.PressAsync("inicializar");
        r.Native.Calls.Clear();
        foreach (var id in ids) await r.Lab.PressAsync(id);
        Assert.Equal(new[] { "sealedConfigure", "sealedLoad", "sealedString", "reattestIfDue" }, r.Native.Methods);
        Assert.Equal(false, r.Native.Calls[0].Args["allowPlainFallback"]);
        Assert.Equal("lab_sealed", r.Native.Calls[1].Args["key"]);
        var text = string.Join("\n", r.Log.All());
        Assert.Contains("bytes=3", text);
        Assert.Contains("caracteres=3", text);
        Assert.Contains("outcome=notNow (not_due)", text);
        Assert.Contains("sem fallback em texto simples", text);
        r.Native.Calls.Clear();
        await r.Lab.PressAsync("roteiro-completo");
        Assert.DoesNotContain(r.Native.Methods, m => m is "sealedConfigure" or "sealedLoad" or "sealedString" or "reattestIfDue");
    }

    [Fact]
    public async Task The_sealed_key_comes_from_lab_config()
    {
        var r = Rig.Make(Rig.ConfigJson.Replace("\"labBase\"", "\"sealedKey\":\"meu_ativo\",\"labBase\""));
        await r.Lab.PressAsync("inicializar");
        await r.Lab.PressAsync("selado-texto");
        Assert.Equal("meu_ativo", r.Native.Calls.Last(c => c.Method == "sealedString").Args["key"]);
    }

    // ---- 28/11: motivo da recusa do enroll (422 hardware-not-proven) ----------------------------------------------------
    [Theory]
    [InlineData("ServerRejected:INVALID attestation-reason=app_id_mismatch server-code=hardware-not-proven", "attestation-reason=app_id_mismatch server-code=hardware-not-proven")]
    [InlineData("ServerRejected:INVALID server-code=hardware-not-proven", "server-code=hardware-not-proven")]
    [InlineData("ServerRejected:INVALID attestation-reason=Call-0800 server-code=hardware-not-proven", "server-code=hardware-not-proven")]
    [InlineData("ServerRejected:INVALID", "")]
    public void Rejection_detail_keeps_only_the_two_bounded_tokens(string message, string expected)
        => Assert.Equal(expected, EventLab.RejectionDetail(message));

    [Fact]
    public async Task A_refused_enroll_prints_the_attestation_reason_and_the_server_code()
    {
        var r = Rig.Make();
        r.Native.Fail = m => m == "enroll"
            ? new SentomaruException("ServerRejected:INVALID", "ServerRejected:INVALID attestation-reason=app_id_mismatch server-code=hardware-not-proven") : null;
        await r.Lab.PressAsync("inicializar");
        await r.Lab.PressAsync("enroll");
        Assert.Contains(r.Sink.Writes, w => w.Message.Contains("enroll ERRO ServerRejected:INVALID") && w.Message.EndsWith("attestation-reason=app_id_mismatch server-code=hardware-not-proven"));
    }
}

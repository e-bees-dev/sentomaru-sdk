using System.Text.Json;
using Xunit;

namespace Sentomaru.Hybrid.Tests;

/// <summary>
/// w221-5 (#833, #840): hybrid-bridge-v1 1.1, the transaction signature, the offline chain and the geography header in the C# facade (the
/// .NET MAUI layer). Host tests only: the facade runs over <see cref="TextChannelNativeSentomaru"/> with a fake transport that answers like
/// `SentomaruTextBridge.call` (JSON in, JSON out, bytes as canonical Base64). Nothing is signed or shown: the screen, the key and the seal are
/// the Android core's and have no proof here.
/// </summary>
public class BridgeExtensionsTests
{
    private static readonly byte[] Bytes = { 0, 255, 16, 7 };
    private static readonly string BytesBase64 = Convert.ToBase64String(Bytes);

    private sealed class Wire
    {
        public List<(string Method, JsonElement Args)> Calls { get; } = new();
        public Func<string, string> Reply { get; set; } = _ => """{"value":null}""";
        public SentomaruSdk Sdk => new(new TextChannelNativeSentomaru((method, argsJson, _) =>
        {
            Calls.Add((method, JsonDocument.Parse(argsJson).RootElement.Clone()));
            return Reply(method);
        }));
    }

    private static JsonElement Contract()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "contracts/sdk/hybrid-bridge-v1.json"))) dir = Path.GetDirectoryName(dir);
        return JsonDocument.Parse(File.ReadAllText(Path.Combine(dir!, "contracts/sdk/hybrid-bridge-v1.json"))).RootElement.Clone();
    }

    [Fact]
    public void TheContractIsVersioned1_1AndNamesTheMauiLayer()
    {
        var contract = Contract();
        Assert.Equal("hybrid-bridge-v1", contract.GetProperty("contract").GetString());
        Assert.Equal("1.1.0", contract.GetProperty("version").GetString());
        var layers = contract.GetProperty("androidExtensionLayers").EnumerateArray().Select(e => e.GetString()).ToArray();
        Assert.Contains("dotnet_maui", layers);
        // Unity and KMP stay out (decision 9 of plano-w221).
        Assert.DoesNotContain("unity", layers);
        Assert.DoesNotContain("kmp", layers);
        var location = contract.GetProperty("locationHeader");
        Assert.Equal(SentomaruLocationHeader.Name, location.GetProperty("name").GetString());
        Assert.Equal(SentomaruLocationHeader.MaxBytes, location.GetProperty("maxBytes").GetInt32());
    }

    [Fact]
    public async Task TxKeyCreateSendsTheChallengeAndReturnsTheEnrollmentBodyAsBytes()
    {
        var wire = new Wire { Reply = _ => $$"""{"value":"{{BytesBase64}}"}""" };
        var body = await wire.Sdk.TxKeyCreateAsync(new EnrollmentChallenge("id-1", "tok", 1_800_000_000_000, "YQ=="), biometricOnly: false);
        Assert.Equal(Bytes, body);
        var (method, args) = Assert.Single(wire.Calls);
        Assert.Equal("txKeyCreate", method);
        Assert.Equal("id-1", args.GetProperty("challenge").GetProperty("id").GetString());
        Assert.Equal(1_800_000_000_000, args.GetProperty("challenge").GetProperty("expiresAtEpochMs").GetInt64());
        Assert.False(args.GetProperty("biometricOnly").GetBoolean());
        Assert.Equal(JsonValueKind.Null, args.GetProperty("strongBox").ValueKind); // absent = the core's default (false)
    }

    [Fact]
    public async Task TxKeyCreateRefusesAReplyThatIsNotCanonicalBase64()
    {
        var wire = new Wire { Reply = _ => """{"value":"AQI DA=="}""" };
        var error = await Assert.ThrowsAsync<SentomaruException>(() => wire.Sdk.TxKeyCreateAsync(new EnrollmentChallenge("i", "t", 1, "YQ==")));
        Assert.Equal("ChannelError", error.Code);
    }

    [Fact]
    public async Task TheKeyLifecycleMethodsCallTheirOwnNames()
    {
        var wire = new Wire { Reply = m => m == "txIsEnrolled" ? """{"value":true}""" : """{"value":null}""" };
        var sdk = wire.Sdk;
        Assert.True(await sdk.TxIsEnrolledAsync());
        await sdk.TxKeyCommitAsync();
        await sdk.TxKeyAbortAsync();
        await sdk.TxDiscardAsync();
        Assert.Equal(new[] { "txIsEnrolled", "txKeyCommit", "txKeyAbort", "txDiscard" }, wire.Calls.Select(c => c.Method));
        Assert.All(wire.Calls, c => Assert.Empty(c.Args.EnumerateObject()));
    }

    [Fact]
    public async Task TxSignSendsTheBodyAsCanonicalBase64AndReturnsTheHeaderValue()
    {
        var wire = new Wire { Reply = _ => """{"value":"sig1=:abc=:"}""" };
        var header = await wire.Sdk.TxSignAsync("op-1", Bytes, "Confirmar", cancelLabel: null, biometricOnly: true);
        Assert.Equal("sig1=:abc=:", header);
        var args = wire.Calls[0].Args;
        Assert.Equal(BytesBase64, args.GetProperty("body").GetString());
        Assert.Equal("op-1", args.GetProperty("operationId").GetString());
        Assert.Equal("Confirmar", args.GetProperty("reason").GetString());
        Assert.Equal(JsonValueKind.Null, args.GetProperty("cancelLabel").ValueKind);
        Assert.True(args.GetProperty("biometricOnly").GetBoolean());
    }

    [Fact]
    public async Task TxConfirmAndSignSendsTheSummaryMapAndTheTexts()
    {
        var wire = new Wire { Reply = _ => """{"value":"sig"}""" };
        var summary = new PixKeyChangeSummary(PixKeyType.Cpf, "12345678909", "Joana", "Banco").ToArgument();
        var texts = new Dictionary<string, object?> { ["title"] = "Confirme", ["keyTypeLabels"] = new Dictionary<string, string> { ["Cpf"] = "CPF" } };
        Assert.Equal("sig", await wire.Sdk.TxConfirmAndSignAsync("op-2", Bytes, summary, texts));
        var args = wire.Calls[0].Args;
        Assert.Equal("txConfirmAndSign", wire.Calls[0].Method);
        Assert.Equal(BytesBase64, args.GetProperty("body").GetString());
        Assert.Equal("pix_key_change", args.GetProperty("summary").GetProperty("kind").GetString());
        Assert.Equal("CPF", args.GetProperty("summary").GetProperty("keyType").GetString());
        Assert.Equal("Confirme", args.GetProperty("texts").GetProperty("title").GetString());
        Assert.Equal("CPF", args.GetProperty("texts").GetProperty("keyTypeLabels").GetProperty("Cpf").GetString());
        Assert.Equal(JsonValueKind.Null, args.GetProperty("reason").ValueKind);
    }

    [Fact]
    public async Task ThePaymentSummaryHasNoKindAndLeavesAnAbsentInstitutionOut()
    {
        var wire = new Wire { Reply = _ => """{"value":"sig"}""" };
        await wire.Sdk.TxConfirmAndSignAsync("op-3", Bytes, TransactionSummaryArguments.Payment("10.50", "BRL", "Maria", "maria@example.test"));
        var summary = wire.Calls[0].Args.GetProperty("summary");
        Assert.Equal(new[] { "amount", "currency", "recipientKey", "recipientName" }, summary.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal));
        Assert.Throws<ArgumentNullException>(() => TransactionSummaryArguments.Payment(null!, "BRL", "M", "k"));
    }

    [Fact]
    public async Task TheNativeClosedCodesAreForwardedAsTheErrorCode()
    {
        foreach (var code in new[] { "Transaction:CANCELLED", "Transaction:INVALID_SUMMARY", "Transaction:UNAVAILABLE", "Transaction:NOT_ENROLLED", "NoActivity", "Offline:PERMIT_EXPIRED", "Offline:CHAIN_FULL" })
        {
            var wire = new Wire { Reply = _ => $$"""{"code":"{{code}}","message":"x"}""" };
            var error = await Assert.ThrowsAsync<SentomaruException>(() => wire.Sdk.TxSignAsync("op", Bytes));
            Assert.Equal(code, error.Code);
        }
    }

    // The offline proof chain: the seal the core replies is handed back as is; its 64-bit numbers must not turn into doubles.
    [Fact]
    public async Task OfflineSealAndReconcileCarryTheSharedVectorSealsWithoutLosingAnyNumberOrString()
    {
        var vectors = OperationSummaryTests.Load("contracts/sdk/offline-proof-chain-v1-vectors.json");
        var items = vectors.GetProperty("cases")[0].GetProperty("items");
        var seals = items.EnumerateArray().Select(i => (IReadOnlyDictionary<string, object?>)(TextJson.Read(i.GetRawText()) as IReadOnlyDictionary<string, object?>)!).ToList();
        Assert.True(seals.Count >= 2);

        var wire = new Wire { Reply = m => m == "offlineSeal" ? $$"""{"value":{{items[0].GetRawText()}}}""" : $$"""{"value":"{{BytesBase64}}"}""" };
        var sdk = wire.Sdk;
        var digest = Convert.FromBase64String(Convert.ToBase64String(new byte[32]));
        var sealed1 = await sdk.OfflineSealAsync("{\"permitId\":\"p\"}", digest);
        Assert.Equal(items[0].GetProperty("elapsedRealtimeNanos").GetInt64(), Assert.IsType<long>(sealed1["elapsedRealtimeNanos"]));
        Assert.Equal(items[0].GetProperty("hash").GetString(), sealed1["hash"]);
        Assert.Equal(Convert.ToBase64String(digest), wire.Calls[0].Args.GetProperty("operationDigest").GetString());

        Assert.Equal(Bytes, await sdk.OfflineReconcileBodyAsync("{\"permitId\":\"p\"}", seals));
        var sent = wire.Calls[1].Args.GetProperty("seals");
        Assert.Equal(seals.Count, sent.GetArrayLength());
        for (var i = 0; i < seals.Count; i++)
            foreach (var field in items[i].EnumerateObject())
                Assert.Equal(field.Value.GetRawText(), sent[i].GetProperty(field.Name).GetRawText());
    }

    [Fact]
    public void AnOperationSummaryWithoutAnAmountGivesTheMapTheVectorCanonicalFormHas()
    {
        var count = 0;
        foreach (var c in OperationSummaryTests.Items("cases"))
        {
            var summary = OperationSummaryTests.Build(c.GetProperty("summary"))!;
            var argument = summary.ToArgument();
            var canonical = JsonDocument.Parse(c.GetProperty("canonicalUtf8").GetString()!).RootElement;
            Assert.Equal(canonical.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!), argument.ToDictionary(p => p.Key, p => p.Value));
            count++;
        }
        Assert.True(count >= 4);
    }

    [Fact]
    public void AnInvalidSummaryNeverLeavesTheApp()
    {
        var count = 0;
        foreach (var c in OperationSummaryTests.Items("refusedSummaries"))
        {
            var summary = OperationSummaryTests.Build(c.GetProperty("summary"));
            if (summary is null) continue;
            count++;
            Assert.Equal("Transaction:INVALID_SUMMARY", Assert.Throws<SentomaruException>(() => summary.ToArgument()).Code);
        }
        Assert.True(count >= 1);
    }

    [Fact]
    public void TheBytesRepliesAreExactlyTheOnesTheContractNames()
    {
        var contract = Contract();
        var named = contract.GetProperty("methods").EnumerateArray().Concat(contract.GetProperty("androidExtensions").EnumerateArray())
            .Where(m => m.GetProperty("reply").GetString() == "bytes").Select(m => m.GetProperty("name").GetString()!).OrderBy(n => n, StringComparer.Ordinal);
        Assert.Equal(named, BridgeEnvelope.BytesReplies.OrderBy(n => n, StringComparer.Ordinal));
    }

    // ---- geography (x-sentomaru-location) ----------------------------------------------------------------------------------------------
    // The same cases as the Dart plugin's sentomaru_location_test and the JavaScript layers' location.test.ts.

    [Fact]
    public void TheHeaderIsTheContractJson()
    {
        Assert.Equal("""{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}""", SentomaruLocationHeader.Encode(new LocationFix(-23.55, -46.63, 25)));
        Assert.Equal("x-sentomaru-location", SentomaruLocationHeader.Name);
        Assert.Equal(128, SentomaruLocationHeader.MaxBytes);
    }

    [Fact]
    public void AccuracyRoundsUpIsOptionalAndTheNumbersHaveFiveDecimalsInPlainNotation()
    {
        Assert.Equal("""{"latitude":1,"longitude":2.5,"accuracyMeters":13}""", SentomaruLocationHeader.Encode(new LocationFix(1, 2.5, 12.2)));
        Assert.Equal("""{"latitude":1,"longitude":2}""", SentomaruLocationHeader.Encode(new LocationFix(1, 2)));
        Assert.Equal("""{"latitude":0.00001,"longitude":-0.00001,"accuracyMeters":0}""", SentomaruLocationHeader.Encode(new LocationFix(0.000012, -0.000012, 0)));
        Assert.Equal("""{"latitude":0,"longitude":0}""", SentomaruLocationHeader.Encode(new LocationFix(-0.0000001, 0)));
        Assert.Equal("""{"latitude":0,"longitude":180}""", SentomaruLocationHeader.Encode(new LocationFix(1e-9, 180)));
    }

    [Fact]
    public void TheWorstCaseStaysWithin128Bytes()
    {
        var value = SentomaruLocationHeader.Encode(new LocationFix(-89.12345, -179.12345, 99999.5))!;
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(value) <= SentomaruLocationHeader.MaxBytes);
    }

    [Fact]
    public void OutOfRangeOrNotFiniteIsLeftOut()
    {
        var bad = new[]
        {
            new LocationFix(90.1, 0), new LocationFix(-90.1, 0), new LocationFix(0, 180.1), new LocationFix(0, -180.1), new LocationFix(double.NaN, 0),
            new LocationFix(0, double.PositiveInfinity), new LocationFix(0, 0, -1), new LocationFix(0, 0, 100001), new LocationFix(0, 0, double.NaN),
        };
        foreach (var fix in bad) Assert.Null(SentomaruLocationHeader.Encode(fix));
    }

    [Fact]
    public async Task OperationsLimitTheHeaderAndAFailingSourceCostsOnlyTheHeader()
    {
        LocationSource ok = _ => Task.FromResult<LocationFix?>(new LocationFix(1, 2));
        var only = new[] { "evaluate" };
        Assert.NotNull(await SentomaruLocationHeader.HeaderForAsync(ok, "evaluate", only));
        Assert.Null(await SentomaruLocationHeader.HeaderForAsync(ok, "submit", only));
        Assert.Null(await SentomaruLocationHeader.HeaderForAsync(_ => throw new InvalidOperationException("boom"), "evaluate"));
        Assert.Null(await SentomaruLocationHeader.HeaderForAsync(_ => Task.FromResult<LocationFix?>(null), "evaluate"));
        Assert.NotNull(await SentomaruLocationHeader.HeaderForAsync(ok, "any"));
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SentomaruLocationHeader.HeaderForAsync(t => Task.FromCanceled<LocationFix?>(t), "evaluate", null, cts.Token));
    }

    [Fact]
    public void MergeOptionalAddsTheHeaderLeavesItOutForNullAndRefusesTheCallersOwn()
    {
        var merged = SentomaruLocationHeader.MergeOptional(new Dictionary<string, string> { ["a"] = "b" }, """{"latitude":1,"longitude":2}""")!;
        Assert.Equal("b", merged["a"]);
        Assert.Equal("""{"latitude":1,"longitude":2}""", merged["x-sentomaru-location"]);
        Assert.Equal(new Dictionary<string, string> { ["a"] = "b" }, SentomaruLocationHeader.MergeOptional(new Dictionary<string, string> { ["a"] = "b" }, null));
        Assert.Null(SentomaruLocationHeader.MergeOptional(null, null));
        var error = Assert.Throws<SentomaruException>(() => SentomaruLocationHeader.MergeOptional(new Dictionary<string, string> { ["X-Sentomaru-Location"] = "{}" }, "{}"));
        Assert.Equal("InvalidRequest:HEADER_NAME", error.Code);
    }

    [Fact]
    public async Task SignCarriesTheHeaderInOptionalUnchanged()
    {
        var wire = new Wire { Reply = _ => """{"value":{}}""" };
        var header = SentomaruLocationHeader.Encode(new LocationFix(-23.5505, -46.6333, 25));
        await wire.Sdk.SignAsync("POST", "https://consumer.example/v1/org-a/app-a/hml/evaluations", "pay", Bytes, SentomaruLocationHeader.MergeOptional(null, header));
        // The very text of the `signed` case of location-signature-v1-vectors.json: the native core covers it in the Signature-Input.
        var vectors = OperationSummaryTests.Load("contracts/sdk/location-signature-v1-vectors.json");
        var signed = vectors.GetProperty("cases").EnumerateArray().First(c => c.GetProperty("name").GetString() == "signed");
        Assert.Equal(signed.GetProperty("headers").GetProperty("x-sentomaru-location").GetString(), wire.Calls[0].Args.GetProperty("optional").GetProperty("x-sentomaru-location").GetString());
    }
}

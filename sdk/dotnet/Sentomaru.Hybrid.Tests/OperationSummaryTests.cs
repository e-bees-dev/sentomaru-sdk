using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Sentomaru.Hybrid.Tests;

/// <summary>
/// #833 / #840: the profiles of operation-summary-v1 in the C# facade, read from the same vector the Kotlin, Swift, Python and server C#
/// tests read (contracts/api/operation-summary-v1-vector.json). Host test only: no device, no signature (the signature is the native core's, see
/// BridgeExtensionsTests), so what is proved is the model: validation, canonical bytes, hash and the text a screen shows.
/// </summary>
public class OperationSummaryTests
{
    private static readonly JsonElement Vector = Load("contracts/api/operation-summary-v1-vector.json");

    internal static JsonElement Load(string relative)
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, relative))) dir = Path.GetDirectoryName(dir);
        return JsonDocument.Parse(File.ReadAllText(Path.Combine(dir!, relative))).RootElement.Clone();
    }

    internal static IEnumerable<JsonElement> Items(string name) => Vector.GetProperty(name).EnumerateArray();

    private static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) ? v.GetString() : null;

    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    /// <summary>The SDK side of the contract: a field outside the profile, an unknown or absent kind, a non-string value or a bad
    /// key type has no summary.</summary>
    internal static OperationSummary? Build(JsonElement s)
    {
        var allowed = Str(s, "kind") switch
        {
            "pix_key_change" => new[] { "kind", "keyType", "newKey", "holderName", "holderInstitution" },
            "operation_approval" => new[] { "kind", "action", "subject", "reference", "counterpartyName" },
            _ => null,
        };
        if (allowed is null) return null;
        foreach (var p in s.EnumerateObject())
            if (!allowed.Contains(p.Name) || p.Value.ValueKind != JsonValueKind.String) return null;
        if (Str(s, "kind") == "pix_key_change")
        {
            var type = PixKeyTypes.FromLabel(Str(s, "keyType"));
            if (type is null || Str(s, "newKey") is null || Str(s, "holderName") is null) return null;
            return new PixKeyChangeSummary(type.Value, Str(s, "newKey")!, Str(s, "holderName")!, Str(s, "holderInstitution"));
        }
        if (Str(s, "action") is null || Str(s, "subject") is null) return null;
        return new OperationApprovalSummary(Str(s, "action")!, Str(s, "subject")!, Str(s, "reference"), Str(s, "counterpartyName"));
    }

    [Fact]
    public void EveryCaseHasItsCanonicalFormHashAndScreenValue()
    {
        var count = 0;
        foreach (var c in Items("cases"))
        {
            count++;
            var name = c.GetProperty("case").GetString()!;
            var summary = Build(c.GetProperty("summary"))!;
            Assert.NotNull(summary);
            Assert.Equal(c.GetProperty("canonicalUtf8").GetString(), Encoding.UTF8.GetString(summary.Canonical()!));
            Assert.Equal(c.GetProperty("hashHex").GetString(), Hex(summary.Hash()!));
            Assert.True(summary.RequireValid().Length <= 1433, name);
            if (c.TryGetProperty("displayNewKey", out var shown) && shown.ValueKind == JsonValueKind.String)
                Assert.Equal(shown.GetString(), ((PixKeyChangeSummary)summary).DisplayNewKey());
        }
        Assert.Equal(7, count);
    }

    [Fact]
    public void ADecomposedHolderGivesTheSameCanonicalFormAndTwoKeysWithTheSameMaskGiveTwoHashes()
    {
        var cases = Items("cases").ToList();
        foreach (var same in Items("sameCanonical"))
        {
            var expected = cases[same.GetProperty("equalsCase").GetInt32()].GetProperty("canonicalUtf8").GetString();
            Assert.Equal(expected, Encoding.UTF8.GetString(Build(same.GetProperty("summary"))!.Canonical()!));
        }
        foreach (var twin in Items("sameMaskDifferentHash"))
        {
            var pair = twin.GetProperty("summaries").EnumerateArray().Select(x => (PixKeyChangeSummary)Build(x)!).ToArray();
            Assert.Equal(2, pair.Length);
            Assert.Equal(twin.GetProperty("displayNewKey").GetString(), pair[0].DisplayNewKey());
            Assert.Equal(twin.GetProperty("displayNewKey").GetString(), pair[1].DisplayNewKey());
            Assert.NotEqual(Hex(pair[0].Hash()!), Hex(pair[1].Hash()!));
        }
    }

    [Fact]
    public void EveryRefusedSummaryHasNoCanonicalFormAndRequireValidThrowsTheCallersError()
    {
        var count = 0;
        foreach (var c in Items("refusedSummaries"))
        {
            count++;
            var summary = Build(c.GetProperty("summary"));
            var name = c.GetProperty("case").GetString()!;
            Assert.True(summary is null || summary.Canonical() is null, name);
            Assert.True(summary is null || summary.Hash() is null, name);
            if (summary is not null) Assert.Equal("TxSummaryInvalid", Assert.Throws<SentomaruException>(() => summary.RequireValid()).Code);
        }
        Assert.True(count >= 15);
    }

    [Fact]
    public void NoHashOfThisProfileIsTheHashOfThePaymentSummary()
    {
        var payment = Load("contracts/api/transaction-keys-v3-vector.json").GetProperty("summaryHashHex").GetString();
        Assert.DoesNotContain(Items("cases").Select(c => c.GetProperty("hashHex").GetString()), h => h == payment);
        foreach (var c in Items("cases")) Assert.StartsWith("{\"kind\":\"", c.GetProperty("canonicalUtf8").GetString());
    }

    [Fact]
    public void TheHashIsTheSha256OfTheCanonicalBytes()
    {
        var summary = new OperationApprovalSummary("demand_completion", "Demanda 4821", "DEM-4821");
        Assert.Equal(Hex(SHA256.HashData(summary.Canonical()!)), Hex(summary.Hash()!));
    }

    [Fact]
    public void TextIsNormalizedToNfcAndAUnpairedSurrogateOrBidiControlIsRefused()
    {
        var nfd = new OperationApprovalSummary("a", "Jo\u0301");
        Assert.Equal("{\"kind\":\"operation_approval\",\"action\":\"a\",\"subject\":\"J\u00f3\"}", Encoding.UTF8.GetString(nfd.Canonical()!));
        Assert.Null(new OperationApprovalSummary("a", "x\ud800y").Canonical());
        Assert.Null(new OperationApprovalSummary("a", "x\u202ey").Canonical());
        Assert.Null(new OperationApprovalSummary("a", " x").Canonical());
        Assert.Null(new OperationApprovalSummary("a", "x\u00a0").Canonical());
        Assert.NotNull(new OperationApprovalSummary("a", "\U0001F600 ok").Canonical());
        Assert.NotNull(new OperationApprovalSummary("a", new string('x', 140)).Canonical());
        Assert.Null(new OperationApprovalSummary("a", new string('x', 141)).Canonical());
    }

    [Fact]
    public void OnlyQuoteAndBackslashAreEscapedAndAbsentOptionalsAreOmitted()
    {
        var s = new OperationApprovalSummary("a", "q\"b\\c");
        Assert.Equal("{\"kind\":\"operation_approval\",\"action\":\"a\",\"subject\":\"q\\\"b\\\\c\"}", Encoding.UTF8.GetString(s.Canonical()!));
    }

    [Fact]
    public void ToStringNamesNoValue()
    {
        Assert.DoesNotContain("12345678909", new PixKeyChangeSummary(PixKeyType.Cpf, "12345678909", "Joana").ToString());
        Assert.DoesNotContain("Demanda", new OperationApprovalSummary("a", "Demanda").ToString());
    }

    [Fact]
    public void TheKeyTypeLabelsAreTheDictOnesAndNothingIsNormalized()
    {
        foreach (var t in Enum.GetValues<PixKeyType>()) Assert.Equal(t, PixKeyTypes.FromLabel(t.Label()));
        Assert.Null(PixKeyTypes.FromLabel("cpf"));
        Assert.True(PixKeyType.Cpf.IsMasked());
        Assert.True(PixKeyType.Evp.IsMasked());
        Assert.False(PixKeyType.Email.IsMasked());
        Assert.Null(PixKeyType.Cpf.Display("123.456.789-09"));
        Assert.Null(PixKeyType.Email.Display("Joana@exemplo.invalid"));
        Assert.Null(PixKeyType.Email.Display("joana@exemplo"));
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sentomaru.Hybrid;
using Xunit;

namespace Sentomaru.Desktop.Tests;

/// <summary>The shared vectors of the Kotlin and Swift cores: the C# core must produce the same bytes and refuse the same inputs.</summary>
public sealed class VectorTests
{
    private static readonly JsonElement File = Load();

    private static JsonElement Load()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !System.IO.File.Exists(Path.Combine(directory.FullName, "verification/sdk/vectors/sdk-vectors-v1.json"))) directory = directory.Parent;
        return JsonDocument.Parse(System.IO.File.ReadAllText(Path.Combine(directory!.FullName, "verification/sdk/vectors/sdk-vectors-v1.json"))).RootElement.Clone();
    }

    private static IEnumerable<JsonElement> Of(string kind) => File.GetProperty("vectors").EnumerateArray().Where(v => v.GetProperty("kind").GetString() == kind);

    private static SignedRequest Sign(JsonElement vector, Func<byte[], byte[]> sign)
    {
        var input = vector.GetProperty("input");
        var parameters = input.GetProperty("params");
        var headers = input.GetProperty("headers").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
        return P0Profile.Sign(input.GetProperty("method").GetString()!, input.GetProperty("targetUri").GetString()!, headers,
            Convert.FromBase64String(input.GetProperty("body").GetString()!), parameters.GetProperty("created").GetInt64(),
            parameters.GetProperty("expires").GetInt64(), parameters.GetProperty("nonce").GetString()!, parameters.GetProperty("keyid").GetString()!, sign);
    }

    [Fact]
    public void Positive_vectors_produce_the_same_base_digest_and_signature_input()
    {
        var count = 0;
        foreach (var vector in Of("positive"))
        {
            var expected = vector.GetProperty("expected");
            var signed = Sign(vector, _ => new byte[64]);
            var id = vector.GetProperty("id").GetString();
            Assert.Equal((id, Encoding.ASCII.GetString(Convert.FromBase64String(expected.GetProperty("signatureBase").GetString()!))), (id, Encoding.ASCII.GetString(signed.SignatureBase)));
            Assert.Equal(expected.GetProperty("contentDigest").GetString(), signed.Headers.Single(h => h.Key == "content-digest").Value);
            Assert.Equal(expected.GetProperty("signatureInput").GetString(), signed.Headers.Single(h => h.Key == "signature-input").Value);
            count++;
        }
        Assert.True(count >= 30, $"positives: {count}");
    }

    [Fact]
    public void Negative_vectors_are_refused_with_the_core_code_before_signing()
    {
        var count = 0;
        foreach (var vector in Of("negative"))
        {
            var error = Assert.Throws<SentomaruException>(() => Sign(vector, _ => throw new InvalidOperationException("signer reached")));
            var id = vector.GetProperty("id").GetString();
            Assert.Equal((id, vector.GetProperty("expected").GetProperty("coreError").GetString()), (id, error.Code));
            count++;
        }
        Assert.True(count > 0);
    }

    [Fact]
    public void A_signature_of_a_real_key_is_64_bytes_and_verifies()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signed = Sign(Of("positive").First(), data => key.SignData(data, HashAlgorithmName.SHA256));
        var value = signed.Headers.Single(h => h.Key == "signature").Value;
        var signature = Convert.FromBase64String(value["sig1=:".Length..^1]);
        Assert.True(key.VerifyData(signed.SignatureBase, signature, HashAlgorithmName.SHA256));
    }
}

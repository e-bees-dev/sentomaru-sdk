using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop;

/// <summary>The signed request profile sentomaru-p0 (contracts/p0-http-profile.md). A port of sdk/android/core; the shared
/// vectors of verification/sdk/vectors are the check that the three cores sign the same bytes.</summary>
public static class P0Profile
{
    public const string Tag = "sentomaru-p0";
    public const int MaxBodyBytes = 65536;

    public static readonly IReadOnlyList<string> CallerHeaders =
        ["content-type", "x-sentomaru-profile", "x-sentomaru-org", "x-sentomaru-app", "x-sentomaru-environment", "x-sentomaru-session", "x-sentomaru-operation"];

    public static readonly IReadOnlyList<string> OptionalHeaders =
        ["x-sentomaru-signals", "x-sentomaru-operation-id", "x-sentomaru-tx-signature", "x-sentomaru-location"];

    public static string ContentDigest(byte[] body) => "sha-256=:" + Convert.ToBase64String(SHA256.HashData(body)) + ":";

    /// <summary>Validates and freezes one request, signs its base with <paramref name="sign"/> (64 bytes, IEEE P1363) and returns
    /// the headers to send, in the order of the other cores.</summary>
    public static SignedRequest Sign(string method, string targetUri, IReadOnlyDictionary<string, string> headers, byte[] body,
        long created, long expires, string nonce, string keyId, Func<byte[], byte[]> sign)
    {
        if (body.Length > MaxBodyBytes) throw new SentomaruException("BodyTooLarge");
        var frozen = (byte[])body.Clone();
        MessageRules.Method(method);
        MessageRules.TargetUri(targetUri);
        MessageRules.Headers(headers);
        const long maxInteger = 999_999_999_999_999;
        if (created < 0 || created > maxInteger || expires <= created || expires > maxInteger || expires - created > 60
            || !MessageRules.IsUuid(nonce) || !MessageRules.IsUuid(keyId))
            throw MessageRules.Invalid("PARAMS");

        var digest = ContentDigest(frozen);
        var signedNames = CallerHeaders.Concat(OptionalHeaders.Where(headers.ContainsKey)).ToList();
        var components = new[] { "@method", "@target-uri", "content-digest" }.Concat(signedNames);
        var parameters = "(" + string.Join(" ", components.Select(c => "\"" + c + "\"")) + ")" +
            FormattableString.Invariant($";created={created};keyid=\"{keyId}\";alg=\"ecdsa-p256-sha256\";expires={expires};nonce=\"{nonce}\";tag=\"{Tag}\"");

        var text = new StringBuilder();
        text.Append("\"@method\": ").Append(method).Append('\n');
        text.Append("\"@target-uri\": ").Append(targetUri).Append('\n');
        text.Append("\"content-digest\": ").Append(digest).Append('\n');
        foreach (var name in signedNames) text.Append('"').Append(name).Append("\": ").Append(headers[name]).Append('\n');
        text.Append("\"@signature-params\": ").Append(parameters);
        var signatureBase = Encoding.ASCII.GetBytes(text.ToString());

        var signature = sign((byte[])signatureBase.Clone());
        if (signature.Length != 64) throw new SentomaruException("SignatureFormat");
        var result = new List<KeyValuePair<string, string>> { new("content-digest", digest) };
        result.AddRange(signedNames.Select(n => new KeyValuePair<string, string>(n, headers[n])));
        result.Add(new("signature-input", "sig1=" + parameters));
        result.Add(new("signature", "sig1=:" + Convert.ToBase64String(signature) + ":"));
        return new SignedRequest(method, targetUri, result, frozen, signatureBase);
    }
}

/// <summary>A signed request: send exactly these headers and these body bytes.</summary>
public sealed record SignedRequest(string Method, string TargetUri, IReadOnlyList<KeyValuePair<string, string>> Headers, byte[] Body, byte[] SignatureBase);

/// <summary>The same refusals as the Kotlin and Swift cores (code <c>InvalidRequest:&lt;reason&gt;</c>).</summary>
internal static partial class MessageRules
{
    private const string UriChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/?%";
    private const string Https = "https://";

    [GeneratedRegex(@"\A[A-Z]{1,16}\z")] private static partial Regex MethodPattern();
    [GeneratedRegex(@"\A[a-z0-9][a-z0-9-]{0,62}\z")] internal static partial Regex Slug();
    [GeneratedRegex(@"\A[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\z")] private static partial Regex Host();
    [GeneratedRegex(@"\A[A-Za-z0-9-]{16,64}\z")] private static partial Regex OperationId();
    [GeneratedRegex(@"\Asentomaru-tx-v1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{86}\z")] private static partial Regex TxSignature();
    [GeneratedRegex(@"\Asentomaru-tx-v2\.[A-Za-z0-9_-]{22}\.[0-9]{10}\.[A-Za-z0-9_-]{86}\z")] private static partial Regex TxSignatureV2();
    [GeneratedRegex(@"\Asentomaru-tx-v3\.[A-Za-z0-9_-]{22}\.[0-9]{10}\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{86}\z")] private static partial Regex TxSignatureV3();
    [GeneratedRegex(@"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z")] private static partial Regex Uuid();

    internal static SentomaruException Invalid(string reason) => new("InvalidRequest:" + reason);
    internal static bool IsUuid(string value) => Uuid().IsMatch(value);

    internal static void Method(string method)
    {
        if (!MethodPattern().IsMatch(method)) throw Invalid("METHOD");
    }

    /// <summary>The URI is taken as text and never normalized: System.Uri would rewrite it and the server would see another one.</summary>
    internal static void TargetUri(string uri)
    {
        if (uri.Length is < 1 or > 4096 || !uri.StartsWith(Https, StringComparison.Ordinal)) throw Invalid("TARGET_URI");
        var authorityEnd = uri.IndexOf('/', Https.Length);
        if (authorityEnd < 0) throw Invalid("TARGET_URI");
        Authority(uri[Https.Length..authorityEnd]);
        var queryStart = uri.IndexOf('?', authorityEnd);
        if (queryStart < 0) queryStart = uri.Length;
        for (var i = authorityEnd; i < uri.Length; i++)
        {
            if (!UriChars.Contains(uri[i])) throw Invalid("TARGET_URI");
            if (uri[i] != '%') continue;
            if (i + 2 >= uri.Length || !char.IsAsciiHexDigitUpper(uri[i + 1]) && !char.IsAsciiDigit(uri[i + 1])
                || !char.IsAsciiHexDigitUpper(uri[i + 2]) && !char.IsAsciiDigit(uri[i + 2])) throw Invalid("TARGET_URI");
            var octet = Convert.ToInt32(uri.Substring(i + 1, 2), 16);
            var c = (char)octet;
            var unreserved = char.IsAsciiLetterOrDigit(c) || "-._~".Contains(c);
            var inPath = i < queryStart;
            if (unreserved || inPath && (octet == 0 || "!$&'()*+,;=:@".Contains(c))) throw Invalid("TARGET_URI");
            i += 2;
        }
        if (uri[authorityEnd..queryStart].Split('/').Any(s => s is "." or "..")) throw Invalid("TARGET_URI");
    }

    private static void Authority(string authority)
    {
        var colon = authority.LastIndexOf(':');
        var host = colon < 0 ? authority : authority[..colon];
        if (!Host().IsMatch(host) || host.Contains("..", StringComparison.Ordinal)) throw Invalid("TARGET_URI");
        var labels = host.Split('.');
        var last = labels[^1];
        if (last.All(char.IsAsciiDigit) || last.StartsWith("0x", StringComparison.Ordinal))
        {
            if (labels.Length != 4 || labels.Any(l => !(l.Length is >= 1 and <= 3 && l.All(char.IsAsciiDigit) && (l == "0" || l[0] != '0') && int.Parse(l) <= 255)))
                throw Invalid("TARGET_URI");
        }
        if (colon < 0) return;
        var port = authority[(colon + 1)..];
        if (port.Length is 0 or > 5 || !port.All(char.IsAsciiDigit) || port[0] == '0' || int.Parse(port) is < 1 or > 65535 || port == "443")
            throw Invalid("TARGET_URI");
    }

    internal static void Headers(IReadOnlyDictionary<string, string> headers)
    {
        if (!P0Profile.CallerHeaders.All(headers.ContainsKey) || !headers.Keys.All(k => P0Profile.CallerHeaders.Contains(k) || P0Profile.OptionalHeaders.Contains(k)))
            throw Invalid("HEADER_NAME");
        foreach (var (name, value) in headers)
        {
            if (value.Length is 0 or > 4096 || value[0] == ' ' || value[^1] == ' ' || value.Any(c => c is < ' ' or > '~')) throw Invalid("HEADER_VALUE");
            var ok = name switch
            {
                "content-type" => value == "application/json",
                "x-sentomaru-profile" => value == P0Profile.Tag,
                "x-sentomaru-org" or "x-sentomaru-app" or "x-sentomaru-environment" => Slug().IsMatch(value),
                "x-sentomaru-session" => IsUuid(value),
                "x-sentomaru-operation" => value.Length <= 64,
                "x-sentomaru-operation-id" => OperationId().IsMatch(value),
                "x-sentomaru-tx-signature" => TxSignature().IsMatch(value) || TxSignatureV2().IsMatch(value) || TxSignatureV3().IsMatch(value),
                _ => true,
            };
            if (!ok) throw Invalid("HEADER_VALUE");
        }
    }
}

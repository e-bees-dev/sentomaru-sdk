using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop;

public sealed record HttpAnswer(int Status, string? Body);

/// <summary>Sends one signed request, once, to the consumer's public route. Tests replace it.</summary>
public interface ISignedTransport
{
    /// <summary>Throws <see cref="HttpRequestException"/> or <see cref="IOException"/> on a transport failure.</summary>
    Task<HttpAnswer> SendAsync(SignedRequest request, CancellationToken cancellationToken);
}

/// <summary>No redirect, no cookie, no retry; an answer above 16 KiB reads as no body.</summary>
public sealed class HttpSignedTransport : ISignedTransport, IDisposable
{
    private const int MaxResponseBytes = 16 * 1024;
    private readonly HttpClient _http;

    public HttpSignedTransport() : this(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { }

    /// <summary>For tests: the handler must itself refuse redirects.</summary>
    public HttpSignedTransport(HttpMessageHandler handler) => _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };

    public async Task<HttpAnswer> SendAsync(SignedRequest request, CancellationToken cancellationToken)
    {
        // DangerousDisablePathAndQueryCanonicalization: the bytes on the wire are the signed @target-uri, not System.Uri's rewrite of it.
        var uri = new Uri(request.TargetUri, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
        using var message = new HttpRequestMessage(new HttpMethod(request.Method), uri) { Content = new ByteArrayContent(request.Body) };
        foreach (var (name, value) in request.Headers)
        {
            if (name == "content-type") message.Content.Headers.ContentType = new MediaTypeHeaderValue(value);
            else if (name == "content-digest") message.Content.Headers.TryAddWithoutValidation(name, value);
            else message.Headers.TryAddWithoutValidation(name, value);
        }
        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var buffer = new byte[MaxResponseBytes + 1];
        var length = await stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        return new HttpAnswer((int)response.StatusCode, length > MaxResponseBytes ? null : System.Text.Encoding.UTF8.GetString(buffer, 0, length));
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>A refusal of the server: <see cref="SentomaruException.Code"/> is <c>ServerRejected:&lt;reason&gt;</c>, as in the other SDKs.</summary>
internal static partial class Answers
{
    [GeneratedRegex(@"\A[a-z][a-z0-9-]{2,63}\z")] private static partial Regex ServerCode();

    private static string Member(JsonElement root, string name) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static JsonElement Parse(string? body)
    {
        try
        {
            using var document = JsonDocument.Parse(body ?? "");
            return document.RootElement.Clone();
        }
        catch (JsonException) { return default; }
    }

    private static SentomaruException Rejected(string reason, string? serverCode = null) =>
        new("ServerRejected:" + reason, serverCode is not null && ServerCode().IsMatch(serverCode) ? serverCode : null);

    internal static GrantState Enrollment(HttpAnswer answer)
    {
        var json = Parse(answer.Body);
        if (answer.Status is >= 200 and < 300)
        {
            var grant = new GrantState(Member(json, "installationId"), Member(json, "keyId"), Member(json, "sessionId"),
                Member(json, "hardwareStatus"), Member(json, "attestationStatus"), null, null);
            if (!MessageRules.IsUuid(grant.InstallationId) || !MessageRules.IsUuid(grant.KeyId) || !MessageRules.IsUuid(grant.SessionId)
                || grant.HardwareStatus is not ("hardware" or "software" or "unknown")
                || grant.AttestationStatus is not ("verified" or "untrusted" or "notEvaluated"))
                throw Rejected("INVALID");
            return grant;
        }
        var code = Member(json, "code");
        if (answer.Status == 401 && code == "predecessor-invalid") throw new SentomaruException("ReenrollmentRefused");
        var reason = answer.Status == 403 && code == "installation-suspended" ? "SUSPENDED"
            : code is "enrollment-revoked" or "installation-revoked" ? "REVOKED"
            : code is "challenge-invalid" or "challenge-expired" ? "EXPIRED"
            : answer.Status == 409 && code == "enrollment-conflict" ? "CONFLICT"
            : answer.Status == 429 || code == "rate-limited" ? "RATE_LIMITED"
            : answer.Status >= 500 || code.EndsWith("-unavailable", StringComparison.Ordinal) ? "UNAVAILABLE"
            : "INVALID";
        throw Rejected(reason, code);
    }

    internal static (string InstallationId, string KeyId, string SessionId, long TtlSeconds) Renewal(HttpAnswer answer)
    {
        var json = Parse(answer.Body);
        var code = answer.Status == 403 ? Member(json, "code") : "";
        if (code == "session-unavailable") throw new SentomaruException("EnrollmentRequired");
        if (code == "installation-suspended") throw Rejected("SUSPENDED");
        if (answer.Status != 200 || json.ValueKind != JsonValueKind.Object || !json.TryGetProperty("ttlSeconds", out var ttl)
            || ttl.ValueKind != JsonValueKind.Number || !ttl.TryGetInt64(out var seconds) || seconds is < 1 or > 86_400)
            throw MessageRules.Invalid("PARAMS");
        return (Member(json, "installationId"), Member(json, "keyId"), Member(json, "sessionId"), seconds);
    }
}

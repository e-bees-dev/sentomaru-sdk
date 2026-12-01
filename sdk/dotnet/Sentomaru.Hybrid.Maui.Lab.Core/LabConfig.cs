using System.Text.Json;

namespace Sentomaru.Hybrid.Maui.Lab.Core;

/// <summary>Configuracao invalida ou ausente (campo faltando, URL fora do host permitido).</summary>
public sealed class LabConfigException : Exception
{
    public LabConfigException(string message) : base(message) { }
}

/// <summary>O laboratorio so roda em HML: qualquer outro ambiente e recusado antes de criar o SDK.</summary>
public sealed class LabRefusedException : Exception
{
    public LabRefusedException(string message) : base(message) { }
}

/// <summary>
/// Conteudo de <c>lab-config.json</c> (fora do repositorio; o repositorio traz so <c>lab-config.example.json</c>). Mesmos nomes de campo
/// do laboratorio do Unity. Os valores nunca vao para o log.
/// </summary>
public sealed record LabConfig(string Organization, string App, string Environment, string EnrollmentUrl, string AllowedHost,
    string ChallengeUrl, string DemoUser, string LabBase, string Operation, string SignedUrl)
{
    public const string RequiredEnvironment = "hml";
    public const string DefaultSealedKey = "lab_sealed";

    /// <summary>Nome do ativo selado do app que os botoes de utilitario leem (<c>sealedKey</c> no lab-config.json); o conteudo nunca vai ao log.</summary>
    public string SealedKey { get; init; } = DefaultSealedKey;

    /// <summary>
    /// Digest SHA-256 (64 hex) do certificado de assinatura esperado do app (<c>expectedSignerDigest</c> no lab-config.json). Sem a lista, o snapshot nao leva
    /// <c>app_signer_mismatch</c>, o SignalGap acusa SIGNALS_MISSING e <c>builtin_sensitive_signals</c> responde Challenge (401). Null quando ausente ou invalido.
    /// </summary>
    public string? ExpectedSignerDigest { get; init; }

    /// <summary>Base das rotas de sessao, renovacao e reatestacao: a enrollmentUrl sem o sufixo <c>/installations</c>.</summary>
    public string BaseUrl => EnrollmentUrl.EndsWith("/installations", StringComparison.Ordinal)
        ? EnrollmentUrl.Substring(0, EnrollmentUrl.Length - "/installations".Length) : EnrollmentUrl;
    public string RenewalUrl => BaseUrl + "/sessions";
    public string ReattestationChallengeUrl => BaseUrl + "/reattestations/challenges";
    public string ReattestationSubmitUrl => BaseUrl + "/reattestations";

    public static LabConfig Parse(string json)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json); }
        catch (JsonException) { throw new LabConfigException("lab-config.json nao e JSON valido"); }
        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new LabConfigException("lab-config.json nao e um objeto");
            string? Opt(string name) => doc.RootElement.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            string Req(string name) => Opt(name) is { Length: > 0 } s ? s : throw new LabConfigException("campo ausente: " + name);
            var labBase = Req("labBase");
            return new LabConfig(Req("organization"), Req("app"), Req("environment"), Req("enrollmentUrl"), Req("allowedHost"),
                Req("challengeUrl"), Opt("demoUser") ?? "lab", labBase, Opt("operation") ?? "lab_basica", Opt("signedUrl") ?? labBase + "/basica")
            {
                SealedKey = Opt("sealedKey") is { Length: > 0 } key ? key : DefaultSealedKey,
                ExpectedSignerDigest = Opt("expectedSignerDigest") is { Length: 64 } d && d.All(Uri.IsHexDigit) ? d.ToLowerInvariant() : null,
            };
        }
    }

    /// <summary>Recusa tudo que nao seja HML e confere que as URLs sao https no host permitido. Chamar antes de criar o SDK.</summary>
    public void EnsureHmlOnly()
    {
        if (!string.Equals(Environment, RequiredEnvironment, StringComparison.Ordinal))
            throw new LabRefusedException("o laboratorio so roda em hml");
        foreach (var (name, url) in new[] { ("enrollmentUrl", EnrollmentUrl), ("challengeUrl", ChallengeUrl), ("labBase", LabBase), ("signedUrl", SignedUrl) })
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                throw new LabConfigException(name + " precisa ser https");
            if (!string.Equals(uri.Host, AllowedHost, StringComparison.OrdinalIgnoreCase))
                throw new LabConfigException(name + " fora do allowedHost");
        }
    }
}

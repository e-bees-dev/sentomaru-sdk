namespace Sentomaru.Hybrid.Maui.Lab.Core;

public sealed record LabHttpResponse(int Status, string Body);

/// <summary>Falha de rede (nao e uma resposta do servidor): para o teste automatico, e problema de ambiente.</summary>
public sealed class LabNetworkException : Exception
{
    public LabNetworkException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>POST injetavel: o app usa HttpClient, os testes usam um falso. Os bytes de <c>body</c> sao exatamente os assinados.</summary>
public interface ILabHttp
{
    /// <exception cref="LabNetworkException">sem resposta (DNS, TLS, tempo esgotado).</exception>
    Task<LabHttpResponse> PostAsync(string url, IReadOnlyDictionary<string, string> headers, byte[] body, CancellationToken cancellationToken = default);
}

/// <summary>HttpClient. Content-Type vai no conteudo; os demais cabecalhos (inclusive os assinados) vao como estao.</summary>
public sealed class HttpClientLabHttp : ILabHttp
{
    private readonly HttpClient _client;
    public HttpClientLabHttp(HttpClient? client = null) => _client = client ?? new HttpClient { Timeout = TimeSpan.FromSeconds(30) };

    public async Task<LabHttpResponse> PostAsync(string url, IReadOnlyDictionary<string, string> headers, byte[] body, CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(body) };
        foreach (var (name, value) in headers)
        {
            if (string.Equals(name, "Content-Type", StringComparison.OrdinalIgnoreCase))
                request.Content.Headers.TryAddWithoutValidation("Content-Type", value);
            else if (string.Equals(name, "Content-Digest", StringComparison.OrdinalIgnoreCase) || !request.Headers.TryAddWithoutValidation(name, value))
                request.Content.Headers.TryAddWithoutValidation(name, value);
        }
        try
        {
            using var response = await _client.SendAsync(request, cancellationToken).ConfigureAwait(false);
            var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return new LabHttpResponse((int)response.StatusCode, text);
        }
        catch (HttpRequestException e) { throw new LabNetworkException("rede: " + e.GetType().Name, e); }
        catch (TaskCanceledException e) { throw new LabNetworkException("rede: tempo esgotado", e); }
    }
}

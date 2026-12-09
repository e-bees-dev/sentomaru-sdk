using System.Net;
using Xunit;

namespace Sentomaru.Desktop.Tests;

public sealed class TransportTests
{
    private sealed class Capture(Func<HttpResponseMessage> answer) : HttpMessageHandler
    {
        public readonly Dictionary<string, string> Headers = new(StringComparer.OrdinalIgnoreCase);
        public string? Uri;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            foreach (var h in request.Headers.Concat(request.Content!.Headers)) Headers[h.Key] = string.Join(",", h.Value);
            Uri = request.RequestUri!.OriginalString;
            await request.Content.ReadAsByteArrayAsync(cancellationToken);
            return answer();
        }
    }

    [Fact]
    public async Task Every_signed_header_and_the_exact_uri_go_out_and_an_oversized_answer_reads_as_no_body()
    {
        var signed = P0Profile.Sign("POST", "https://consumer.example/a%2Fb?x=%20", new Dictionary<string, string>
        {
            ["content-type"] = "application/json", ["x-sentomaru-profile"] = "sentomaru-p0", ["x-sentomaru-org"] = "o", ["x-sentomaru-app"] = "a",
            ["x-sentomaru-environment"] = "hml", ["x-sentomaru-session"] = Guid.NewGuid().ToString(), ["x-sentomaru-operation"] = "pay",
        }, "{}"u8.ToArray(), 1, 2, Guid.NewGuid().ToString(), Guid.NewGuid().ToString(), _ => new byte[64]);
        var handler = new Capture(() => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(new string('x', 20_000)) });
        using var transport = new HttpSignedTransport(handler);

        var answer = await transport.SendAsync(signed, CancellationToken.None);

        Assert.Equal((200, null), (answer.Status, answer.Body));
        Assert.Equal(signed.TargetUri, handler.Uri);
        foreach (var (name, value) in signed.Headers) Assert.Equal(value, handler.Headers[name]);
    }
}

using System.Text.Json;
using Microsoft.Extensions.Options;
using Sentomaru.AspNetCore;

namespace Sentomaru.Gateway.Verifier;

/// <summary>
/// Plano 46 / W-B10 (#607): every minute, sends the aggregated rate-limit violations of the finished minutes to Sentomaru, so they reach Threat and
/// the SIEM export. It never delays or changes a verification. A network error or a 5xx gives the batch back for the next round (the API ignores a
/// repeated event); a 4xx drops it (retrying the same body cannot succeed). What is still in memory when the process stops is lost.
/// </summary>
public sealed class RateLimitFlushService(RateLimitAggregator buffer, IHttpClientFactory clients, IOptions<SentomaruClientOptions> options,
    ILogger<RateLimitFlushService> logger) : BackgroundService
{
    public const string ClientName = "sentomaru-rate-limit-events";
    public const int BatchSize = 200;
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(60);
    private readonly Guid _emitter = Guid.NewGuid();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            await FlushAsync(stoppingToken);
        }
    }

    public async Task FlushAsync(CancellationToken ct = default)
    {
        while (true)
        {
            var batch = buffer.DrainCompleted(BatchSize);
            if (batch.Count == 0) return;
            var settings = options.Value;
            var url = new Uri($"{settings.BaseAddress!.ToString().TrimEnd('/')}/v1/{settings.Org}/{settings.App}/{settings.Env}/gateway/rate-limit-events");
            try
            {
                using var client = clients.CreateClient(ClientName);
                client.Timeout = TimeSpan.FromSeconds(10);
                // The API reads every POST body strictly and accepts only the exact media type "application/json"; PostAsJsonAsync would add
                // "; charset=utf-8" and get 400 json-format (found in the HML proof of 08/12/2026).
                using var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new
                {
                    emitter = _emitter,
                    events = batch.Select(a => new { tenantDigest = a.TenantDigest, operation = a.Operation, mode = a.Mode, outcome = a.Outcome, windowStart = a.WindowStart, count = a.Count }),
                }, JsonSerializerOptions.Web));
                content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
                using var response = await client.PostAsync(url, content, ct);
                if ((int)response.StatusCode >= 500)
                {
                    buffer.Restore(batch);
                    logger.LogWarning("Rate-limit events not sent ({Status}); kept for the next round.", (int)response.StatusCode);
                    return;
                }
                if (!response.IsSuccessStatusCode)
                {
                    logger.LogWarning("Rate-limit events refused ({Status}); {Count} dropped.", (int)response.StatusCode, batch.Count);
                    return;
                }
            }
            catch (Exception error) when (error is HttpRequestException or TaskCanceledException or IOException)
            {
                buffer.Restore(batch);
                logger.LogWarning("Rate-limit events not sent ({Error}); kept for the next round.", error.GetType().Name);
                return;
            }
        }
    }
}

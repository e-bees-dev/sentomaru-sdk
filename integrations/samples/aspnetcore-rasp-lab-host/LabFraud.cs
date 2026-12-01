using Microsoft.Extensions.Options;
using Sentomaru.AspNetCore;

namespace RaspLabHost;

/// <summary>
/// Lab only: the host asks Sentomaru for the fraud evaluation of each completed purchase (<c>EvaluateFraudAsync</c>, F-10), with the
/// installation behind the request the Sentomaru filter already verified. The answer is advisory; the lab host only logs the decision.
/// On with <c>Lab__FraudEvaluate=true</c>; that same flag is what the heartbeat declares as <c>Fraud</c> (Program.cs).
/// </summary>
public static class LabFraud
{
    public static bool Enabled => string.Equals(Environment.GetEnvironmentVariable("Lab__FraudEvaluate"), "true", StringComparison.OrdinalIgnoreCase);

    public static bool IsPurchase(HttpRequest request) =>
        request.Method == HttpMethods.Post && request.Path.StartsWithSegments("/pedidos") && (request.Path.Value!.EndsWith("/concluir", StringComparison.Ordinal) || request.Path.Value!.EndsWith("/concluir-alto-valor", StringComparison.Ordinal));

    /// <summary>Called after the purchase route answered: only an accepted purchase (2xx) is evaluated.</summary>
    public static async Task EvaluateAsync(HttpContext context)
    {
        if (context.Response.StatusCode is < 200 or >= 300) return;
        var client = context.RequestServices.GetRequiredService<ISentomaruClient>();
        var log = context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("LabFraud");
        var order = context.Request.Path.Value!.Split('/', StringSplitOptions.RemoveEmptyEntries).ElementAtOrDefault(1) ?? "";
        var sub = context.User.FindFirst("sub")?.Value;
        var request = new FraudEvaluationRequestDto
        {
            DeviceId = $"lab-{(sub ?? "device")}",
            SubjectId = sub,
            TransactionId = order.Length is > 0 and <= 128 ? order : null,
        }.WithInstallation(context);
        var result = await client.EvaluateFraudAsync(request, context.RequestAborted);
        log.LogInformation("fraud evaluation: {Ok} status {Status} decision {Decision}", result.Succeeded, result.StatusCode, result.Value?.Decision);
    }
}

using System.Text.Json;

namespace RaspLabHost;

/// <summary>
/// Lab proof of #507 (geofencing). Two hooks, both off unless the runner asks: the tamper file changes the app's signed
/// <c>x-sentomaru-location</c> in transit, and the log says how each evaluation saw the header. Never logs a coordinate.
/// </summary>
internal static class LabGeo
{
    private const string Header = "x-sentomaru-location";

    public static void Tamper(HttpRequest request)
    {
        var file = Environment.GetEnvironmentVariable("Lab__GeoTamperFile");
        if (file is null || !File.Exists(file)) return;
        var mode = File.ReadAllText(file).Trim();
        // "add": a synthetic coordinate the app did not sign (present, not covered), for GEO_COORDINATE_UNSIGNED.
        if (mode == "add" && !request.Headers.ContainsKey(Header))
            request.Headers[Header] = "{\"latitude\":-22.9,\"longitude\":-43.2,\"accuracyMeters\":25}";
        else if (!request.Headers.ContainsKey(Header)) return;
        else if (mode == "strip") request.Headers.Remove(Header);
        else if (mode == "alter") request.Headers[Header] = "{\"latitude\":0,\"longitude\":0,\"accuracyMeters\":25}";
        else return;
        Console.WriteLine($"lab-geo tamper={mode}");
    }

    public sealed class LogHandler : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri?.AbsolutePath.EndsWith("/evaluations", StringComparison.Ordinal) != true || request.Content is null)
                return await base.SendAsync(request, cancellationToken);
            await request.Content.LoadIntoBufferAsync(cancellationToken);
            var sent = (await request.Content.ReadAsStringAsync(cancellationToken)).ToLowerInvariant();
            // "present": a forwarded header of that name; "signed": the name quoted inside Signature-Input.
            var present = sent.Contains($"\"{Header}\":");
            var signed = sent.Contains($"\\u0022{Header}\\u0022") || sent.Contains($"\\\"{Header}\\\"");
            var response = await base.SendAsync(request, cancellationToken);
            await response.Content.LoadIntoBufferAsync(cancellationToken);
            var line = $"lab-geo present={present} signed={signed} status={(int)response.StatusCode}";
            try
            {
                using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
                foreach (var name in new[] { "action", "recommendedAction", "reasonCodes", "observedRules", "code" })
                    if (json.RootElement.TryGetProperty(name, out var value)) line += $" {name}={value.GetRawText()}";
            }
            catch (JsonException) { }
            Console.WriteLine(line);
            return response;
        }
    }
}

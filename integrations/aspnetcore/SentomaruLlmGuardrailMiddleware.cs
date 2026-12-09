using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>What the guardrail does on a route: inspect a prompt body, or an MCP JSON-RPC <c>tools/call</c>.</summary>
public enum SentomaruLlmGuardrailKind
{
    /// <summary>The request body is a prompt: JSON (every string at any depth) or plain text.</summary>
    Prompt,
    /// <summary>The request body is MCP JSON-RPC: a <c>tools/call</c> is checked against the tool allowlist and its arguments walked.</summary>
    McpToolCall,
}

/// <summary>4.38.0: options of <see cref="SentomaruLlmGuardrailMiddleware"/> (<c>Sentomaru:LlmGuardrails</c>).</summary>
public sealed class SentomaruLlmGuardrailOptions
{
    /// <summary>False (default): observe, redact and flag, never block. True: a suspected injection, a tool outside the allowlist,
    /// a body too large or too deep to inspect and an unsupported content type are refused.</summary>
    public bool Enforce { get; set; }

    /// <summary>True (default): the handler reads the redacted body (the personal data never reaches the code that calls the LLM).</summary>
    public bool RewriteBody { get; set; } = true;

    /// <summary>Largest body inspected, in bytes (default 64 KiB, at most 1 MiB).</summary>
    public int MaxBodyBytes { get; set; } = 64 * 1024;

    /// <summary>MCP tools a <c>tools/call</c> may name. Empty: every call is refused in Enforce and flagged in Observe.</summary>
    public ISet<string> AllowedMcpTools { get; } = new HashSet<string>(StringComparer.Ordinal);
}

/// <summary>Registered by AddSentomaruLlmGuardrails, so the middleware can refuse to start without it.</summary>
public sealed class SentomaruLlmGuardrailRegistration;

/// <summary>Endpoint metadata that turns the guardrail on for one route (see <see cref="SentomaruLlmGuardrailEndpointExtensions"/>).</summary>
public sealed record SentomaruLlmGuardrailMetadata(SentomaruLlmGuardrailKind Kind);

/// <summary>
/// 4.38.0 (Plano 46 finding 15 / W-B16): runs <see cref="SentomaruLlmGuardrailEngine"/> on routes marked with
/// <see cref="SentomaruLlmGuardrailMetadata"/>, BEFORE model binding, so the handler binds the redacted body. The result is in
/// <c>HttpContext.Items[SentomaruLlmGuardrailMiddleware.ResultItem]</c>. A refusal is 422 <c>llm-guardrail-blocked</c> with the
/// finding codes, 413 <c>llm-guardrail-body-limit</c> or 415 <c>llm-guardrail-content-type</c>, only in Enforce. The findings are
/// logged as codes, never the text. Pattern-based: see the limits on <see cref="SentomaruLlmGuardrailEngine"/>.
/// </summary>
public sealed class SentomaruLlmGuardrailMiddleware(RequestDelegate next, IOptions<SentomaruLlmGuardrailOptions> options,
    ILogger<SentomaruLlmGuardrailMiddleware> logger)
{
    public const string ResultItem = "Sentomaru.LlmGuardrail";
    private const int HardMaxBodyBytes = 1024 * 1024;

    public async Task InvokeAsync(HttpContext context)
    {
        var metadata = context.GetEndpoint()?.Metadata.GetMetadata<SentomaruLlmGuardrailMetadata>();
        if (metadata is null || HttpMethods.IsGet(context.Request.Method) || HttpMethods.IsHead(context.Request.Method))
        {
            await next(context);
            return;
        }
        var o = options.Value;
        var limit = Math.Clamp(o.MaxBodyBytes, 1, HardMaxBodyBytes);
        var body = await ReadAsync(context.Request, limit, context.RequestAborted);
        if (body is null)
        {
            if (await RefuseOrPass(context, o, ["body_too_large"], StatusCodes.Status413PayloadTooLarge, "llm-guardrail-body-limit")) return;
            await next(context);
            return;
        }
        var mediaType = context.Request.ContentType?.Split(';')[0].Trim().ToLowerInvariant();
        SentomaruLlmGuardrailResult result;
        byte[]? rewritten = null;
        if (mediaType is "application/json" || mediaType?.EndsWith("+json", StringComparison.Ordinal) == true)
        {
            JsonDocument document;
            try { document = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = SentomaruLlmGuardrailEngine.MaxJsonDepth + 2 }); }
            catch (JsonException)
            {
                if (await RefuseOrPass(context, o, ["json_invalid"], StatusCodes.Status422UnprocessableEntity, "llm-guardrail-blocked", body)) return;
                await next(context);
                return;
            }
            using (document)
            {
                (result, rewritten) = metadata.Kind == SentomaruLlmGuardrailKind.McpToolCall
                    ? Mcp(document.RootElement, o)
                    : Prompt(document.RootElement, o);
            }
        }
        else if (metadata.Kind == SentomaruLlmGuardrailKind.Prompt && mediaType is "text/plain")
        {
            result = SentomaruLlmGuardrailEngine.Inspect(Encoding.UTF8.GetString(body), o.Enforce);
            rewritten = Encoding.UTF8.GetBytes(result.RedactedText);
        }
        else
        {
            if (await RefuseOrPass(context, o, ["content_type_unsupported"], StatusCodes.Status415UnsupportedMediaType, "llm-guardrail-content-type", body)) return;
            await next(context);
            return;
        }

        context.Items[ResultItem] = result;
        if (result.Findings.Count > 0)
            logger.LogInformation("Sentomaru LLM guardrail {Route}: {Findings} (enforce={Enforce}, allowed={Allowed})",
                (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText ?? "?", string.Join(",", result.Findings), o.Enforce, result.Allowed);
        if (!result.Allowed)
        {
            context.Response.StatusCode = StatusCodes.Status422UnprocessableEntity;
            await context.Response.WriteAsJsonAsync(new { error = "llm-guardrail-blocked", findings = result.Findings }, context.RequestAborted);
            return;
        }
        Replace(context.Request, o.RewriteBody && rewritten is not null ? rewritten : body);
        await next(context);
    }

    private static (SentomaruLlmGuardrailResult, byte[]?) Prompt(JsonElement root, SentomaruLlmGuardrailOptions o)
    {
        var result = SentomaruLlmGuardrailEngine.InspectJson(root, o.Enforce);
        if (result.RedactedText.Length == 0) return (o.Enforce ? result : result with { Allowed = true }, null);
        return (result, Encoding.UTF8.GetBytes(result.RedactedText));
    }

    /// <summary>MCP JSON-RPC: only <c>tools/call</c> is checked (other methods pass); a batch is checked call by call.</summary>
    private static (SentomaruLlmGuardrailResult, byte[]?) Mcp(JsonElement root, SentomaruLlmGuardrailOptions o)
    {
        if (root.ValueKind == JsonValueKind.Array)
        {
            var findings = new List<string>();
            var allowed = true;
            var injection = false;
            var parts = new List<string>();
            foreach (var call in root.EnumerateArray())
            {
                var (one, bytes) = Mcp(call, o);
                allowed &= one.Allowed;
                injection |= one.PromptInjectionSuspected;
                foreach (var f in one.Findings) if (!findings.Contains(f)) findings.Add(f);
                parts.Add(bytes is null ? call.GetRawText() : Encoding.UTF8.GetString(bytes));
            }
            var text = "[" + string.Join(",", parts) + "]";
            return (new SentomaruLlmGuardrailResult(allowed, injection, findings, text), Encoding.UTF8.GetBytes(text));
        }
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("method", out var method) || method.ValueKind != JsonValueKind.String
            || method.GetString() != "tools/call")
            return (new SentomaruLlmGuardrailResult(true, false, [], root.GetRawText()), null);
        var parameters = root.TryGetProperty("params", out var p) && p.ValueKind == JsonValueKind.Object ? p : default;
        var name = parameters.ValueKind == JsonValueKind.Object && parameters.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String
            ? n.GetString() ?? "" : "";
        var arguments = parameters.ValueKind == JsonValueKind.Object && parameters.TryGetProperty("arguments", out var a) ? a : default;
        var tools = o.AllowedMcpTools as IReadOnlySet<string> ?? new HashSet<string>(o.AllowedMcpTools, StringComparer.Ordinal);
        var result = SentomaruLlmGuardrailEngine.EvaluateMcpToolCall(name, arguments, tools, o.Enforce);
        if (!o.Enforce && !result.Allowed) result = result with { Allowed = true };
        if (result.RedactedText.Length == 0) return (result, null);
        var node = System.Text.Json.Nodes.JsonNode.Parse(root.GetRawText())!;
        node["params"]!["arguments"] = System.Text.Json.Nodes.JsonNode.Parse(result.RedactedText);
        return (result, Encoding.UTF8.GetBytes(node.ToJsonString()));
    }

    /// <summary>Enforce: answers the refusal and returns true. Observe: records the finding, restores the body, returns false.</summary>
    private async Task<bool> RefuseOrPass(HttpContext context, SentomaruLlmGuardrailOptions o, string[] findings, int status, string code, byte[]? body = null)
    {
        context.Items[ResultItem] = new SentomaruLlmGuardrailResult(!o.Enforce, false, findings, "");
        logger.LogInformation("Sentomaru LLM guardrail {Route}: {Findings} (enforce={Enforce})",
            (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText ?? "?", string.Join(",", findings), o.Enforce);
        if (o.Enforce)
        {
            context.Response.StatusCode = status;
            await context.Response.WriteAsJsonAsync(new { error = code, findings }, context.RequestAborted);
            return true;
        }
        if (body is not null) Replace(context.Request, body);
        return false;
    }

    /// <summary>Reads up to <paramref name="limit"/> bytes; null when the body is larger. The body is buffered and rewound either way,
    /// so in Observe an oversized body reaches the handler whole, uninspected.</summary>
    private static async Task<byte[]?> ReadAsync(HttpRequest request, int limit, CancellationToken ct)
    {
        if (request.ContentLength > limit) return null;
        request.EnableBuffering(limit);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await request.Body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > limit)
            {
                request.Body.Position = 0;
                return null;
            }
            buffer.Write(chunk, 0, read);
        }
        request.Body.Position = 0;
        return buffer.ToArray();
    }

    private static void Replace(HttpRequest request, byte[] body)
    {
        request.Body = new MemoryStream(body, writable: false);
        request.ContentLength = body.Length;
    }
}

public static class SentomaruLlmGuardrailEndpointExtensions
{
    /// <summary>4.38.0: marks a Minimal API or MVC endpoint for the LLM guardrail (prompt body by default). Needs
    /// <c>app.UseSentomaruLlmGuardrails()</c> in the pipeline.</summary>
    public static TBuilder WithSentomaruLlmGuardrails<TBuilder>(this TBuilder builder, SentomaruLlmGuardrailKind kind = SentomaruLlmGuardrailKind.Prompt)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint => endpoint.Metadata.Add(new SentomaruLlmGuardrailMetadata(kind)));
        return builder;
    }

    /// <summary>4.38.0: adds <see cref="SentomaruLlmGuardrailMiddleware"/>. Place it after routing (implicit in a WebApplication) and
    /// before the endpoints; it only acts on endpoints marked with <see cref="WithSentomaruLlmGuardrails{TBuilder}"/>.</summary>
    public static IApplicationBuilder UseSentomaruLlmGuardrails(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        // IOptions<T> always resolves; the marker says AddSentomaruLlmGuardrails ran.
        if (app.ApplicationServices.GetService<SentomaruLlmGuardrailRegistration>() is null)
            throw new InvalidOperationException("Call services.AddSentomaruLlmGuardrails() before app.UseSentomaruLlmGuardrails().");
        return app.UseMiddleware<SentomaruLlmGuardrailMiddleware>();
    }
}

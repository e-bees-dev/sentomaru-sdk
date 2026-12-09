using System.Collections.Concurrent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace Sentomaru.AspNetCore;

/// <summary>Plano 46 / W-B10 (#607): enforcement mode for context-aware rate limiting.</summary>
public enum SentomaruRateLimitMode
{
    Observe,
    Enforce,
}

/// <summary>Plano 46 / W-B10 (#607): contextual key for sliding-window rate limiting beyond client IP.</summary>
public sealed record SentomaruRateLimitContext(
    string? Tenant,
    string? Subject,
    string? Session,
    string Operation);

/// <summary>Plano 46 / W-B10 (#607): result of one context-aware rate-limit check.</summary>
public sealed record SentomaruRateLimitDecision(
    bool Allowed,
    bool WouldBlock,
    SentomaruRateLimitMode Mode,
    int Count,
    int Limit,
    int RetryAfterSeconds);

/// <summary>Plano 46 / W-B10 (#607): configuration for <see cref="SentomaruSlidingWindowRateLimiter"/>.</summary>
public sealed class SentomaruContextRateLimitOptions
{
    public int DefaultLimit { get; set; } = 60;
    public TimeSpan DefaultWindow { get; set; } = TimeSpan.FromMinutes(1);
    public SentomaruRateLimitMode Mode { get; set; } = SentomaruRateLimitMode.Observe;
    public Dictionary<string, (int Limit, TimeSpan Window)> OperationLimits { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Action<SentomaruRateLimitContext, SentomaruRateLimitDecision>? OnViolation { get; set; }
}

/// <summary>Plano 46 / W-B10 (#607): context-aware rate limiter keyed by (tenant, subject, session, operation).</summary>
public interface ISentomaruContextRateLimiter
{
    SentomaruRateLimitDecision Check(SentomaruRateLimitContext context);
}

/// <summary>
/// Plano 46 / W-B10 (#607): thread-safe in-memory sliding-window rate limiter keyed by (tenant, subject, session, operation).
/// Protects critical operations behind corporate NAT/CGNAT where IP-only edge limits fail.
/// Bounded: at most <see cref="MaxKeys"/> live keys (a new key over the cap is answered as would-block and never stored), expired
/// buckets are swept when the cap is reached, and the key is a SHA-256 of tenant/subject/session/operation, so no raw subject or
/// session id stays in memory. In-process only: several instances keep independent windows.
/// </summary>
public sealed class SentomaruSlidingWindowRateLimiter : ISentomaruContextRateLimiter
{
    public const int MaxKeys = 100_000;

    private readonly SentomaruContextRateLimitOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<string, Bucket> _buckets = new(StringComparer.Ordinal);
    private readonly object _sweepGate = new();

    private sealed class Bucket(TimeSpan window)
    {
        public readonly object Gate = new();
        public readonly Queue<DateTimeOffset> Hits = new();
        public readonly TimeSpan Window = window;
        public DateTimeOffset Last = DateTimeOffset.MinValue;
    }

    /// <summary>Live keys (tests).</summary>
    public int KeyCount => _buckets.Count;

    public SentomaruSlidingWindowRateLimiter(SentomaruContextRateLimitOptions options, TimeProvider? timeProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public SentomaruRateLimitDecision Check(SentomaruRateLimitContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var (limit, window) = _options.OperationLimits.TryGetValue(context.Operation, out var custom)
            ? (Math.Max(1, custom.Limit), custom.Window > TimeSpan.Zero ? custom.Window : TimeSpan.FromSeconds(1))
            : (Math.Max(1, _options.DefaultLimit), _options.DefaultWindow > TimeSpan.Zero ? _options.DefaultWindow : TimeSpan.FromSeconds(1));

        var now = _timeProvider.GetUtcNow();
        var cutoff = now - window;
        var key = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
            $"{Clean(context.Tenant)}|{Clean(context.Subject)}|{Clean(context.Session)}|{Clean(context.Operation)}")));

        if (!_buckets.TryGetValue(key, out var bucket))
        {
            if (_buckets.Count >= MaxKeys) Sweep(now);
            if (_buckets.Count >= MaxKeys)
            {
                var full = new SentomaruRateLimitDecision(_options.Mode == SentomaruRateLimitMode.Observe, true, _options.Mode, 0, limit,
                    Math.Max(1, (int)Math.Ceiling(window.TotalSeconds)));
                Notify(context, full);
                return full;
            }
            bucket = _buckets.GetOrAdd(key, _ => new Bucket(window));
        }

        SentomaruRateLimitDecision decision;
        lock (bucket.Gate)
        {
            while (bucket.Hits.Count > 0 && bucket.Hits.Peek() <= cutoff)
                bucket.Hits.Dequeue();

            var wouldBlock = bucket.Hits.Count >= limit;
            if (!wouldBlock)
                bucket.Hits.Enqueue(now);
            bucket.Last = now;

            var retryAfterSec = wouldBlock && bucket.Hits.Count > 0
                ? Math.Max(1, (int)Math.Ceiling((bucket.Hits.Peek() + window - now).TotalSeconds))
                : 0;

            var allowed = _options.Mode == SentomaruRateLimitMode.Observe || !wouldBlock;
            decision = new SentomaruRateLimitDecision(allowed, wouldBlock, _options.Mode, bucket.Hits.Count, limit, retryAfterSec);
        }

        Notify(context, decision);
        return decision;
    }

    private void Notify(SentomaruRateLimitContext context, SentomaruRateLimitDecision decision)
    {
        if (decision.WouldBlock && _options.OnViolation is not null)
        {
            try { _options.OnViolation(context, decision); } catch { /* never throw on telemetry callback */ }
        }
    }

    /// <summary>Drops every bucket whose newest hit is outside its own window. Runs only when the cap is reached, one sweep at a time.</summary>
    private void Sweep(DateTimeOffset now)
    {
        lock (_sweepGate)
        {
            if (_buckets.Count < MaxKeys) return;
            foreach (var (key, bucket) in _buckets)
            {
                lock (bucket.Gate)
                {
                    if (bucket.Last <= now - bucket.Window) _buckets.TryRemove(key, out _);
                }
            }
        }
    }

    private static string Clean(string? value) =>
        string.IsNullOrWhiteSpace(value) ? "-" : value.Trim().Replace('|', '_');
}

internal static class SentomaruRateLimit
{
    /// <summary>A protected action without a registered limiter fails closed (500), it never runs unlimited.</summary>
    public static ISentomaruContextRateLimiter Required(HttpContext context) =>
        context.RequestServices.GetService<ISentomaruContextRateLimiter>()
        ?? throw new InvalidOperationException(
            "Sentomaru rate limit used without ISentomaruContextRateLimiter: call services.AddSentomaruContextRateLimiter().");

    /// <summary>
    /// The key of one request. A caller with neither subject nor session (an anonymous login) is told apart by its source
    /// address, so one client cannot exhaust everybody's window.
    /// </summary>
    public static SentomaruRateLimitContext ContextOf(HttpContext context, string operation)
    {
        var user = context.User;
        var subject = user.FindFirst("sub")?.Value ?? user.Identity?.Name;
        var session = user.FindFirst("sid")?.Value;
        if (string.IsNullOrWhiteSpace(subject) && string.IsNullOrWhiteSpace(session))
            subject = "ip:" + Address(context.Connection.RemoteIpAddress);
        return new SentomaruRateLimitContext(user.FindFirst("tenant_id")?.Value ?? user.FindFirst("tid")?.Value, subject, session, operation);
    }

    /// <summary>IPv4 as is (also when mapped into IPv6); IPv6 by its /64, which one client usually holds whole.</summary>
    private static string Address(System.Net.IPAddress? address)
    {
        if (address is null) return "unknown";
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return address.ToString();
        var bytes = address.GetAddressBytes();
        Array.Clear(bytes, 8, 8);
        return new System.Net.IPAddress(bytes) + "/64";
    }
}

/// <summary>Plano 46 / W-B10 (#607): declarative MVC filter applying context-aware rate limiting.</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class SentomaruRateLimitAttribute(string operation) : Attribute, IAsyncActionFilter
{
    public string Operation { get; } = operation;

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var limiter = SentomaruRateLimit.Required(context.HttpContext);

        var decision = limiter.Check(SentomaruRateLimit.ContextOf(context.HttpContext, Operation));

        if (!decision.Allowed)
        {
            context.HttpContext.Response.Headers.RetryAfter = decision.RetryAfterSeconds.ToString();
            context.Result = new ObjectResult(new { error = "rate-limit-exceeded", operation = Operation, retryAfterSeconds = decision.RetryAfterSeconds })
            {
                StatusCode = StatusCodes.Status429TooManyRequests,
            };
            return;
        }
        await next().ConfigureAwait(false);
    }
}

/// <summary>Plano 46 / W-B10 (#607): Minimal API endpoint filter applying context-aware rate limiting.</summary>
public sealed class SentomaruRateLimitEndpointFilter(string operation) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var limiter = SentomaruRateLimit.Required(context.HttpContext);

        var decision = limiter.Check(SentomaruRateLimit.ContextOf(context.HttpContext, operation));

        if (!decision.Allowed)
        {
            context.HttpContext.Response.Headers.RetryAfter = decision.RetryAfterSeconds.ToString();
            return Results.Json(
                new { error = "rate-limit-exceeded", operation, retryAfterSeconds = decision.RetryAfterSeconds },
                statusCode: StatusCodes.Status429TooManyRequests);
        }
        return await next(context).ConfigureAwait(false);
    }
}

public static class SentomaruRateLimitEndpointExtensions
{
    /// <summary>Plano 46 / W-B10 (#607): attaches <see cref="SentomaruRateLimitEndpointFilter"/> to a Minimal API endpoint.</summary>
    public static TBuilder RequireSentomaruRateLimit<TBuilder>(this TBuilder builder, string operation)
        where TBuilder : IEndpointConventionBuilder
    {
        builder.AddEndpointFilter(new SentomaruRateLimitEndpointFilter(operation));
        return builder;
    }
}

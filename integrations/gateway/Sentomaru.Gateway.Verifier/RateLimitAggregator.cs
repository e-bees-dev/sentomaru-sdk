namespace Sentomaru.Gateway.Verifier;

/// <summary>One aggregated count of requests over a route's context rate limit. No subject, session or IP: only the tenant (as a SHA-256), the
/// route's operation, the limiter mode and the outcome.</summary>
public sealed record RateLimitAggregate(string TenantDigest, string Operation, string Mode, string Outcome, DateTimeOffset WindowStart, long Count);

/// <summary>
/// Plano 46 / W-B10 (#607): in-memory buffer of rate-limit violations, per (tenant digest, operation, mode, outcome, minute), to be sent to Threat
/// in batches by <see cref="RateLimitFlushService"/>. Bounded: at most
/// <see cref="MaxKeys"/> live keys; a violation that would need a new key over the cap is only counted in <see cref="Dropped"/>.
/// </summary>
public sealed class RateLimitAggregator
{
    public const int MaxKeys = 5_000;
    private readonly Func<DateTimeOffset> _clock;
    private readonly object _sync = new();
    private readonly Dictionary<(string Tenant, string Operation, string Mode, string Outcome, DateTimeOffset Window), long> _counts = new();
    private long _dropped;

    public RateLimitAggregator(Func<DateTimeOffset>? clock = null) => _clock = clock ?? (() => DateTimeOffset.UtcNow);

    public long Dropped { get { lock (_sync) return _dropped; } }

    public void Record(string? tenant, string? operation, string mode, bool blocked)
    {
        var digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(string.IsNullOrWhiteSpace(tenant) ? "-" : tenant.Trim()))).ToLowerInvariant();
        var now = _clock().ToUniversalTime();
        var window = new DateTimeOffset(now.Year, now.Month, now.Day, now.Hour, now.Minute, 0, TimeSpan.Zero);
        var key = (digest, CleanOperation(operation), mode == "enforce" ? "enforce" : "observe",
            blocked ? "blocked" : "would-block", window);
        lock (_sync)
        {
            if (_counts.TryGetValue(key, out var n)) _counts[key] = n + 1;
            else if (_counts.Count < MaxKeys) _counts[key] = 1;
            else _dropped++;
        }
    }

    /// <summary>The operation as the API accepts it: 1 to 128 of letters, digits and <c>. _ : / -</c>.</summary>
    private static string CleanOperation(string? operation)
    {
        if (string.IsNullOrWhiteSpace(operation)) return "-";
        var clean = new string(operation.Trim().Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or ':' or '/' or '-' ? c : '_').ToArray());
        return clean.Length > 128 ? clean[..128] : clean;
    }

    /// <summary>Takes only the minutes already over (one event per key and minute), at most <paramref name="max"/> of them.</summary>
    public IReadOnlyList<RateLimitAggregate> DrainCompleted(int max)
    {
        var now = _clock().ToUniversalTime();
        var current = new DateTimeOffset(now.Year, now.Month, now.Day, now.Hour, now.Minute, 0, TimeSpan.Zero);
        lock (_sync)
        {
            var keys = _counts.Keys.Where(k => k.Window < current).OrderBy(k => k.Window).Take(max).ToList();
            var batch = keys.Select(k => new RateLimitAggregate(k.Tenant, k.Operation, k.Mode, k.Outcome, k.Window, _counts[k])).ToList();
            foreach (var key in keys) _counts.Remove(key);
            return batch;
        }
    }

    /// <summary>Takes everything buffered. On a failed send the caller gives it back with <see cref="Restore"/>.</summary>
    public IReadOnlyList<RateLimitAggregate> Drain()
    {
        lock (_sync)
        {
            var batch = _counts.Select(c => new RateLimitAggregate(c.Key.Tenant, c.Key.Operation, c.Key.Mode, c.Key.Outcome, c.Key.Window, c.Value))
                .OrderBy(a => a.WindowStart).ThenBy(a => a.Operation, StringComparer.Ordinal).ThenBy(a => a.Mode, StringComparer.Ordinal).ToList();
            _counts.Clear();
            return batch;
        }
    }

    public void Restore(IEnumerable<RateLimitAggregate> batch)
    {
        lock (_sync)
        {
            foreach (var a in batch)
            {
                var key = (a.TenantDigest, a.Operation, a.Mode, a.Outcome, a.WindowStart);
                if (_counts.TryGetValue(key, out var n)) _counts[key] = n + a.Count;
                else if (_counts.Count < MaxKeys) _counts[key] = a.Count;
                else _dropped += a.Count;
            }
        }
    }
}

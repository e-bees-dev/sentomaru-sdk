namespace Sentomaru.Gateway.Verifier;

/// <summary>Plano 46 / W-B10 (#607): context-aware sliding-window rate limiter for Sentomaru.Gateway.Verifier.</summary>
public sealed record GatewayRateLimitDecision(
    bool Allowed,
    bool WouldBlock,
    string Mode,
    int Count,
    int Limit,
    int RetryAfterSeconds);

/// <summary>
/// Wired per route in <c>VerifierApp</c> (route member <c>rateLimit</c>, off when absent; one instance per route). Bounded: at most
/// <see cref="MaxKeys"/> live keys (a new key over the cap is answered as would-block, never stored), empty buckets are dropped, and the
/// key is a SHA-256 of tenant/subject/session/operation, so no raw subject or session id stays in memory.
/// </summary>
public sealed class GatewayContextRateLimiter
{
    public const int MaxKeys = 100_000;
    private readonly int _limit;
    private readonly TimeSpan _window;
    private readonly string _mode;
    private readonly Func<DateTimeOffset> _clock;
    private readonly object _sync = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _buckets = new(StringComparer.Ordinal);

    public GatewayContextRateLimiter(int limit = 60, TimeSpan? window = null, string mode = "observe", Func<DateTimeOffset>? clock = null)
    {
        _limit = Math.Max(1, limit);
        _window = window is { Ticks: > 0 } w ? w : TimeSpan.FromMinutes(1);
        _mode = string.Equals(mode, "enforce", StringComparison.OrdinalIgnoreCase) ? "enforce" : "observe";
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public GatewayRateLimitDecision Check(string? tenant, string? subject, string? session, string? operation)
    {
        static string Clean(string? s) => string.IsNullOrWhiteSpace(s) ? "-" : s.Trim().Replace('|', '_');
        var key = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes($"{Clean(tenant)}|{Clean(subject)}|{Clean(session)}|{Clean(operation)}")));
        var now = _clock();
        var cutoff = now - _window;

        lock (_sync)
        {
            if (!_buckets.TryGetValue(key, out var queue))
            {
                if (_buckets.Count >= MaxKeys) Sweep(cutoff);
                if (_buckets.Count >= MaxKeys)
                    return new GatewayRateLimitDecision(_mode == "observe", true, _mode, 0, _limit, (int)Math.Ceiling(_window.TotalSeconds));
                queue = new Queue<DateTimeOffset>();
                _buckets[key] = queue;
            }
            while (queue.Count > 0 && queue.Peek() <= cutoff) queue.Dequeue();

            var wouldBlock = queue.Count >= _limit;
            if (!wouldBlock) queue.Enqueue(now);

            var retry = 0;
            if (wouldBlock && queue.Count > 0)
            {
                var remaining = (queue.Peek() + _window - now).TotalSeconds;
                retry = Math.Max(1, (int)Math.Ceiling(remaining));
            }
            return new GatewayRateLimitDecision(_mode == "observe" || !wouldBlock, wouldBlock, _mode, queue.Count, _limit, retry);
        }
    }

    /// <summary>Drops every bucket whose newest hit is outside the window. Called under the lock, only when the cap is reached.</summary>
    private void Sweep(DateTimeOffset cutoff)
    {
        foreach (var stale in _buckets.Where(b => b.Value.Count == 0 || b.Value.Last() <= cutoff).Select(b => b.Key).ToList())
            _buckets.Remove(stale);
    }

    /// <summary>Live keys (tests).</summary>
    public int KeyCount { get { lock (_sync) return _buckets.Count; } }
}

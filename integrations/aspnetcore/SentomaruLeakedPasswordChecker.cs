using System.Security.Cryptography;
using System.Text;

namespace Sentomaru.AspNetCore;

/// <summary>Plano 46 / W-B11 (#608): result of a k-anonymous leaked-credential range check (zero plaintext password leaves the host).</summary>
public sealed record SentomaruLeakedPasswordResult(
    bool Compromised,
    int BreachCount,
    bool Checked,
    string Outcome);

/// <summary>Plano 46 / W-B11 (#608): configuration options for <see cref="ISentomaruLeakedPasswordChecker"/> DI registration.</summary>
public sealed class SentomaruLeakedPasswordOptions
{
    public const string DefaultSectionName = "Sentomaru:LeakedPassword";

    /// <summary>Opt-in switch (off by default). When false, checks return Outcome = "disabled" without any network call.</summary>
    public bool Enabled { get; set; }

    /// <summary>Configured k-anonymous range endpoint base URI (e.g. an HIBP-compatible /range/ base URL). Must end with '/'.</summary>
    public Uri? RangeEndpointBase { get; set; }

    /// <summary>Fail-open per-request timeout (default 2 seconds).</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>How long the answer for one 5-character prefix is reused (default 5 minutes; zero turns the cache off).</summary>
    public TimeSpan CacheTtl { get; set; } = TimeSpan.FromMinutes(5);
}

/// <summary>Plano 46 / W-B11 (#608): k-anonymous leaked password checker for anti-ATO step-up gating.</summary>
public interface ISentomaruLeakedPasswordChecker
{
    Task<SentomaruLeakedPasswordResult> CheckAsync(string password, CancellationToken cancellationToken = default);
}

/// <summary>
/// Plano 46 / W-B11 (#608): computes SHA-1 locally, sends ONLY the 5-character hex prefix to a k-anonymous range API
/// (default HIBP-compatible range endpoint), and checks suffix presence in memory. Fail-open on network/timeout errors.
/// Never logs the password or its hash.
/// </summary>
public sealed class SentomaruKAnonLeakedPasswordChecker : ISentomaruLeakedPasswordChecker
{
    internal const string HttpClientName = "Sentomaru.LeakedPassword";
    private const int MaxCachedPrefixes = 256;
    private readonly Func<HttpClient> _http;
    private readonly Func<SentomaruLeakedPasswordOptions> _options;

    // The key is the range address (base and 5-character prefix); the value is the public range answer. Neither the password
    // nor its full hash is kept.
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Uri, (DateTimeOffset Until, string Body)> _cache = new();

    public SentomaruKAnonLeakedPasswordChecker(HttpClient httpClient, Uri rangeBaseUri, TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(rangeBaseUri);
        var options = new SentomaruLeakedPasswordOptions
        {
            Enabled = true, RangeEndpointBase = rangeBaseUri, Timeout = timeout ?? TimeSpan.FromSeconds(2),
        };
        _http = () => httpClient;
        _options = () => options;
    }

    internal SentomaruKAnonLeakedPasswordChecker(Func<HttpClient> clients, Func<SentomaruLeakedPasswordOptions> options)
    {
        _http = clients ?? throw new ArgumentNullException(nameof(clients));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public static (string Prefix, string Suffix) HashPrefixSuffix(string password)
    {
        var hash = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
        return (hash[..5], hash[5..]);
    }

    public async Task<SentomaruLeakedPasswordResult> CheckAsync(string password, CancellationToken cancellationToken = default)
    {
        var options = _options();
        if (!options.Enabled || options.RangeEndpointBase is not { } configured)
            return new SentomaruLeakedPasswordResult(false, 0, false, "disabled");

        if (string.IsNullOrEmpty(password))
            return new SentomaruLeakedPasswordResult(false, 0, false, "empty");

        var (prefix, suffix) = HashPrefixSuffix(password);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(options.Timeout > TimeSpan.Zero ? options.Timeout : TimeSpan.FromSeconds(2));

        try
        {
            // Without the final slash the last segment of the base would be replaced by the prefix.
            var root = configured.AbsoluteUri.EndsWith('/') ? configured : new Uri(configured.AbsoluteUri + "/");
            var url = new Uri(root, prefix);
            var now = DateTimeOffset.UtcNow;
            string body;
            if (options.CacheTtl > TimeSpan.Zero && _cache.TryGetValue(url, out var cached) && cached.Until > now)
            {
                body = cached.Body;
            }
            else
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.TryAddWithoutValidation("Add-Padding", "true");
                req.Headers.TryAddWithoutValidation("User-Agent", "Sentomaru.AspNetCore");
                using var res = await _http().SendAsync(req, cts.Token).ConfigureAwait(false);
                if (!res.IsSuccessStatusCode)
                    return new SentomaruLeakedPasswordResult(false, 0, false, "http_error");
                body = await res.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                Remember(url, body, now, options.CacheTtl);
            }

            var count = MatchSuffix(body, suffix);
            return new SentomaruLeakedPasswordResult(count > 0, count, true, count > 0 ? "compromised" : "not_found");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new SentomaruLeakedPasswordResult(false, 0, false, "timeout");
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return new SentomaruLeakedPasswordResult(false, 0, false, "error");
        }
    }

    private void Remember(Uri url, string body, DateTimeOffset now, TimeSpan ttl)
    {
        if (ttl <= TimeSpan.Zero) return;
        if (_cache.Count >= MaxCachedPrefixes)
        {
            foreach (var (key, entry) in _cache)
                if (entry.Until <= now) _cache.TryRemove(key, out _);
            if (_cache.Count >= MaxCachedPrefixes) _cache.Clear();
        }
        _cache[url] = (now + ttl, body);
    }

    public static int MatchSuffix(string rangeBody, string suffix)
    {
        foreach (var line in rangeBody.Split('\n'))
        {
            var span = line.AsSpan().Trim();
            var sep = span.IndexOf(':');
            if (sep <= 0) continue;
            if (span[..sep].Equals(suffix.AsSpan(), StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(span[(sep + 1)..], out var count))
            {
                return Math.Max(0, count);
            }
        }
        return 0;
    }
}

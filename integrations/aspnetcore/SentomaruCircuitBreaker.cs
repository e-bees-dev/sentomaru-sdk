using System.Net;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.29.0 (#587): configuration for the built-in fail-open circuit breaker protecting host backends from
/// Sentomaru API unavailability. 4xx answers are valid protocol responses and never trip the breaker.
/// </summary>
public sealed class SentomaruCircuitBreakerOptions
{
    public bool Enabled { get; set; }
    public int FailureThreshold { get; set; } = 5;
    public TimeSpan OpenDuration { get; set; } = TimeSpan.FromSeconds(30);
    /// <summary>Plano 46 / W-B15 (#607): optional callback fired when the breaker transitions to open (e.g. emit ITSM alert).</summary>
    public Action<DateTimeOffset>? OnOpened { get; set; }
}

/// <summary>
/// 4.29.0 (#587): lightweight, lock-based circuit breaker with half-open single-probe recovery.
/// Opens after <c>FailureThreshold</c> consecutive transport/5xx failures and stays open for <c>OpenDuration</c>;
/// once expired, allows exactly one probe request through: success closes the breaker, failure reopens it.
/// </summary>
public sealed class SentomaruCircuitBreaker
{
    private readonly object _gate = new();
    private readonly TimeProvider _timeProvider;
    private readonly int _threshold;
    private readonly TimeSpan _openDuration;
    private readonly Action<DateTimeOffset>? _onOpened;
    private int _failures;
    private DateTimeOffset? _openedAt;
    private bool _probeInFlight;

    public SentomaruCircuitBreaker(SentomaruCircuitBreakerOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _threshold = Math.Max(1, options.FailureThreshold);
        _openDuration = options.OpenDuration > TimeSpan.Zero ? options.OpenDuration : TimeSpan.FromSeconds(30);
        _onOpened = options.OnOpened;
    }

    public bool IsOpen
    {
        get
        {
            lock (_gate)
            {
                if (_openedAt is null) return false;
                return _timeProvider.GetUtcNow() - _openedAt.Value < _openDuration || _probeInFlight;
            }
        }
    }

    /// <summary>Attempts to allow a request through. Returns false when the breaker is open (or a half-open probe is already running).</summary>
    public bool TryEnter()
    {
        lock (_gate)
        {
            if (_openedAt is null) return true;
            if (_timeProvider.GetUtcNow() - _openedAt.Value < _openDuration) return false;
            if (_probeInFlight) return false;
            _probeInFlight = true;
            return true;
        }
    }

    /// <summary>Records a healthy response (any 2xx/3xx/4xx HTTP answer). Closes the breaker.</summary>
    public void RecordSuccess()
    {
        lock (_gate)
        {
            _failures = 0;
            _openedAt = null;
            _probeInFlight = false;
        }
    }

    /// <summary>Records a 5xx or transport/timeout failure. Opens (or reopens) the breaker once threshold is reached.</summary>
    public void RecordFailure()
    {
        DateTimeOffset? openedNow = null;
        lock (_gate)
        {
            if (_probeInFlight)
            {
                _probeInFlight = false;
                _openedAt = _timeProvider.GetUtcNow();
                openedNow = _openedAt;
            }
            else
            {
                _failures++;
                if (_failures >= _threshold && _openedAt is null)
                {
                    _openedAt = _timeProvider.GetUtcNow();
                    openedNow = _openedAt;
                }
            }
        }
        if (openedNow is { } at && _onOpened is not null)
        {
            try { _onOpened(at); } catch { /* never throw on telemetry callback */ }
        }
    }
}

/// <summary>
/// 4.29.0 (#587): HTTP delegating handler backed by <see cref="SentomaruCircuitBreaker"/>.
/// Short-circuits with <c>503 Service Unavailable</c> when open; 4xx responses count as healthy communication and close the breaker.
/// </summary>
public sealed class SentomaruCircuitBreakerHandler(SentomaruCircuitBreaker breaker) : DelegatingHandler
{
    private readonly SentomaruCircuitBreaker _breaker = breaker ?? throw new ArgumentNullException(nameof(breaker));

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (!_breaker.TryEnter())
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { RequestMessage = request };

        try
        {
            var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if ((int)response.StatusCode >= 500)
                _breaker.RecordFailure();
            else
                _breaker.RecordSuccess();
            return response;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            _breaker.RecordFailure();
            throw;
        }
    }
}

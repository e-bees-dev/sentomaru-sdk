namespace Sentomaru.AspNetCore;

/// <summary>
/// Plano 46 / W-B15 (#607 — OWASP A10:2025): per-operation resilience mode when Sentomaru is unreachable, times out, or returns 5xx.
/// <list type="bullet">
///   <item><see cref="FailOpen"/>: default for browsing/read paths; never blocks the user when Sentomaru is unavailable.</item>
///   <item><see cref="FailClosed"/>: for critical operations (signing, PIX, account recovery); deterministically triggers <c>RequiresStepUp</c>/<c>FailClosedTriggered</c>.</item>
/// </list>
/// </summary>
public enum SentomaruResilienceMode
{
    FailOpen,
    FailClosed,
}

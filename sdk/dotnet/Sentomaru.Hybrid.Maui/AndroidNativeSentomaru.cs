namespace Sentomaru.Hybrid.Maui;

/// <summary>
/// D-22 H-1: <see cref="INativeSentomaru"/> over a blocking text transport shaped exactly like Android's
/// `SentomaruTextBridge.call(method, argsJson, timeoutMs): String` (`sdk/hybrid-core/.../TextBridge.kt`) — JSON
/// arguments in, JSON reply out, canonical Base64 for <c>sign</c>'s <c>body</c> and <c>sealedLoad</c>'s reply, via the
/// same <see cref="BridgeEnvelope"/> every other text-channel adapter uses. No method, argument or retry beyond the
/// facade's own.
///
/// The transport is injected on purpose: this class, and a fake-transport test of it, compile and run on any .NET
/// runner, without the <c>android</c> workload. The real transport — the MAUI binding library calling into the
/// hybrid-core AAR's actual <c>SentomaruTextBridge</c> — is a separate layer this round does not build (spec
/// 2026-11-17-sentomaru-d22-maui-camada-nativa.md, section 5: it needs a runner with that workload, and an open
/// decision on how MSBuild gets the AAR).
///
/// <c>SentomaruTextBridge.call</c> blocks its caller (it posts replies to Android's main looper, so calling it from
/// there would deadlock), so it always runs on a pool thread here, never on <see cref="CallAsync"/>'s own caller.
/// <paramref name="cancellationToken"/>-style cancellation only stops waiting for the result: the contract's detach
/// rule treats an in-flight call as not cancelled, and a blocking native call cannot be interrupted from here.
/// </summary>
public sealed class AndroidNativeSentomaru : TextChannelNativeSentomaru
{
    /// <param name="call">(method, argsJson, timeoutMs) -&gt; replyJson, the exact shape of the real
    /// `SentomaruTextBridge.call`.</param>
    /// <param name="timeoutMs">Forwarded as-is; matches the real binding's own default
    /// (`SentomaruTextBridge.DEFAULT_TIMEOUT_MS`, 35 000 ms) unless the caller overrides it.</param>
    public AndroidNativeSentomaru(Func<string, string, long, string> call, long timeoutMs = DefaultTimeoutMs) : base(call, timeoutMs) { }
}

#nullable enable
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Sentomaru.Hybrid;

namespace Sentomaru.Unity
{
    /// <summary>What <see cref="SentomaruReattestation.RunIfDueAsync"/> did.</summary>
    public enum ReattestationOutcome
    {
        /// <summary>The platform's native layer has no <c>reattest*</c> (iOS, Editor): nothing was called.</summary>
        Unsupported,
        /// <summary>The native side said re-attestation is not due: nothing was sent.</summary>
        NotDue,
        /// <summary>The native side ran <c>reattestIfDue</c>; <see cref="ReattestationResult.Reply"/> holds its map (completed, or not-now with a reason).</summary>
        Ran,
    }

    public sealed class ReattestationResult
    {
        public ReattestationOutcome Outcome { get; }
        public IReadOnlyDictionary<string, object?>? Reply { get; }
        public ReattestationResult(ReattestationOutcome outcome, IReadOnlyDictionary<string, object?>? reply = null) { Outcome = outcome; Reply = reply; }
    }

    /// <summary>
    /// One call a game can make at a safe moment (after a scene load, on resume): re-attest when the native side says it is due, and
    /// do nothing, without an exception, where the platform has no <c>reattest*</c>. It adds no policy of its own: due-ness, rate
    /// limits and the request are the native SDK's. Failures other than "unsupported" propagate as <see cref="SentomaruException"/>.
    /// </summary>
    public static class SentomaruReattestation
    {
        /// <param name="runtimePlatform"><c>Application.platform.ToString()</c>.</param>
        public static async Task<ReattestationResult> RunIfDueAsync(SentomaruSdk sdk, string runtimePlatform, bool? strongBox = null, CancellationToken cancellationToken = default)
        {
            if (sdk is null) throw new System.ArgumentNullException(nameof(sdk));
            if (!SentomaruCapabilities.IsSupportedOnRuntimePlatform(runtimePlatform, "reattestIfDue")) return new ReattestationResult(ReattestationOutcome.Unsupported);
            if (!await sdk.ReattestationDueAsync(cancellationToken).ConfigureAwait(false)) return new ReattestationResult(ReattestationOutcome.NotDue);
            var reply = await sdk.ReattestIfDueAsync(strongBox, cancellationToken).ConfigureAwait(false);
            return new ReattestationResult(ReattestationOutcome.Ran, reply);
        }

        /// <summary>
        /// One line naming what a <c>reattest</c> / <c>reattestIfDue</c> reply says: <c>outcome=completed</c>, <c>outcome=notNow reason=&lt;name&gt;</c>,
        /// <c>outcome=refused code=&lt;code&gt; status=&lt;n&gt;</c> or <c>outcome=unknown</c> when the map has no known <c>outcome</c>. It copies no
        /// identifier, session or server text from the reply, so the line is safe to log.
        /// </summary>
        public static string Describe(IReadOnlyDictionary<string, object?>? reply)
        {
            if (reply is null || !reply.TryGetValue("outcome", out var o) || !(o is string outcome)) return "outcome=unknown";
            switch (outcome)
            {
                case "completed": return "outcome=completed";
                case "notNow": return "outcome=notNow reason=" + Field(reply, "reason");
                case "refused": return "outcome=refused code=" + Field(reply, "code") + " status=" + Field(reply, "status");
                default: return "outcome=unknown";
            }
        }

        private static string Field(IReadOnlyDictionary<string, object?> reply, string key)
            => reply.TryGetValue(key, out var v) && v != null ? System.Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) ?? "?" : "?";
    }
}

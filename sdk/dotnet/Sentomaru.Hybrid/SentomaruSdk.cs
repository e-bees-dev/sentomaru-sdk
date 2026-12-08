using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
namespace Sentomaru.Hybrid
{
    /// <summary>
    /// The single native entry of the layer (D-22a/b/c): a method name of contracts/sdk/hybrid-bridge-v1.json and its arguments by the
    /// contract's names. A platform adapter (.NET for Android binding, Unity JNI) implements it; it answers the value of the call or throws
    /// <see cref="SentomaruException"/> with the stable code. Byte arrays cross as <c>byte[]</c> (the adapter converts if its channel is text).
    /// </summary>
    public interface INativeSentomaru
    {
        Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default);
    }

    /// <summary>An error of the SDK or of the bridge, with the stable <see cref="Code"/> of hybrid-bridge-v1.</summary>
    public sealed class SentomaruException : Exception
    {
        public string Code { get; }
        public SentomaruException(string code, string? message = null, Exception? inner = null) : base(message ?? code, inner) => Code = code;
    }

    /// <summary>
    /// One method per method of hybrid-bridge-v1 (name + "Async"), parameters named exactly as the contract's arguments, in its order. It adds
    /// no method, no default value and no retry: an omitted option goes as null. A native failure with a stable code keeps it; anything else is
    /// a <c>ChannelError</c>. ContractTests drives this class from the contract JSON.
    /// </summary>
    public sealed class SentomaruSdk
    {
        private readonly INativeSentomaru _native;
        public SentomaruSdk(INativeSentomaru native) => _native = native ?? throw new ArgumentNullException(nameof(native));

        private async Task<object?> Call(string method, CancellationToken ct, params (string Name, object? Value)[] args)
        {
            var map = new Dictionary<string, object?>(args.Length);
            foreach (var (name, value) in args) map[name] = value;
            try { return await _native.CallAsync(method, map, ct).ConfigureAwait(false); }
            catch (SentomaruException) { throw; }
            catch (OperationCanceledException) { throw; }
            catch (Exception e) { throw new SentomaruException("ChannelError", e.Message, e); }
        }

        private static T As<T>(object? value, string method) =>
            value is T typed ? typed : throw new SentomaruException("ChannelError", $"{method}: unexpected native reply");
        private static string? AsStringOrNull(object? value, string method) =>
            value is null ? null : value as string ?? throw new SentomaruException("ChannelError", $"{method}: unexpected native reply");

        public async Task InitializeAsync(string organization, string app, string environment, string enrollmentUrl, IReadOnlyList<string> allowedHosts,
            int? rotationGracePeriodDays = null, long? playIntegrityCloudProjectNumber = null, string? renewalUrl = null, string? reattestationChallengeUrl = null,
            string? reattestationSubmitUrl = null, int? reattestationMinIntervalSeconds = null, CancellationToken cancellationToken = default)
            => await Call("initialize", cancellationToken, (nameof(organization), organization), (nameof(app), app), (nameof(environment), environment),
                (nameof(enrollmentUrl), enrollmentUrl), (nameof(allowedHosts), allowedHosts), (nameof(rotationGracePeriodDays), rotationGracePeriodDays),
                (nameof(playIntegrityCloudProjectNumber), playIntegrityCloudProjectNumber), (nameof(renewalUrl), renewalUrl),
                (nameof(reattestationChallengeUrl), reattestationChallengeUrl), (nameof(reattestationSubmitUrl), reattestationSubmitUrl),
                (nameof(reattestationMinIntervalSeconds), reattestationMinIntervalSeconds)).ConfigureAwait(false);

        public async Task<string> StateAsync(CancellationToken cancellationToken = default) => As<string>(await Call("state", cancellationToken).ConfigureAwait(false), "state");
        public async Task<string?> ReenrollmentReasonAsync(CancellationToken cancellationToken = default) => AsStringOrNull(await Call("reenrollmentReason", cancellationToken).ConfigureAwait(false), "reenrollmentReason");

        public async Task<IReadOnlyDictionary<string, object?>> EnrollAsync(EnrollmentChallenge challenge, bool? strongBox = null, bool? requiresHardware = null, CancellationToken cancellationToken = default)
            => As<IReadOnlyDictionary<string, object?>>(await Call("enroll", cancellationToken, (nameof(challenge), challenge.ToArgument()), (nameof(strongBox), strongBox), (nameof(requiresHardware), requiresHardware)).ConfigureAwait(false), "enroll");

        public async Task<IReadOnlyDictionary<string, object?>> RotateAsync(EnrollmentChallenge challenge, bool? strongBox = null, bool? requiresHardware = null, CancellationToken cancellationToken = default)
            => As<IReadOnlyDictionary<string, object?>>(await Call("rotate", cancellationToken, (nameof(challenge), challenge.ToArgument()), (nameof(strongBox), strongBox), (nameof(requiresHardware), requiresHardware)).ConfigureAwait(false), "rotate");

        public async Task<IReadOnlyDictionary<string, object?>> SignAsync(string method, string targetUri, string operation, byte[]? body = null,
            IReadOnlyDictionary<string, string>? optional = null, CancellationToken cancellationToken = default)
            => As<IReadOnlyDictionary<string, object?>>(await Call("sign", cancellationToken, (nameof(method), method), (nameof(targetUri), targetUri),
                (nameof(operation), operation), (nameof(body), body), (nameof(optional), optional)).ConfigureAwait(false), "sign");

        public async Task ResetAsync(CancellationToken cancellationToken = default) => await Call("reset", cancellationToken).ConfigureAwait(false);
        public async Task<IReadOnlyList<object?>> CollectSignalsAsync(CancellationToken cancellationToken = default) => As<IReadOnlyList<object?>>(await Call("collectSignals", cancellationToken).ConfigureAwait(false), "collectSignals");

        /// <summary>The snapshot (the previous signature, unchanged for binary callers; the three plan 44 options go as null).</summary>
        public Task<IReadOnlyDictionary<string, object?>> CollectSignalsSnapshotAsync(bool? rasp, IReadOnlyList<string>? expectedSignerDigests, CancellationToken cancellationToken)
            => CollectSignalsSnapshotAsync(rasp, expectedSignerDigests, null, null, null, cancellationToken);

        /// <summary>The snapshot. Plano 44: <paramref name="session"/> adds <c>location_mock</c> (Android) and <c>call_active</c>;
        /// <paramref name="screen"/> adds <c>screen_capture</c> and <c>screen_shared</c> (on iOS <c>screen_capture</c> is UNSUPPORTED);
        /// <paramref name="deviceThreat"/> adds the Android threat detectors (ignored on iOS). <c>null</c> = off.</summary>
        public async Task<IReadOnlyDictionary<string, object?>> CollectSignalsSnapshotAsync(bool? rasp = null, IReadOnlyList<string>? expectedSignerDigests = null,
            bool? session = null, bool? screen = null, DeviceThreatSignals? deviceThreat = null, CancellationToken cancellationToken = default)
            => As<IReadOnlyDictionary<string, object?>>(await Call("collectSignalsSnapshot", cancellationToken, (nameof(rasp), rasp), (nameof(expectedSignerDigests), expectedSignerDigests),
                (nameof(session), session), (nameof(screen), screen), (nameof(deviceThreat), deviceThreat?.ToArgument())).ConfigureAwait(false), "collectSignalsSnapshot");

        public async Task<string?> SessionIdAsync(CancellationToken cancellationToken = default) => AsStringOrNull(await Call("sessionId", cancellationToken).ConfigureAwait(false), "sessionId");
        /// <summary>Renews the session (the previous signature, unchanged for source and binary callers).</summary>
        public Task<string> RenewSessionAsync(CancellationToken cancellationToken = default) => RenewSessionAsync(null, cancellationToken);

        /// <summary>Renews the session. <paramref name="expectedSessionId"/> (optional, LIFE-02) is the session of the request the consumer
        /// answered <c>session-expired</c> about: when the grant is another one now (logout, account switch) nothing is marked or renewed and
        /// the call fails with <c>Cancelled</c>. <c>null</c> = the previous behaviour.</summary>
        public async Task<string> RenewSessionAsync(string? expectedSessionId, CancellationToken cancellationToken = default)
            => As<string>(await Call("renewSession", cancellationToken, (nameof(expectedSessionId), expectedSessionId)).ConfigureAwait(false), "renewSession");
        public async Task<bool> ReattestationDueAsync(CancellationToken cancellationToken = default) => As<bool>(await Call("reattestationDue", cancellationToken).ConfigureAwait(false), "reattestationDue");

        public async Task<IReadOnlyDictionary<string, object?>> ReattestIfDueAsync(bool? strongBox = null, CancellationToken cancellationToken = default)
            => As<IReadOnlyDictionary<string, object?>>(await Call("reattestIfDue", cancellationToken, (nameof(strongBox), strongBox)).ConfigureAwait(false), "reattestIfDue");

        public async Task<IReadOnlyDictionary<string, object?>> ReattestAsync(bool? strongBox = null, CancellationToken cancellationToken = default)
            => As<IReadOnlyDictionary<string, object?>>(await Call("reattest", cancellationToken, (nameof(strongBox), strongBox)).ConfigureAwait(false), "reattest");

        public async Task SealedConfigureAsync(bool? allowPlainFallback = null, string? plainStringsKey = null, CancellationToken cancellationToken = default)
            => await Call("sealedConfigure", cancellationToken, (nameof(allowPlainFallback), allowPlainFallback), (nameof(plainStringsKey), plainStringsKey)).ConfigureAwait(false);

        public async Task<byte[]> SealedLoadAsync(string key, CancellationToken cancellationToken = default) => As<byte[]>(await Call("sealedLoad", cancellationToken, (nameof(key), key)).ConfigureAwait(false), "sealedLoad");
        public async Task<string> SealedStringAsync(string key, CancellationToken cancellationToken = default) => As<string>(await Call("sealedString", cancellationToken, (nameof(key), key)).ConfigureAwait(false), "sealedString");

        /// <summary>Plano 44: marks the open screen (<paramref name="screen"/>: <c>[a-z_]{1,32}</c>). On Android its touches then feed
        /// <c>overlay</c>, <c>injected_touch</c> and the BehaviorMonitor, and <paramref name="secure"/> (<c>null</c> = true) adds FLAG_SECURE.
        /// iOS has none of these detectors: it checks the id and does nothing. A bad id is <c>ConfigurationError</c>.</summary>
        public async Task MarkScreenAsync(string screen, bool? secure = null, CancellationToken cancellationToken = default)
            => await Call("markScreen", cancellationToken, (nameof(screen), screen), (nameof(secure), secure)).ConfigureAwait(false);

        /// <summary>Plano 44: removes the mark <see cref="MarkScreenAsync"/> set.</summary>
        public async Task UnmarkScreenAsync(string screen, CancellationToken cancellationToken = default)
            => await Call("unmarkScreen", cancellationToken, (nameof(screen), screen)).ConfigureAwait(false);

        /// <summary>Plano 44: loads the signed malware list <c>known_malware</c> reads (Android; ignored on iOS). <paramref name="publicKey"/> is
        /// the X.509 SubjectPublicKeyInfo of the list's signing key. An invalid, unsigned or older list is <c>ConfigurationError</c> and the
        /// held one stays.</summary>
        public async Task UpdateMalwareListAsync(string json, byte[] publicKey, CancellationToken cancellationToken = default)
            => await Call("updateMalwareList", cancellationToken, (nameof(json), json), (nameof(publicKey), publicKey)).ConfigureAwait(false);
    }
}

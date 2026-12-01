#nullable enable
using System;
using System.Threading;
using System.Threading.Tasks;
using Sentomaru.Hybrid;
using UnityEngine.Networking;

namespace Sentomaru.Unity
{
    /// <summary>
    /// D-22d U4 (decision Q6): signs a <see cref="UnityWebRequest"/> through <c>SignAsync</c> and attaches the returned headers. It
    /// holds no signing logic and does no TLS pinning. The native SDK does not see <c>UnityWebRequest</c> traffic, so this helper is
    /// the integration point. The body signed is exactly <c>uploadHandler.data</c>, read once; set the upload handler before
    /// calling. Headers go on the request the caller then sends unchanged: changing the method, URL or body afterwards invalidates
    /// the signature. Await it from the main thread: it resumes there, so the headers are set on the main thread.
    /// </summary>
    public static class SentomaruUnityWebRequest
    {
        public static async Task SignAsync(SentomaruSdk sdk, UnityWebRequest request, string operation,
            System.Collections.Generic.IReadOnlyDictionary<string, string>? optional = null, bool includeSignals = false, bool? rasp = null,
            System.Collections.Generic.IReadOnlyList<string>? expectedSignerDigests = null, CancellationToken cancellationToken = default)
        {
            if (sdk is null) throw new ArgumentNullException(nameof(sdk));
            if (request is null) throw new ArgumentNullException(nameof(request));
            var body = request.uploadHandler != null ? request.uploadHandler.data : null; // read once; bytes signed == bytes sent
            var method = request.method ?? UnityWebRequest.kHttpVerbGET;
            // includeSignals: the snapshot goes in x-sentomaru-signals, covered by the signature (passed in `optional`) and sent on the request.
            string? signals = includeSignals ? await sdk.SignalsHeaderAsync(rasp, expectedSignerDigests, cancellationToken) : null;
            if (signals != null) optional = SignalsHeader.MergeOptional(optional, signals);
            var reply = await sdk.SignAsync(method, request.url, operation, body, optional, cancellationToken);
            // SetRequestHeader is a UnityEngine call and needs the main thread. The facade completes on whatever thread the native reply
            // arrives on (a pool thread on Android), so the awaits above must NOT use ConfigureAwait(false): they resume on the Unity
            // SynchronizationContext the caller was on (seen on an Android device: UnityException from SetRequestHeader, 28/11/2026).
            SignedRequestHeaders.Apply(SignedRequestHeaders.FromReply(reply), request.SetRequestHeader);
            if (signals != null) request.SetRequestHeader(SignalsHeader.Name, signals);
        }
    }
}

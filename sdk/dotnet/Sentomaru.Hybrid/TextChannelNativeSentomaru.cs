using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Sentomaru.Hybrid
{
    /// <summary>
    /// <see cref="INativeSentomaru"/> over a blocking text transport shaped exactly like Android's
    /// `SentomaruTextBridge.call(method, argsJson, timeoutMs): String` (`sdk/hybrid-core/.../TextBridge.kt`): JSON arguments in, JSON reply
    /// out, canonical Base64 for <c>sign</c>'s <c>body</c> and <c>sealedLoad</c>'s reply, through the same <see cref="BridgeEnvelope"/>
    /// every text-channel adapter uses. No method, argument or retry beyond the facade's own. Shared by the MAUI and Unity adapters,
    /// which only supply the transport (a binding, or JNI / a C export).
    ///
    /// The transport blocks its caller (the real one posts replies to Android's main looper), so it always runs on a pool thread here,
    /// never on <see cref="CallAsync"/>'s own caller. A cancellation token only stops the wait: the contract's detach rule treats an
    /// in-flight call as not cancelled, and a blocking native call cannot be interrupted from here.
    /// </summary>
    public class TextChannelNativeSentomaru : INativeSentomaru
    {
        public const long DefaultTimeoutMs = 35_000;

        private readonly Func<string, string, long, string> _call;
        private readonly long _timeoutMs;

        /// <param name="call">(method, argsJson, timeoutMs) -&gt; replyJson. It runs on a pool thread: a transport that needs the thread
        /// attached to a VM (JNI) does that inside this delegate.</param>
        public TextChannelNativeSentomaru(Func<string, string, long, string> call, long timeoutMs = DefaultTimeoutMs)
        {
            _call = call ?? throw new ArgumentNullException(nameof(call));
            _timeoutMs = timeoutMs;
        }

        public async Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default)
        {
            var argsJson = TextJson.Write(BridgeEnvelope.EncodeArguments(args));
            var pending = Task.Run(() => _call(method, argsJson, _timeoutMs));
            var replyJson = await WaitOrCancel(pending, cancellationToken).ConfigureAwait(false);
            return BridgeEnvelope.Decode(method, TextJson.Read(replyJson) as IReadOnlyDictionary<string, object?>);
        }

        // Task.WaitAsync does not exist on netstandard2.1.
        private static async Task<T> WaitOrCancel<T>(Task<T> task, CancellationToken ct)
        {
            if (!ct.CanBeCanceled || task.IsCompleted) return await task.ConfigureAwait(false);
            var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (ct.Register(() => cancelled.TrySetResult(true)))
            {
                if (await Task.WhenAny(task, cancelled.Task).ConfigureAwait(false) != task)
                {
                    // The call keeps running; observe its eventual failure so it never becomes an unobserved task exception.
                    _ = task.ContinueWith(t => { _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                    throw new OperationCanceledException(ct);
                }
            }
            return await task.ConfigureAwait(false);
        }
    }
}

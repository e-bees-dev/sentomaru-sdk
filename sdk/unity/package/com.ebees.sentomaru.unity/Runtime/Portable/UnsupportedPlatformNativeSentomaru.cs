#nullable enable
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Sentomaru.Hybrid;

namespace Sentomaru.Unity
{
    /// <summary>
    /// D-22d, decision Q4: the adapter for a platform with no native bridge (Editor, WebGL, desktop, consoles). Every call answers
    /// <c>ChannelError</c> with a clear message; no new error code exists in <c>hybrid-bridge-v1</c>. Nothing is faked: the game
    /// sees an error, never a success.
    /// </summary>
    public sealed class UnsupportedPlatformNativeSentomaru : INativeSentomaru
    {
        private readonly string _platform;

        public UnsupportedPlatformNativeSentomaru(string platform) { _platform = string.IsNullOrEmpty(platform) ? "unknown" : platform; }

        public Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default)
        {
            var failed = new TaskCompletionSource<object?>();
            failed.SetException(new SentomaruException("ChannelError", "Sentomaru: no native bridge on platform " + _platform + " (supported: Android, iOS device); " + method + " not run"));
            return failed.Task;
        }
    }
}

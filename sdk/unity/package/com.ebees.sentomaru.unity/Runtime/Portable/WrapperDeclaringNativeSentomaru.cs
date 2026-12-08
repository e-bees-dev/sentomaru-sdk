#nullable enable
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Sentomaru.Hybrid;

namespace Sentomaru.Unity
{
    /// <summary>
    /// Plano 43, lacuna 8: names this layer in <c>initialize</c> (<c>sdkWrapper = "unity"</c>), so the native core declares
    /// <c>sdkModes.sdk</c> as <c>sentomaru_android+unity</c> or <c>sentomaru_ios+unity</c>. The name is the package's, never the
    /// game's: any <c>sdkWrapper</c> the caller passed is replaced. Every other call goes through unchanged.
    /// </summary>
    public sealed class WrapperDeclaringNativeSentomaru : INativeSentomaru
    {
        public const string Wrapper = "unity";

        private readonly INativeSentomaru _inner;

        public WrapperDeclaringNativeSentomaru(INativeSentomaru inner) => _inner = inner ?? throw new ArgumentNullException(nameof(inner));

        public Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default)
        {
            if (method != "initialize") return _inner.CallAsync(method, args, cancellationToken);
            var named = new Dictionary<string, object?>();
            foreach (var pair in args) named[pair.Key] = pair.Value;
            named["sdkWrapper"] = Wrapper;
            return _inner.CallAsync(method, named, cancellationToken);
        }
    }
}

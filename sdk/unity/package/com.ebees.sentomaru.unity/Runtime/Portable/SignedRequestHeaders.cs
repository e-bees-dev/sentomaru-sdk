#nullable enable
using System;
using System.Collections.Generic;

namespace Sentomaru.Unity
{
    /// <summary>
    /// The one thing the signing helper does with a <c>sign</c> reply: attach the returned headers to the request that carries exactly
    /// the bytes that were signed. No signing logic here (RFC 9421/9530 are the native SDK's). Kept free of the Unity engine API so it is
    /// tested on any .NET runner; <c>SentomaruUnityWebRequest</c> supplies the <c>UnityWebRequest.SetRequestHeader</c> callback.
    /// </summary>
    public static class SignedRequestHeaders
    {
        /// <summary>HTTP header names cannot hold these; a native reply that carries one is refused, never forwarded.</summary>
        public static void Apply(IReadOnlyDictionary<string, string> headers, Action<string, string> setHeader)
        {
            if (headers is null) throw new ArgumentNullException(nameof(headers));
            if (setHeader is null) throw new ArgumentNullException(nameof(setHeader));
            foreach (var pair in headers)
            {
                if (!IsToken(pair.Key) || pair.Value is null || pair.Value.IndexOf('\r') >= 0 || pair.Value.IndexOf('\n') >= 0)
                    throw new Hybrid.SentomaruException("ChannelError", "sign: native reply has an invalid header");
                setHeader(pair.Key, pair.Value);
            }
        }

        /// <summary>The <c>sign</c> reply (a map of header name to value) as strings; a non-string value is a ChannelError.</summary>
        public static IReadOnlyDictionary<string, string> FromReply(IReadOnlyDictionary<string, object?> reply)
        {
            if (reply is null) throw new ArgumentNullException(nameof(reply));
            var map = new Dictionary<string, string>(reply.Count);
            foreach (var pair in reply)
            {
                if (!(pair.Value is string text)) throw new Hybrid.SentomaruException("ChannelError", "sign: native reply has a non-string header");
                map[pair.Key] = text;
            }
            return map;
        }

        private static bool IsToken(string name)
        {
            if (string.IsNullOrEmpty(name)) return false;
            foreach (var c in name)
            {
                var ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || "!#$%&'*+-.^_`|~".IndexOf(c) >= 0;
                if (!ok) return false;
            }
            return true;
        }
    }
}

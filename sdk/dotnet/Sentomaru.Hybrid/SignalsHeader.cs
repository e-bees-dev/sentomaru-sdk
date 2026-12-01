using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Sentomaru.Hybrid
{
    /// <summary>
    /// The value of the <c>x-sentomaru-signals</c> header, built from the snapshot <c>collectSignalsSnapshot</c> replies, in the wire
    /// format the server validates (signals-observation-schema-v1): the native SDKs build it themselves for their own HTTP stacks (iOS
    /// <c>SignalsSnapshot.headerValue</c>, Android <c>SignalsHeader.encode</c>); a hybrid caller that signs its own requests needs the
    /// same text. Members in a fixed order, detail keys sorted, printable ASCII only (anything else escaped as <c>\uXXXX</c>),
    /// instants in UTC ISO-8601 with milliseconds, <c>state</c> in capitals, the bridge's <c>data</c> named <c>detail</c>. Longer than
    /// <see cref="MaxLength"/> is an error, never cut. The header must be passed to <c>sign</c> in <c>optional</c> (it is then covered by
    /// the signature) and sent on the request unchanged.
    /// </summary>
    public static class SignalsHeader
    {
        public const string Name = "x-sentomaru-signals";
        public const int MaxLength = 4096;

        public static string Build(SignalsSnapshot snapshot)
        {
            if (snapshot is null) throw new ArgumentNullException(nameof(snapshot));
            var sb = new StringBuilder();
            sb.Append("{\"catalogVersion\":").Append(Quote(SignalsCatalogInfo.Version));
            sb.Append(",\"collectedAt\":").Append(Quote(Instant(snapshot.CollectedAt)));
            sb.Append(",\"durationMs\":").Append(Math.Max(0, snapshot.DurationMs).ToString(CultureInfo.InvariantCulture)).Append(",\"observations\":[");
            var first = true;
            foreach (var o in snapshot.Observations)
            {
                if (!first) sb.Append(',');
                first = false;
                sb.Append("{\"capabilityId\":").Append(Quote(o.CapabilityId)).Append(",\"version\":").Append(Quote(o.Version));
                sb.Append(",\"state\":").Append(Quote(WireState(o.State))).Append(",\"source\":").Append(Quote(o.Source));
                sb.Append(",\"observedAt\":").Append(Quote(Instant(o.ObservedAt))).Append(",\"detail\":{");
                sb.Append(string.Join(",", o.Data.Keys.OrderBy(k => k, StringComparer.Ordinal).Select(k => Quote(k) + ":" + Quote(o.Data[k]))));
                sb.Append("}}");
            }
            sb.Append("]}");
            var value = sb.ToString();
            if (value.Length > MaxLength) throw new SentomaruException("InvalidRequest:HEADER_VALUE", "signals header longer than " + MaxLength);
            return value;
        }

        /// <summary>The <c>optional</c> map for <c>sign</c>: the caller's own entries plus this header. The caller may not bring its own.</summary>
        public static IReadOnlyDictionary<string, string> MergeOptional(IReadOnlyDictionary<string, string>? optional, string headerValue)
        {
            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            if (optional != null)
                foreach (var pair in optional)
                {
                    if (string.Equals(pair.Key, Name, StringComparison.OrdinalIgnoreCase))
                        throw new SentomaruException("InvalidRequest:HEADER_NAME", Name + " is already in optional");
                    map[pair.Key] = pair.Value;
                }
            map[Name] = headerValue;
            return map;
        }

        private static string WireState(SignalState state) => state switch
        {
            SignalState.Detected => "DETECTED",
            SignalState.NotDetected => "NOT_DETECTED",
            SignalState.Unknown => "UNKNOWN",
            SignalState.Unsupported => "UNSUPPORTED",
            SignalState.Error => "ERROR",
            _ => throw new SentomaruException("ChannelError", "signals: unknown state"),
        };

        private static string Instant(string text)
        {
            if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var when))
                throw new SentomaruException("ChannelError", "signals: instant is not ISO-8601");
            return when.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
        }

        private static string Quote(string text)
        {
            var sb = new StringBuilder("\"");
            foreach (var c in text)
            {
                if (c == '"') sb.Append("\\\"");
                else if (c == '\\') sb.Append("\\\\");
                else if (c >= 0x20 && c <= 0x7E) sb.Append(c);
                else if (c < 0x20 || c == 0x7F) throw new SentomaruException("InvalidRequest:HEADER_VALUE", "control character in signals header");
                else sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
            }
            return sb.Append('"').ToString();
        }
    }

    /// <summary>Not a bridge method (the facade stays one method per contract method): a helper over <c>CollectSignalsSnapshotAsync</c>.</summary>
    public static class SentomaruSignalsExtensions
    {
        /// <summary>Collects a snapshot and returns the value of <c>x-sentomaru-signals</c> (see <see cref="SignalsHeader"/>).</summary>
        public static async Task<string> SignalsHeaderAsync(this SentomaruSdk sdk, bool? rasp = null, IReadOnlyList<string>? expectedSignerDigests = null,
            CancellationToken cancellationToken = default)
        {
            if (sdk is null) throw new ArgumentNullException(nameof(sdk));
            var reply = await sdk.CollectSignalsSnapshotAsync(rasp, expectedSignerDigests, cancellationToken).ConfigureAwait(false);
            return SignalsHeader.Build(SignalsReader.ReadSnapshot(reply));
        }
    }
}

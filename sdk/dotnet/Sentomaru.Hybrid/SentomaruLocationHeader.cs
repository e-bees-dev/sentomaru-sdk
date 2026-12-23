using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Sentomaru.Hybrid
{
    /// <summary>One position, as the operating system gave it.</summary>
    public sealed class LocationFix
    {
        public LocationFix(double latitude, double longitude, double? accuracyMeters = null)
        {
            Latitude = latitude;
            Longitude = longitude;
            AccuracyMeters = accuracyMeters;
        }

        public double Latitude { get; }
        public double Longitude { get; }
        /// <summary>Horizontal accuracy in meters as the OS reports it; <c>null</c> when unknown.</summary>
        public double? AccuracyMeters { get; }

        /// <summary>Position data: never printed.</summary>
        public override string ToString() => "LocationFix(<redacted>)";
    }

    /// <summary>Where the position comes from: the app's own location source. Return <c>null</c> when there is none (no permission, no recent
    /// fix). It must not ask the user for anything.</summary>
    public delegate Task<LocationFix?> LocationSource(CancellationToken cancellationToken);

    /// <summary>
    /// #840 (w221-5): the opt-in geography header <c>x-sentomaru-location</c> (contracts/policy/geo-condition-v1.md), the same text as
    /// SentomaruLocationHeader (Android), SentomaruLocationSharing (Dart), the iOS SDK and <c>location.ts</c> of the JavaScript layers. Pure C#:
    /// this layer has no native location code, never asks for the location permission and never declares it; the position comes from a
    /// source the APP gives and is kept in memory only. It is not a bridge method: the value goes in <c>optional</c> of
    /// <see cref="SentomaruSdk.SignAsync"/>, where the native core covers it with the request signature (integrity in transit only: the header
    /// is a declaration of the app and never proves where the user is; a simulated location is not detected).
    /// </summary>
    public static class SentomaruLocationHeader
    {
        public const string Name = "x-sentomaru-location";
        /// <summary>Largest header value the server reads (a longer one is read as not declared).</summary>
        public const int MaxBytes = 128;

        /// <summary><c>{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}</c>, at most <see cref="MaxBytes"/> bytes; <c>null</c> when the
        /// fix is outside the contract's ranges or would not fit (the header is then left out). Five decimals (about 1 m), plain notation,
        /// accuracy rounded up.</summary>
        public static string? Encode(LocationFix fix)
        {
            if (fix is null) return null;
            var lat = fix.Latitude;
            var lon = fix.Longitude;
            if (double.IsNaN(lat) || double.IsInfinity(lat) || double.IsNaN(lon) || double.IsInfinity(lon)) return null;
            if (lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;
            long? accuracy = null;
            if (fix.AccuracyMeters is double meters)
            {
                if (double.IsNaN(meters) || double.IsInfinity(meters) || meters < 0 || meters > 100000) return null;
                accuracy = (long)Math.Ceiling(meters);
            }
            var json = "{\"latitude\":" + Degrees(lat) + ",\"longitude\":" + Degrees(lon)
                + (accuracy is null ? "" : ",\"accuracyMeters\":" + accuracy.Value.ToString(CultureInfo.InvariantCulture)) + "}";
            return Encoding.UTF8.GetByteCount(json) <= MaxBytes ? json : null;
        }

        private static string Degrees(double value)
        {
            var text = value.ToString("F5", CultureInfo.InvariantCulture);
            if (text.IndexOf('.') >= 0) text = text.TrimEnd('0').TrimEnd('.');
            return text == "-0" ? "0" : text;
        }

        /// <summary>The header value for <paramref name="operation"/>, or <c>null</c> (the header is then left out). <paramref name="operations"/>
        /// limits it to the named operations (<c>null</c> = every signed one). Never throws for a failing source: that costs only the header
        /// (a cancelled token still cancels).</summary>
        public static async Task<string?> HeaderForAsync(LocationSource source, string operation, IReadOnlyCollection<string>? operations = null,
            CancellationToken cancellationToken = default)
        {
            if (source is null) throw new ArgumentNullException(nameof(source));
            if (operations != null && !Contains(operations, operation)) return null;
            try
            {
                var fix = await source(cancellationToken).ConfigureAwait(false);
                return fix is null ? null : Encode(fix);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception) { return null; }
        }

        private static bool Contains(IReadOnlyCollection<string> operations, string operation)
        {
            foreach (var o in operations) if (string.Equals(o, operation, StringComparison.Ordinal)) return true;
            return false;
        }

        /// <summary>The <c>optional</c> of <c>sign</c>: the caller's entries plus this header (a <c>null</c> value leaves it out). The caller
        /// cannot bring its own: that is <c>InvalidRequest:HEADER_NAME</c>.</summary>
        public static IReadOnlyDictionary<string, string>? MergeOptional(IReadOnlyDictionary<string, string>? optional, string? headerValue)
        {
            var map = new Dictionary<string, string>();
            if (optional != null)
            {
                foreach (var pair in optional)
                {
                    if (string.Equals(pair.Key, Name, StringComparison.OrdinalIgnoreCase))
                        throw new SentomaruException("InvalidRequest:HEADER_NAME", Name + " is already in optional");
                    map[pair.Key] = pair.Value;
                }
            }
            if (headerValue is null) return optional is null ? null : map;
            map[Name] = headerValue;
            return map;
        }
    }
}

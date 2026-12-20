#nullable enable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Sentomaru.Hybrid
{
    /// <summary>
    /// G14 (#754, Unity and .NET/MAUI): a request to a pinned host refused before it was sent. The twin of the React Native Android
    /// <c>SentomaruPinningRefusedException</c>: the same closed <see cref="Reason"/> (<c>cleartext</c>, <c>trailing_dot</c>) and the
    /// same message text.
    /// </summary>
    public sealed class SentomaruPinningRefusedException : System.IO.IOException
    {
        public string Reason { get; }
        public SentomaruPinningRefusedException(string reason, string message) : base(message) { Reason = reason; }

        internal static SentomaruPinningRefusedException Cleartext() =>
            new SentomaruPinningRefusedException("cleartext", "http to a pinned host was refused; nothing was sent.");
        internal static SentomaruPinningRefusedException TrailingDot() =>
            new SentomaruPinningRefusedException("trailing_dot", "A pinned host with a trailing dot was refused; nothing was sent.");
    }

    /// <summary>One <c>domains[]</c> entry of the <c>network-pinning</c> v1 section.</summary>
    public sealed class SentomaruPinnedDomain
    {
        public string Host { get; }
        public bool IncludeSubdomains { get; }
        public IReadOnlyList<string> Pins { get; }
        public IReadOnlyList<string> BackupPins { get; }
        private readonly HashSet<string> _accepted;

        internal SentomaruPinnedDomain(string host, bool includeSubdomains, List<string> pins, List<string> backupPins)
        {
            Host = host;
            IncludeSubdomains = includeSubdomains;
            Pins = pins.AsReadOnly();
            BackupPins = backupPins.AsReadOnly();
            _accepted = new HashSet<string>(pins.Concat(backupPins), StringComparer.Ordinal);
        }

        /// <summary>True when <paramref name="pin"/> (<c>sha256/&lt;base64&gt;</c>) is in <c>pins</c> or <c>backupPins</c>.</summary>
        public bool Accepts(string pin) => _accepted.Contains(pin);
    }

    /// <summary>
    /// G14 (#754): the <c>network-pinning</c> v1 section of the <c>protect</c> profile (the same JSON the Android
    /// <c>SentomaruNetworkPins</c> of sdk/hybrid-core takes), shared by the Unity package (<c>SentomaruUnityPinning</c>, for
    /// <c>UnityWebRequest</c>) and the .NET/MAUI layer (<c>SentomaruMauiPinning</c>, for <c>HttpClient</c>). Built at netstandard2.1 too
    /// (no X509Certificate2 SPKI export there, and <c>GetCertHash</c> fails under IL2CPP: the SPKI is cut from the DER here). Same structure rules and the same field paths in the <see cref="ArgumentException"/> message (never a value); text
    /// that is not a JSON object is <c>network-pinning</c>. The expiration is midnight, in the zone given (the device zone by
    /// default, as Android), at the start of that day: pins are checked while <c>now</c> is not after it, then fail open.
    /// </summary>
    public sealed class SentomaruPins
    {
        private static readonly Regex HostPattern = new Regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$", RegexOptions.CultureInvariant);
        private static readonly Regex PinPattern = new Regex("^sha256/[A-Za-z0-9+/]{43}=$", RegexOptions.CultureInvariant);
        private static readonly Regex DatePattern = new Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$", RegexOptions.CultureInvariant);
        private static readonly Regex FieldPattern = new Regex("^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant);

        public string Expiration { get; }
        public IReadOnlyList<SentomaruPinnedDomain> Domains { get; }
        private readonly DateTime _expiresOn; // the calendar day, Kind unspecified

        private SentomaruPins(string expiration, DateTime expiresOn, List<SentomaruPinnedDomain> domains)
        {
            Expiration = expiration;
            _expiresOn = expiresOn;
            Domains = domains.AsReadOnly();
        }

        /// <summary>True while the pin-set is checked: <paramref name="now"/> not after midnight of the expiration day in <paramref name="zone"/>.</summary>
        public bool IsActive(DateTimeOffset now, TimeZoneInfo zone)
        {
            var deadline = new DateTimeOffset(_expiresOn, zone.GetUtcOffset(_expiresOn));
            return now <= deadline;
        }

        public bool IsActive() => IsActive(DateTimeOffset.UtcNow, TimeZoneInfo.Local);

        /// <summary>The entry governing <paramref name="host"/> (exact first, else the longest <c>includeSubdomains</c> parent), or null.
        /// One trailing dot is ignored, so <c>host.</c> cannot step around its entry.</summary>
        public SentomaruPinnedDomain? DomainFor(string host)
        {
            var h = host.ToLowerInvariant();
            if (h.EndsWith(".", StringComparison.Ordinal)) h = h.Substring(0, h.Length - 1);
            SentomaruPinnedDomain? best = null;
            foreach (var d in Domains)
            {
                if (d.Host == h) return d;
                if (d.IncludeSubdomains && h.EndsWith("." + d.Host, StringComparison.Ordinal) && (best == null || d.Host.Length > best.Host.Length)) best = d;
            }
            return best;
        }

        /// <summary>Why <paramref name="url"/> must not be sent (null: it may): <c>http</c> to a pinned host, or a pinned host with a
        /// trailing dot. Independent of the expiration, as on Android.</summary>
        public SentomaruPinningRefusedException? Refusal(Uri url)
        {
            if (url is null) throw new ArgumentNullException(nameof(url));
            var host = url.Host;
            if (DomainFor(host) == null) return null;
            if (!string.Equals(url.Scheme, "https", StringComparison.OrdinalIgnoreCase)) return SentomaruPinningRefusedException.Cleartext();
            if (host.EndsWith(".", StringComparison.Ordinal)) return SentomaruPinningRefusedException.TrailingDot();
            return null;
        }

        /// <summary>True when the leaf certificate <paramref name="certificateDer"/> carries a key pinned for <paramref name="host"/>
        /// (its <c>SubjectPublicKeyInfo</c> SHA-256 in <c>pins</c> or <c>backupPins</c>). False for a host the section does not name and
        /// for a certificate that cannot be read.</summary>
        public bool AcceptsLeaf(string host, byte[] certificateDer)
        {
            var domain = DomainFor(host);
            if (domain == null || certificateDer == null) return false;
            var pin = SpkiPin(certificateDer);
            return pin != null && domain.Accepts(pin);
        }

        /// <summary><c>sha256/&lt;base64&gt;</c> of the DER <c>SubjectPublicKeyInfo</c> of an X.509 certificate, or null when the bytes
        /// are not one (the same pin the CLI, <c>openssl</c> and the other SDKs compute).</summary>
        public static string? SpkiPin(byte[] certificateDer)
        {
            var spki = Der.SubjectPublicKeyInfo(certificateDer);
            if (spki == null) return null;
            using (var sha = SHA256.Create()) return "sha256/" + Convert.ToBase64String(sha.ComputeHash(spki));
        }

        public static SentomaruPins FromProfileSection(string json)
        {
            if (json is null) throw new ArgumentException("network-pinning");
            object? root;
            try { root = TextJson.Read(json); }
            catch (FormatException) { throw new ArgumentException("network-pinning"); }
            var s = Closed(root, new[] { "version", "expiration", "domains" }, "network-pinning");
            if (!(s["version"] is string version) || version != "1") throw new ArgumentException("network-pinning.version");
            if (!(s["expiration"] is string expiration) || !TryDate(expiration, out var expiresOn)) throw new ArgumentException("network-pinning.expiration");
            if (!(s["domains"] is List<object?> raw) || raw.Count == 0 || raw.Count > 16) throw new ArgumentException("network-pinning.domains");
            var domains = new List<SentomaruPinnedDomain>();
            foreach (var item in raw)
            {
                var d = Closed(item, new[] { "host", "includeSubdomains", "pins", "backupPins" }, "network-pinning.domains");
                if (!(d["host"] is string host) || host.Length > 253 || !HostPattern.IsMatch(host)) throw new ArgumentException("network-pinning.domains.host");
                if (!(d["includeSubdomains"] is bool include)) throw new ArgumentException("network-pinning.domains.includeSubdomains");
                var pins = PinList(d["pins"], "network-pinning.domains.pins");
                var backups = PinList(d["backupPins"], "network-pinning.domains.backupPins");
                if (pins.Count + backups.Count > 16) throw new ArgumentException("network-pinning.domains.pins");
                if (backups.Any(pins.Contains)) throw new ArgumentException("network-pinning.domains.backupPins");
                domains.Add(new SentomaruPinnedDomain(host, include, pins, backups));
            }
            if (domains.Select(x => x.Host).Distinct(StringComparer.Ordinal).Count() != domains.Count) throw new ArgumentException("network-pinning.domains");
            return new SentomaruPins(expiration, expiresOn, domains);
        }

        private static Dictionary<string, object?> Closed(object? raw, string[] fields, string path)
        {
            if (!(raw is Dictionary<string, object?> map)) throw new ArgumentException(path);
            var unknown = map.Keys.Where(k => Array.IndexOf(fields, k) < 0).OrderBy(k => k, StringComparer.Ordinal).ToList();
            if (unknown.Count > 0) throw new ArgumentException(path + "." + (FieldPattern.IsMatch(unknown[0]) ? unknown[0] : "unknown-field"));
            foreach (var f in fields) if (!map.ContainsKey(f)) throw new ArgumentException(path + "." + f);
            return map;
        }

        private static List<string> PinList(object? raw, string path)
        {
            if (!(raw is List<object?> list) || list.Count == 0) throw new ArgumentException(path);
            var output = new List<string>();
            foreach (var item in list)
            {
                if (!(item is string p) || !PinPattern.IsMatch(p) || output.Contains(p) || !Canonical(p)) throw new ArgumentException(path);
                output.Add(p);
            }
            return output;
        }

        private static bool Canonical(string pin)
        {
            var b64 = pin.Substring("sha256/".Length);
            try
            {
                var bytes = Convert.FromBase64String(b64);
                return bytes.Length == 32 && Convert.ToBase64String(bytes) == b64;
            }
            catch (FormatException) { return false; }
        }

        private static bool TryDate(string text, out DateTime day)
        {
            day = default;
            return DatePattern.IsMatch(text)
                && DateTime.TryParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out day);
        }

        /// <summary>The few DER steps needed to cut the <c>SubjectPublicKeyInfo</c> out of a certificate: Certificate ::= SEQUENCE {
        /// tbsCertificate SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ...
        /// }, ... }. Any malformed length or tag is null.</summary>
        private static class Der
        {
            internal static byte[]? SubjectPublicKeyInfo(byte[] der)
            {
                if (!Read(der, 0, der.Length, out var cert) || der[0] != 0x30 || cert.End != der.Length) return null;
                if (!Read(der, cert.Content, cert.End, out var tbs) || der[cert.Content] != 0x30) return null;
                var at = tbs.Content;
                if (at < tbs.End && der[at] == 0xA0)
                {
                    if (!Read(der, at, tbs.End, out var version)) return null;
                    at = version.End;
                }
                for (var field = 0; field < 5; field++) // serialNumber, signature, issuer, validity, subject
                {
                    if (!Read(der, at, tbs.End, out var skipped)) return null;
                    at = skipped.End;
                }
                if (at >= tbs.End || der[at] != 0x30 || !Read(der, at, tbs.End, out var spki)) return null;
                var output = new byte[spki.End - at];
                Array.Copy(der, at, output, 0, output.Length);
                return output;
            }

            private struct Element { public int Content; public int End; }

            /// <summary>One TLV starting at <paramref name="at"/> that ends at or before <paramref name="limit"/>.</summary>
            private static bool Read(byte[] der, int at, int limit, out Element element)
            {
                element = default;
                if (at + 2 > limit) return false;
                var i = at + 1;
                int length = der[i++];
                if (length >= 0x80)
                {
                    var count = length & 0x7F;
                    if (count == 0 || count > 3 || i + count > limit) return false;
                    length = 0;
                    for (var k = 0; k < count; k++) length = (length << 8) | der[i++];
                }
                if (length < 0 || i + length > limit) return false;
                element = new Element { Content = i, End = i + length };
                return true;
            }
        }
    }
}

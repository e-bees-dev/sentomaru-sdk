using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sentomaru.Hybrid
{
    /// <summary>
    /// #833 / #840 (operation-summary-v1, contracts/api/operation-summary-v1.md): the summary of an operation WITHOUT an amount, as the
    /// Android and iOS SDKs build it. Same profiles, same field formats, same canonical bytes and hash, same text of the screen
    /// (<see cref="PixKeyTypes.Display"/>), read from the shared vector contracts/api/operation-summary-v1-vector.json.
    ///
    /// What this is, and is not: the host-side model of the summary (validation, canonical form, hash, what a confirmation screen
    /// shows). It does NOT sign and does NOT draw a screen: since hybrid-bridge-v1 1.1 (w221-5) the signature and the protected
    /// confirmation screen are the native core's, reached by <c>SentomaruSdk.TxConfirmAndSignAsync</c> with <see cref="ToArgument"/>;
    /// this model only gives the app the same bytes and hash the server rebuilds.
    ///
    /// The fields are personal data: these types never log or store them, and <c>ToString</c> names no value. Nothing is checked at
    /// construction; an invalid summary has no canonical form (<see cref="Canonical"/> and <see cref="Hash"/> return <c>null</c>,
    /// <see cref="RequireValid"/> throws <c>TxSummaryInvalid</c>).
    /// </summary>
    public abstract class OperationSummary
    {
        public const string PixKeyChangeKind = "pix_key_change";
        public const string OperationApprovalKind = "operation_approval";
        public const int MaxTextLength = 140;
        public const int MaxKeyLength = 77;

        private protected OperationSummary() { }

        /// <summary>The profile name, the first key of the canonical form.</summary>
        public abstract string Kind { get; }

        /// <summary>The fields as shown (text in NFC), or <c>null</c> when a field is out of its format.</summary>
        public abstract OperationSummary? Normalized();

        /// <summary>
        /// w221-5: the <c>summary</c> argument of <c>txConfirmAndSign</c> (hybrid-bridge-v1): a map of strings, <c>kind</c> first, fields as
        /// <see cref="Normalized"/> shows them, absent optional fields left out. The native core checks the formats again and refuses a
        /// bad one as <c>Transaction:INVALID_SUMMARY</c> before anything is shown; this throws that same code when the summary has no
        /// canonical form, so the call never leaves the app. Holds personal data: pass it on, never log it.
        /// </summary>
        public IReadOnlyDictionary<string, string> ToArgument()
        {
            var n = Normalized() ?? throw new SentomaruException(InvalidSummaryCode, "the operation summary has no canonical form");
            var map = new Dictionary<string, string>();
            n.Fill(map);
            return map;
        }

        /// <summary>The closed code of the contract for a summary outside its shape.</summary>
        public const string InvalidSummaryCode = "Transaction:INVALID_SUMMARY";

        private protected abstract void Fill(Dictionary<string, string> map);

        /// <summary>The canonical UTF-8 bytes, or <c>null</c> when a field is out of its format.</summary>
        public abstract byte[]? Canonical();

        /// <summary>SHA-256 of <see cref="Canonical"/> (what the v3 signature covers), or <c>null</c> when the summary is invalid.</summary>
        public byte[]? Hash()
        {
            var canonical = Canonical();
            if (canonical is null) return null;
            using (var sha = SHA256.Create()) return sha.ComputeHash(canonical);
        }

        /// <summary>The canonical bytes, or the caller's error <c>TxSummaryInvalid</c> (nothing is shown or signed then).</summary>
        public byte[] RequireValid() => Canonical() ?? throw new SentomaruException("TxSummaryInvalid", "the operation summary has no canonical form");

        internal static byte[] Json(params (string Name, string? Value)[] pairs)
        {
            var sb = new StringBuilder("{");
            var first = true;
            foreach (var (name, value) in pairs)
            {
                if (value is null) continue;
                if (!first) sb.Append(',');
                first = false;
                sb.Append('"').Append(name).Append("\":\"").Append(Escape(value)).Append('"');
            }
            return Encoding.UTF8.GetBytes(sb.Append('}').ToString());
        }

        // Only the quote and the backslash are escaped (transaction-summary-v1): the text rule has already refused every control character.
        private static string Escape(string value) => value.Replace("\\", "\\\\").Replace("\"", "\\\"");

        /// <summary>The text rule of the v1 summary: NFC, 1..<paramref name="max"/> code points, no Control, Format, Line or Paragraph
        /// separator, no unpaired surrogate, no space separator at either end. Unassigned code points are kept.</summary>
        internal static string? Text(string? value, int max)
        {
            if (value is null) return null;
            string normalized;
            try { normalized = value.Normalize(NormalizationForm.FormC); }
            catch (ArgumentException) { return null; } // an unpaired surrogate cannot be normalized
            var count = 0;
            var firstSpace = false;
            var lastSpace = false;
            for (var i = 0; i < normalized.Length; i += char.IsSurrogatePair(normalized, i) ? 2 : 1)
            {
                var category = char.IsSurrogate(normalized, i) && !char.IsSurrogatePair(normalized, i)
                    ? UnicodeCategory.Surrogate
                    : CharUnicodeInfo.GetUnicodeCategory(char.IsSurrogatePair(normalized, i) ? char.ConvertToUtf32(normalized, i) : normalized[i]);
                switch (category)
                {
                    case UnicodeCategory.Control:
                    case UnicodeCategory.Format:
                    case UnicodeCategory.LineSeparator:
                    case UnicodeCategory.ParagraphSeparator:
                    case UnicodeCategory.Surrogate:
                        return null;
                }
                var space = category == UnicodeCategory.SpaceSeparator;
                if (count == 0) firstSpace = space;
                lastSpace = space;
                count++;
            }
            return count < 1 || count > max || firstSpace || lastSpace ? null : normalized;
        }
    }

    /// <summary>The DICT key types, as the DICT labels them (decision D4: no alias, nothing normalized).</summary>
    public enum PixKeyType { Cpf, Cnpj, Phone, Email, Evp }

    public static class PixKeyTypes
    {
        private static readonly Regex[] Formats =
        {
            new Regex(@"\A[0-9]{11}\z", RegexOptions.CultureInvariant),
            new Regex(@"\A[0-9A-Z]{12}[0-9]{2}\z", RegexOptions.CultureInvariant),
            new Regex(@"\A\+55[1-9][0-9][0-9]{8,9}\z", RegexOptions.CultureInvariant),
            new Regex(@"\A[!-?A-~]{1,64}@[a-z0-9.-]{1,252}\z", RegexOptions.CultureInvariant),
            new Regex(@"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z", RegexOptions.CultureInvariant),
        };

        /// <summary>The label the DICT, the canonical form and the vector use (<c>CPF</c>, <c>CNPJ</c>, <c>PHONE</c>, <c>EMAIL</c>, <c>EVP</c>).</summary>
        public static string Label(this PixKeyType type) => type switch
        {
            PixKeyType.Cpf => "CPF",
            PixKeyType.Cnpj => "CNPJ",
            PixKeyType.Phone => "PHONE",
            PixKeyType.Email => "EMAIL",
            PixKeyType.Evp => "EVP",
            _ => throw new ArgumentOutOfRangeException(nameof(type)),
        };

        /// <summary>The type of a DICT label, or <c>null</c> (case counts: <c>cpf</c> is not a label).</summary>
        public static PixKeyType? FromLabel(string? label) => label switch
        {
            "CPF" => PixKeyType.Cpf,
            "CNPJ" => PixKeyType.Cnpj,
            "PHONE" => PixKeyType.Phone,
            "EMAIL" => PixKeyType.Email,
            "EVP" => PixKeyType.Evp,
            _ => (PixKeyType?)null,
        };

        /// <summary>True when <paramref name="key"/> is in the DICT format of this type (a CPF with dots, a phone without +55 or an
        /// upper-case e-mail is not).</summary>
        public static bool Accepts(this PixKeyType type, string? key)
        {
            if (key is null || key.Length < 1 || key.Length > OperationSummary.MaxKeyLength || !Formats[(int)type].IsMatch(key)) return false;
            if (type != PixKeyType.Email) return true;
            foreach (var c in key) if (c >= 'A' && c <= 'Z') return false;
            var domain = key.Substring(key.IndexOf('@') + 1);
            return domain.IndexOf('.') >= 0 && !domain.Contains("..") && domain[0] != '.' && domain[0] != '-'
                && domain[domain.Length - 1] != '.' && domain[domain.Length - 1] != '-';
        }

        /// <summary>
        /// What the confirmation screen shows for the key (decision D2): CPF masked as on a PIX receipt (<c>***.456.789-**</c>) and the
        /// random key with its first 8 and last 4 characters, because the attacker cannot choose those values; CNPJ and phone whole and
        /// formatted; e-mail whole. The hash always covers the whole key. <c>null</c> for a key out of the format.
        /// </summary>
        public static string? Display(this PixKeyType type, string? key)
        {
            if (!type.Accepts(key)) return null;
            var k = key!;
            return type switch
            {
                PixKeyType.Cpf => "***." + k.Substring(3, 3) + "." + k.Substring(6, 3) + "-**",
                PixKeyType.Cnpj => k.Substring(0, 2) + "." + k.Substring(2, 3) + "." + k.Substring(5, 3) + "/" + k.Substring(8, 4) + "-" + k.Substring(12),
                PixKeyType.Phone => "+55 (" + k.Substring(3, 2) + ") " + k.Substring(5, k.Length - 9) + "-" + k.Substring(k.Length - 4),
                PixKeyType.Email => k,
                _ => k.Substring(0, 8) + "-****-****-****-********" + k.Substring(k.Length - 4),
            };
        }

        /// <summary>True when the screen hides part of the key (and must say so).</summary>
        public static bool IsMasked(this PixKeyType type) => type == PixKeyType.Cpf || type == PixKeyType.Evp;
    }

    /// <summary><c>pix_key_change</c>: the new PIX key. <see cref="HolderName"/> is the holder the DICT returns for <see cref="NewKey"/>,
    /// never the user's profile name.</summary>
    public sealed class PixKeyChangeSummary : OperationSummary
    {
        public PixKeyChangeSummary(PixKeyType keyType, string newKey, string holderName, string? holderInstitution = null)
        {
            KeyType = keyType;
            NewKey = newKey;
            HolderName = holderName;
            HolderInstitution = holderInstitution;
        }

        public PixKeyType KeyType { get; }
        /// <summary>The whole key in the DICT format of <see cref="KeyType"/>.</summary>
        public string NewKey { get; }
        public string HolderName { get; }
        public string? HolderInstitution { get; }

        public override string Kind => PixKeyChangeKind;

        public override OperationSummary? Normalized() => NormalizedSummary();

        public PixKeyChangeSummary? NormalizedSummary()
        {
            if (!KeyType.Accepts(NewKey)) return null;
            var name = Text(HolderName, MaxTextLength);
            if (name is null) return null;
            string? institution = null;
            if (HolderInstitution != null)
            {
                institution = Text(HolderInstitution, MaxTextLength);
                if (institution is null) return null;
            }
            return new PixKeyChangeSummary(KeyType, NewKey, name, institution);
        }

        private protected override void Fill(Dictionary<string, string> map)
        {
            map["kind"] = Kind;
            map["keyType"] = KeyType.Label();
            map["newKey"] = NewKey;
            map["holderName"] = HolderName;
            if (HolderInstitution != null) map["holderInstitution"] = HolderInstitution;
        }

        public override byte[]? Canonical()
        {
            var n = NormalizedSummary();
            return n is null ? null : Json(("kind", Kind), ("keyType", n.KeyType.Label()), ("newKey", n.NewKey), ("holderName", n.HolderName),
                ("holderInstitution", n.HolderInstitution));
        }

        /// <summary>The key as the screen shows it (<see cref="PixKeyTypes.Display"/>), or <c>null</c> for a key out of the format.</summary>
        public string? DisplayNewKey() => KeyType.Display(NewKey);

        public override string ToString() => "PixKeyChangeSummary(<redacted>)";
    }

    /// <summary><c>operation_approval</c>: an operation that changes state without an amount. <see cref="Action"/> is signed
    /// (<c>^[a-z][a-z0-9_]{0,63}$</c>); its label on a screen is the app's and is not signed.</summary>
    public sealed class OperationApprovalSummary : OperationSummary
    {
        private static readonly Regex ActionFormat = new Regex(@"\A[a-z][a-z0-9_]{0,63}\z", RegexOptions.CultureInvariant);
        private static readonly Regex ReferenceFormat = new Regex(@"\A[!-~]{1,64}\z", RegexOptions.CultureInvariant);

        public OperationApprovalSummary(string action, string subject, string? reference = null, string? counterpartyName = null)
        {
            Action = action;
            Subject = subject;
            Reference = reference;
            CounterpartyName = counterpartyName;
        }

        public string Action { get; }
        public string Subject { get; }
        /// <summary>1..64 printable ASCII characters without space.</summary>
        public string? Reference { get; }
        public string? CounterpartyName { get; }

        public override string Kind => OperationApprovalKind;

        public override OperationSummary? Normalized() => NormalizedSummary();

        public OperationApprovalSummary? NormalizedSummary()
        {
            if (Action is null || !ActionFormat.IsMatch(Action)) return null;
            var subject = Text(Subject, MaxTextLength);
            if (subject is null) return null;
            if (Reference != null && !ReferenceFormat.IsMatch(Reference)) return null;
            string? counterparty = null;
            if (CounterpartyName != null)
            {
                counterparty = Text(CounterpartyName, MaxTextLength);
                if (counterparty is null) return null;
            }
            return new OperationApprovalSummary(Action, subject, Reference, counterparty);
        }

        private protected override void Fill(Dictionary<string, string> map)
        {
            map["kind"] = Kind;
            map["action"] = Action;
            map["subject"] = Subject;
            if (Reference != null) map["reference"] = Reference;
            if (CounterpartyName != null) map["counterpartyName"] = CounterpartyName;
        }

        public override byte[]? Canonical()
        {
            var n = NormalizedSummary();
            return n is null ? null : Json(("kind", Kind), ("action", n.Action), ("subject", n.Subject), ("reference", n.Reference),
                ("counterpartyName", n.CounterpartyName));
        }

        public override string ToString() => "OperationApprovalSummary(<redacted>)";
    }
}

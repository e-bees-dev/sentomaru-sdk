using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sentomaru.AspNetCore;

// Plano 46 / W-B03 (#636): the web presence receipt verified OUTSIDE the Sentomaru server, with only the published Trust public key. The signed message is
// the one the server builds (twelve LF-separated lines of closed formats, schema sentomaru-web-presence-receipt/2); a member out of its format gives no
// message, so it never verifies. Shared vectors: contracts/web/web-presence-receipt-vectors-v1.json (the server's verifier reads the same file).
public static partial class SentomaruWebPresence
{
    [GeneratedRegex("\\A[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}\\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex ScopeFormat();

    [GeneratedRegex("\\A(?=.{1,253}\\z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex RpIdFormat();

    [GeneratedRegex("\\A[a-z0-9][a-z0-9.-]{0,79}\\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex KeyIdFormat();

    /// <summary>
    /// The bytes the Trust key signed: UTF-8 of schema, scope, subjectRef, operation, operationId, payloadDigest, nonce, credentialIdSha256, <c>uv</c>/<c>up</c>,
    /// rpId, verifiedAt (decimal Unix seconds) and keyId, joined by LF with no final LF. Null when the schema is not v2 or any member is out of its format.
    /// </summary>
    public static byte[]? ReceiptMessage(WebPresenceReceiptDto receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        var r = receipt;
        if (r.Schema != ReceiptSchema || r.Scope is null || !ScopeFormat().IsMatch(r.Scope) || !IsValidRef(r.SubjectRef) || !IsValidOperation(r.Operation)
            || !IsValidRef(r.OperationId) || !Canonical(r.PayloadDigest, 32) || !Canonical(r.Nonce, 16) || !Canonical(r.CredentialIdSha256, 32)
            || r.RpId is null || !RpIdFormat().IsMatch(r.RpId) || r.KeyId is null || !KeyIdFormat().IsMatch(r.KeyId) || r.VerifiedAt < 0)
            return null;
        return Encoding.UTF8.GetBytes(string.Join('\n', r.Schema, r.Scope, r.SubjectRef, r.Operation, r.OperationId, r.PayloadDigest, r.Nonce, r.CredentialIdSha256,
            r.UserVerified ? "uv" : "up", r.RpId, r.VerifiedAt.ToString(CultureInfo.InvariantCulture), r.KeyId));
    }

    /// <summary>
    /// Offline check of a web presence receipt with the Trust public key of its <see cref="WebPresenceReceiptDto.KeyId"/> as SubjectPublicKeyInfo DER: ECDSA P-256
    /// SHA-256, signature in IEEE P1363 (64 bytes, canonical base64url) over <see cref="ReceiptMessage"/>. False for anything else, never an exception for bad input.
    /// It proves the Sentomaru server issued this receipt; it does not say the receipt is fresh or that it is for the operation at hand: compare
    /// <see cref="WebPresenceReceiptDto.VerifiedAt"/> with your own window and use <see cref="ReceiptMatches"/>.
    /// </summary>
    public static bool VerifyReceipt(WebPresenceReceiptDto receipt, ReadOnlySpan<byte> publicKeySpki)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        if (publicKeySpki.IsEmpty || ReceiptMessage(receipt) is not { } message || !CanonicalBytes(receipt.Signature, 64, out var signature)) return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(publicKeySpki, out var read);
            if (read != publicKeySpki.Length || ecdsa.KeySize != 256 || !IsP256(ecdsa.ExportParameters(false).Curve)) return false;
            return ecdsa.VerifyData(message, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException) { return false; }
    }

    /// <summary>
    /// The same check with the PEM served at <c>/.well-known/sentomaru-trust-keys/keys/{keyId}.pub</c> (a <c>PUBLIC KEY</c> block). Fetch the key by the receipt's
    /// <see cref="WebPresenceReceiptDto.KeyId"/> and pin it; a key of another name never verifies, since the name is part of the signed message.
    /// </summary>
    public static bool VerifyReceipt(WebPresenceReceiptDto receipt, string publicKeyPem)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        if (string.IsNullOrWhiteSpace(publicKeyPem)) return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            return VerifyReceipt(receipt, ecdsa.ExportSubjectPublicKeyInfo());
        }
        catch (Exception error) when (error is ArgumentException or CryptographicException) { return false; }
    }

    /// <summary>
    /// The check with a set of published keys: <paramref name="publishedPem"/> gives the PEM of a key name (null when you do not trust that name). The receipt
    /// verifies only with the key its own <see cref="WebPresenceReceiptDto.KeyId"/> names.
    /// </summary>
    public static bool VerifyReceipt(WebPresenceReceiptDto receipt, Func<string, string?> publishedPem)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        ArgumentNullException.ThrowIfNull(publishedPem);
        return receipt.KeyId is { Length: > 0 } keyId && KeyIdFormat().IsMatch(keyId) && publishedPem(keyId) is { } pem && VerifyReceipt(receipt, pem);
    }

    /// <summary>
    /// True when the receipt is for this scope (<c>org/app/env</c>), account, operation, operation id and payload digest (ordinal comparison): what the backend
    /// expected when it asked for the challenge. Use it together with <see cref="VerifyReceipt(WebPresenceReceiptDto, string)"/>; alone it proves nothing.
    /// </summary>
    public static bool ReceiptMatches(WebPresenceReceiptDto receipt, string scope, string subjectRef, string operation, string operationId, string payloadDigest)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        return string.Equals(receipt.Scope, scope, StringComparison.Ordinal) && string.Equals(receipt.SubjectRef, subjectRef, StringComparison.Ordinal)
            && string.Equals(receipt.Operation, operation, StringComparison.Ordinal) && string.Equals(receipt.OperationId, operationId, StringComparison.Ordinal)
            && string.Equals(receipt.PayloadDigest, payloadDigest, StringComparison.Ordinal);
    }

    // Named P-256 only (brainpoolP256r1 is also 256 bits). The OID or, where the platform reports only the name, the friendly name.
    private static bool IsP256(ECCurve curve) =>
        curve.IsNamed && (curve.Oid.Value == "1.2.840.10045.3.1.7" || curve.Oid.FriendlyName is "nistP256" or "ECDSA_P256" or "secp256r1" or "prime256v1");

    private static bool CanonicalBytes(string? text, int length, out byte[] bytes)
    {
        bytes = [];
        if (!Canonical(text, length)) return false;
        var p = text!.Replace('-', '+').Replace('_', '/');
        bytes = Convert.FromBase64String(p.PadRight(p.Length + (4 - p.Length % 4) % 4, '='));
        return true;
    }
}

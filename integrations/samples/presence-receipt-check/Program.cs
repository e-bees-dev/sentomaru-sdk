using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sentomaru.AspNetCore;

namespace PresenceReceiptCheck;

/// <summary>
/// Offline check of web presence receipts (schema sentomaru-web-presence-receipt/2) against the PINNED Trust key catalog: every key file must hash to the
/// <c>pemSha256</c> of <c>index.json</c>, and a receipt verifies only with the key its own <c>keyId</c> names (SentomaruWebPresence.VerifyReceipt). No network.
/// Input files: one receipt, an array of receipts, <c>{"receipts": [...]}</c>, or evaluation answers carrying <c>presence.receipt</c>.
/// Output: one line per receipt (<c>ok</c> or <c>fail</c> with a closed reason) and a summary; exit 0 when there is at least one receipt and all pass,
/// 1 otherwise, 2 for a usage or catalog error. A pass says the Sentomaru Trust key signed these bytes; it does not say the receipt is fresh, nor that it
/// was for the operation you expected (use --scope, --operation, --not-before), nor that a person was present beyond what the UV flag states.
/// </summary>
public static class Program
{
    public const string Usage =
        "usage: presence-receipt-check --keys <dir with index.json> [--scope org/app/env] [--operation name] [--key name]... [--not-before unix-seconds] file.json...";

    public static int Main(string[] args) => Run(args, Console.Out, Console.Error);

    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        string? keysDir = null, scope = null, operation = null;
        long? notBefore = null;
        var allowed = new HashSet<string>(StringComparer.Ordinal);
        var files = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            string? Next() => i + 1 < args.Length ? args[++i] : null;
            switch (args[i])
            {
                case "--keys": keysDir = Next(); break;
                case "--scope": scope = Next(); break;
                case "--operation": operation = Next(); break;
                case "--key": if (Next() is { } k) allowed.Add(k); break;
                case "--not-before":
                    if (!long.TryParse(Next(), NumberStyles.None, CultureInfo.InvariantCulture, out var nb)) { error.WriteLine(Usage); return 2; }
                    notBefore = nb; break;
                default:
                    if (args[i].StartsWith("--", StringComparison.Ordinal)) { error.WriteLine(Usage); return 2; }
                    files.Add(args[i]); break;
            }
        }
        if (keysDir is null || files.Count == 0) { error.WriteLine(Usage); return 2; }

        Dictionary<string, string> keys;
        try { keys = LoadPinnedKeys(keysDir); }
        catch (Exception e) when (e is IOException or JsonException or InvalidDataException or UnauthorizedAccessException)
        {
            error.WriteLine($"catalog-error {e.Message}");
            return 2;
        }

        int total = 0, passed = 0;
        foreach (var file in files)
        {
            List<JsonElement> receipts;
            try { receipts = ReadReceipts(File.ReadAllText(file)); }
            catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
            {
                error.WriteLine($"input-error {file}");
                return 2;
            }
            for (var n = 0; n < receipts.Count; n++)
            {
                total++;
                var reason = Check(receipts[n], keys, allowed, scope, operation, notBefore, out var receipt);
                if (reason is null)
                {
                    passed++;
                    output.WriteLine(string.Join(' ', "ok", $"{Path.GetFileName(file)}#{n}", receipt!.KeyId, receipt.Scope, receipt.Operation, receipt.OperationId,
                        DateTimeOffset.FromUnixTimeSeconds(receipt.VerifiedAt).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture), receipt.UserVerified ? "uv" : "up"));
                }
                else output.WriteLine($"fail {Path.GetFileName(file)}#{n} {reason}");
            }
        }
        output.WriteLine($"summary {passed}/{total} ok");
        return total > 0 && passed == total ? 0 : 1;
    }

    /// <summary>Key name to PEM, only for catalog entries whose file hashes to the pinned <c>pemSha256</c>; any mismatch stops the run.</summary>
    public static Dictionary<string, string> LoadPinnedKeys(string dir)
    {
        using var index = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "index.json")));
        var keys = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var entry in index.RootElement.GetProperty("keys").EnumerateArray())
        {
            var name = entry.GetProperty("name").GetString() ?? throw new InvalidDataException("key without name");
            var fileName = entry.GetProperty("file").GetString() ?? throw new InvalidDataException($"{name}: no file");
            if (fileName.Contains('/') || fileName.Contains('\\') || fileName.Contains("..", StringComparison.Ordinal)) throw new InvalidDataException($"{name}: file outside the catalog");
            var bytes = File.ReadAllBytes(Path.Combine(dir, fileName));
            var pin = entry.GetProperty("pemSha256").GetString();
            if (!string.Equals(Convert.ToHexString(SHA256.HashData(bytes)), pin, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException($"{name}: pemSha256 mismatch");
            keys[name] = Encoding.ASCII.GetString(bytes);
        }
        return keys;
    }

    /// <summary>The receipts of one input document, in order.</summary>
    public static List<JsonElement> ReadReceipts(string json)
    {
        var root = JsonDocument.Parse(json).RootElement.Clone();
        var list = new List<JsonElement>();
        void Take(JsonElement e)
        {
            if (e.ValueKind == JsonValueKind.Array) { foreach (var item in e.EnumerateArray()) Take(item); return; }
            if (e.ValueKind != JsonValueKind.Object) { list.Add(e); return; }
            if (e.TryGetProperty("receipts", out var many)) { Take(many); return; }
            if (e.TryGetProperty("presence", out var presence) && presence.ValueKind == JsonValueKind.Object)
            {
                if (presence.TryGetProperty("receipt", out var r)) list.Add(r);
                return;
            }
            if (e.TryGetProperty("receipt", out var single) && single.ValueKind == JsonValueKind.Object) { list.Add(single); return; }
            list.Add(e);
        }
        Take(root);
        return list;
    }

    /// <summary>Null when the receipt passes; otherwise a closed reason.</summary>
    public static string? Check(JsonElement element, IReadOnlyDictionary<string, string> keys, IReadOnlySet<string> allowed, string? scope, string? operation,
        long? notBefore, out WebPresenceReceiptDto? receipt)
    {
        receipt = null;
        try { receipt = element.ValueKind == JsonValueKind.Object ? element.Deserialize<WebPresenceReceiptDto>() : null; }
        catch (JsonException) { }
        if (receipt is null) return "not-a-receipt";
        if (SentomaruWebPresence.ReceiptMessage(receipt) is null) return "receipt-format";
        if (!keys.TryGetValue(receipt.KeyId, out var pem)) return "key-unknown";
        if (allowed.Count > 0 && !allowed.Contains(receipt.KeyId)) return "key-not-allowed";
        if (!SentomaruWebPresence.VerifyReceipt(receipt, pem)) return "signature";
        if (scope is not null && !string.Equals(receipt.Scope, scope, StringComparison.Ordinal)) return "scope-mismatch";
        if (operation is not null && !string.Equals(receipt.Operation, operation, StringComparison.Ordinal)) return "operation-mismatch";
        if (notBefore is { } nb && receipt.VerifiedAt < nb) return "too-old";
        return null;
    }
}

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop;

/// <summary>Encrypts the SDK's own state at rest. It holds no private key.</summary>
public interface IStateProtector
{
    byte[] Protect(byte[] data);
    byte[] Unprotect(byte[] data);
}

/// <summary>DPAPI of the current user (crypt32). Any process of the same user can read it back: it is not a barrier between apps.
/// NOT exercised by the tests of this repository.</summary>
[SupportedOSPlatform("windows")]
public sealed partial class DpapiStateProtector : IStateProtector
{
    private const int UiForbidden = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int Length; public IntPtr Data; }

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptProtectData(ref Blob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref Blob output);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref Blob output);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    public byte[] Protect(byte[] data) => Run(data, protect: true);
    public byte[] Unprotect(byte[] data) => Run(data, protect: false);

    private static byte[] Run(byte[] data, bool protect)
    {
        var input = new Blob { Length = data.Length, Data = Marshal.AllocHGlobal(data.Length) };
        var output = default(Blob);
        try
        {
            Marshal.Copy(data, 0, input.Data, data.Length);
            var ok = protect
                ? CryptProtectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, ref output)
                : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, ref output);
            if (!ok) throw new SentomaruException("StorageUnavailable");
            var result = new byte[output.Length];
            Marshal.Copy(output.Data, result, 0, output.Length);
            return result;
        }
        finally
        {
            Marshal.FreeHGlobal(input.Data);
            if (output.Data != IntPtr.Zero) LocalFree(output.Data);
        }
    }
}

public sealed record ChallengeState(string Id, string Token, long ExpiresAtEpochMs);
public sealed record GrantState(string InstallationId, string KeyId, string SessionId, string HardwareStatus, string AttestationStatus, DateTimeOffset? IssuedAt, long? TtlSeconds);
public sealed record RetiredKeyState(string Alias, DateTimeOffset ExpiresAt);
public sealed record PendingRotationState(string Alias, ChallengeState Challenge, bool RequiresHardware, byte[] Body, bool Sent);
public sealed record InstallationRecord(string Identity, string Alias, ChallengeState Challenge, bool RequiresHardware, int Generation,
    byte[]? Body, GrantState? Grant, IReadOnlyList<RetiredKeyState> RetiredKeys, PendingRotationState? Pending);

/// <summary>The state of one scope in one directory: the record, and the list of key names ever asked for, written BEFORE each key
/// is created so that <c>reset</c> can delete every key even when the record is unreadable. One process per directory.</summary>
public sealed class InstallationStore(string directory, string identity, IStateProtector protector)
{
    private string RecordPath => Path.Combine(directory, identity + ".state");
    private string AliasPath => Path.Combine(directory, identity + ".keys");

    public InstallationRecord? Read()
    {
        var bytes = Load(RecordPath);
        if (bytes is null) return null;
        try { return JsonSerializer.Deserialize<InstallationRecord>(bytes) ?? throw new JsonException(); }
        catch (JsonException e) { throw new SentomaruException("StorageUnavailable", inner: e); }
    }

    public void Write(InstallationRecord? record)
    {
        if (record is null) Guard(() => File.Delete(RecordPath));
        else Save(RecordPath, JsonSerializer.SerializeToUtf8Bytes(record));
    }

    public IReadOnlyList<string> Aliases()
    {
        var bytes = Load(AliasPath);
        return bytes is null ? [] : System.Text.Encoding.UTF8.GetString(bytes).Split('\n', StringSplitOptions.RemoveEmptyEntries);
    }

    public void SetAliases(IEnumerable<string> aliases) => Save(AliasPath, System.Text.Encoding.UTF8.GetBytes(string.Join('\n', aliases)));

    private byte[]? Load(string path)
    {
        byte[]? bytes = null;
        Guard(() => { if (File.Exists(path)) bytes = File.ReadAllBytes(path); });
        return bytes is null ? null : protector.Unprotect(bytes);
    }

    private void Save(string path, byte[] data)
    {
        var sealedBytes = protector.Protect(data);
        Guard(() =>
        {
            Directory.CreateDirectory(directory);
            var temporary = path + ".tmp";
            using (var stream = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                stream.Write(sealedBytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite: true);
        });
    }

    private static void Guard(Action action)
    {
        try { action(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { throw new SentomaruException("StorageUnavailable", inner: e); }
    }
}

using System.Security.Cryptography;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop;

/// <summary>Seals the SDK state with AES-GCM of the .NET library: nonce (12), tag (16), ciphertext. The 32-byte key comes from the
/// platform (on macOS, a keychain item); this class never stores it.</summary>
public sealed class AesGcmStateProtector(Func<byte[]> key) : IStateProtector
{
    private const int Nonce = 12;
    private const int Tag = 16;

    public byte[] Protect(byte[] data)
    {
        var sealedBytes = new byte[Nonce + Tag + data.Length];
        RandomNumberGenerator.Fill(sealedBytes.AsSpan(0, Nonce));
        using var aes = new AesGcm(key(), Tag);
        aes.Encrypt(sealedBytes.AsSpan(0, Nonce), data, sealedBytes.AsSpan(Nonce + Tag), sealedBytes.AsSpan(Nonce, Tag));
        return sealedBytes;
    }

    public byte[] Unprotect(byte[] data)
    {
        if (data.Length < Nonce + Tag) throw new SentomaruException("StorageUnavailable");
        var plain = new byte[data.Length - Nonce - Tag];
        try
        {
            using var aes = new AesGcm(key(), Tag);
            aes.Decrypt(data.AsSpan(0, Nonce), data.AsSpan(Nonce + Tag), data.AsSpan(Nonce, Tag), plain);
        }
        catch (CryptographicException e) { throw new SentomaruException("StorageUnavailable", inner: e); }
        return plain;
    }
}

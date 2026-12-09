using System.Runtime.Versioning;
using System.Security.Cryptography;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop;

/// <summary>Where the installation key may live. A LOCAL property of this machine: it is never proof for the server, which records a
/// Windows installation with hardware <c>unknown</c> until a TPM attestation exists (DS6).</summary>
public enum KeyStorage { TpmPreferred, TpmRequired, Software }

/// <summary>Where the key of the current installation actually is.</summary>
public enum KeyProtection { Tpm, Software, SecureEnclave }

/// <summary>Platform port: the implementation owns every private key operation; no private key leaves it.</summary>
public interface IInstallationKeys
{
    /// <summary>What the enrollment declares for this platform (no attestation yet). The server today accepts only <c>windows-none</c>.</summary>
    string AttestationFormat => "windows-none";
    bool Exists(string alias);
    /// <summary>Creates a non-exportable P-256 key. <paramref name="requireHardware"/> forbids the software fallback.</summary>
    void Generate(string alias, bool requireHardware);
    byte[] PublicKey(string alias);
    /// <summary>ECDSA P-256 / SHA-256, IEEE P1363 (64 bytes).</summary>
    byte[] Sign(string alias, byte[] data);
    void Delete(string alias);
    KeyProtection Protection(string alias);
}

/// <summary>CNG keys of the current Windows user: the TPM provider (Microsoft Platform Crypto Provider) and, when allowed, the
/// software provider. Both with export disabled. NOT exercised by the tests of this repository (they run without Windows).</summary>
[SupportedOSPlatform("windows")]
public sealed class CngInstallationKeys(KeyStorage storage = KeyStorage.TpmPreferred) : IInstallationKeys
{
    private readonly CngProvider _tpm = new("Microsoft Platform Crypto Provider");

    /// <summary>For the lab probe only: another provider name stands for "this machine has no TPM".</summary>
    internal CngInstallationKeys(KeyStorage storage, string tpmProvider) : this(storage) => _tpm = new CngProvider(tpmProvider);

    private static CngProvider Software => CngProvider.MicrosoftSoftwareKeyStorageProvider;

    public bool Exists(string alias) => Find(alias) is not null;

    public void Generate(string alias, bool requireHardware)
    {
        var hardwareOnly = requireHardware || storage == KeyStorage.TpmRequired;
        if (storage == KeyStorage.Software && hardwareOnly) throw new SentomaruException("KeyUnavailable");
        if (storage != KeyStorage.Software)
        {
            try { Create(alias, _tpm); return; }
            catch (CryptographicException e)
            {
                if (hardwareOnly) throw new SentomaruException("KeyUnavailable", inner: e);
            }
        }
        try { Create(alias, Software); }
        catch (CryptographicException e) { throw new SentomaruException("KeyUnavailable", inner: e); }
    }

    private static void Create(string alias, CngProvider provider)
    {
        var parameters = new CngKeyCreationParameters { Provider = provider, ExportPolicy = CngExportPolicies.None, KeyUsage = CngKeyUsages.Signing };
        using var key = CngKey.Create(CngAlgorithm.ECDsaP256, alias, parameters);
    }

    public byte[] PublicKey(string alias) => Use(alias, ecdsa => ecdsa.ExportSubjectPublicKeyInfo());

    public byte[] Sign(string alias, byte[] data) =>
        Use(alias, ecdsa => ecdsa.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    public void Delete(string alias)
    {
        try { Find(alias)?.Delete(); }
        catch (CryptographicException e) { throw new SentomaruException("KeyUnavailable", inner: e); }
    }

    public KeyProtection Protection(string alias) =>
        Exists(alias, _tpm) ? KeyProtection.Tpm : Exists(alias, Software) ? KeyProtection.Software : throw new SentomaruException("KeyInvalidated");

    private T Use<T>(string alias, Func<ECDsa, T> use)
    {
        try
        {
            using var key = Find(alias) ?? throw new SentomaruException("KeyInvalidated");
            using var ecdsa = new ECDsaCng(key);
            return use(ecdsa);
        }
        catch (CryptographicException e) { throw new SentomaruException("KeyUnavailable", inner: e); }
    }

    private CngKey? Find(string alias)
    {
        foreach (var provider in new[] { _tpm, Software })
        {
            if (Exists(alias, provider)) return CngKey.Open(alias, provider);
        }
        return null;
    }

    /// <summary>A machine without a TPM makes the TPM provider throw: that is "not there", not a failure.</summary>
    private static bool Exists(string alias, CngProvider provider)
    {
        try { return CngKey.Exists(alias, provider); }
        catch (CryptographicException) { return false; }
    }
}

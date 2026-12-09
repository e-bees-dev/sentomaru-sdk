using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop;

/// <summary>
/// macOS keys: P-256 in the Secure Enclave and, when allowed, a software key, both as items of the data protection keychain with
/// <c>AfterFirstUnlockThisDeviceOnly</c>. That keychain needs an app signed with entitlements: an unsigned process gets
/// <c>errSecMissingEntitlement</c> and the SDK answers <c>KeyUnavailable</c>, never a weaker key. <see cref="KeyStorage"/> reads as:
/// TpmPreferred = enclave preferred, TpmRequired = enclave required. The software key is NOT claimed to be non-exportable.
/// </summary>
[SupportedOSPlatform("macos")]
public sealed class MacInstallationKeys : IInstallationKeys
{
    private const string TagPrefix = "br.com.ebees.sentomaru.";
    private readonly KeyStorage _storage;
    private readonly bool _enclaveAvailable = true;
    private readonly Dictionary<string, IntPtr>? _transient;

    public MacInstallationKeys(KeyStorage storage = KeyStorage.TpmPreferred) => _storage = storage;

    /// <summary>For the lab probe only: keys that live in this process (no keychain, no entitlement), and optionally "no enclave".</summary>
    internal MacInstallationKeys(KeyStorage storage, Dictionary<string, IntPtr> transient, bool enclaveAvailable)
        => (_storage, _transient, _enclaveAvailable) = (storage, transient, enclaveAvailable);

    public string AttestationFormat => "macos-none";

    public bool Exists(string alias)
    {
        var key = Find(alias);
        if (key == IntPtr.Zero) return false;
        Release(key);
        return true;
    }

    public void Generate(string alias, bool requireHardware)
    {
        var hardwareOnly = requireHardware || _storage == KeyStorage.TpmRequired;
        if (_storage == KeyStorage.Software && hardwareOnly) throw new SentomaruException("KeyUnavailable");
        if (_storage != KeyStorage.Software)
        {
            var status = _enclaveAvailable ? Create(alias, enclave: true) : MacNative.Unimplemented;
            if (status == 0) return;
            // A missing entitlement is a packaging mistake, not a Mac without an enclave: no fallback.
            if (hardwareOnly || status == MacNative.MissingEntitlement) throw new SentomaruException("KeyUnavailable", "OSStatus " + status);
        }
        var software = Create(alias, enclave: false);
        if (software != 0) throw new SentomaruException("KeyUnavailable", "OSStatus " + software);
    }

    public byte[] PublicKey(string alias) => Use(alias, key =>
    {
        using var cf = new MacNative();
        var publicKey = cf.Own(MacNative.SecKeyCopyPublicKey(key));
        if (publicKey == IntPtr.Zero) throw new SentomaruException("KeyUnavailable");
        var point = cf.Bytes(cf.Own(MacNative.SecKeyCopyExternalRepresentation(publicKey, out var error)), error);   // 04 || X || Y
        using var ecdsa = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = point[1..33], Y = point[33..65] } });
        return ecdsa.ExportSubjectPublicKeyInfo();
    });

    public byte[] Sign(string alias, byte[] data) => Use(alias, key =>
    {
        using var cf = new MacNative();
        var signature = cf.Own(MacNative.SecKeyCreateSignature(key, MacNative.Constant("kSecKeyAlgorithmECDSASignatureMessageX962SHA256"), cf.Data(data), out var error));
        var sequence = new AsnReader(cf.Bytes(signature, error), AsnEncodingRules.DER).ReadSequence();
        var p1363 = new byte[64];
        for (var half = 0; half < 2; half++)
        {
            var value = sequence.ReadIntegerBytes().Span.TrimStart((byte)0);
            value.CopyTo(p1363.AsSpan((half + 1) * 32 - value.Length));
        }
        return p1363;
    });

    public void Delete(string alias)
    {
        if (_transient is not null)
        {
            if (_transient.Remove(alias, out var key)) Release(key);
            return;
        }
        using var cf = new MacNative();
        var status = MacNative.SecItemDelete(Query(cf, alias, returnReference: false));
        if (status is not (0 or MacNative.NotFound)) throw new SentomaruException("KeyUnavailable", "OSStatus " + status);
    }

    public KeyProtection Protection(string alias) => Use(alias, key =>
    {
        using var cf = new MacNative();
        var attributes = cf.Own(MacNative.SecKeyCopyAttributes(key));
        var token = attributes == IntPtr.Zero ? IntPtr.Zero : MacNative.CFDictionaryGetValue(attributes, MacNative.Constant("kSecAttrTokenID"));
        return token != IntPtr.Zero && MacNative.CFEqual(token, MacNative.Constant("kSecAttrTokenIDSecureEnclave"))
            ? KeyProtection.SecureEnclave : KeyProtection.Software;
    });

    /// <summary>For the lab probe: true when the system refuses to hand out the private part.</summary>
    internal bool ExportRefused(string alias) => Use(alias, key =>
    {
        using var cf = new MacNative();
        return cf.Own(MacNative.SecKeyCopyExternalRepresentation(key, out var error)) == IntPtr.Zero && cf.Own(error) != IntPtr.Zero;
    });

    private int Create(string alias, bool enclave)
    {
        using var cf = new MacNative();
        var privateAttributes = new List<(IntPtr, IntPtr)>
        {
            (MacNative.Constant("kSecAttrIsPermanent"), MacNative.Boolean(_transient is null)),
            (MacNative.Constant("kSecAttrApplicationTag"), cf.Data(System.Text.Encoding.UTF8.GetBytes(TagPrefix + alias))),
        };
        var access = cf.Own(MacNative.SecAccessControlCreateWithFlags(IntPtr.Zero, MacNative.Constant("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"),
            enclave ? MacNative.PrivateKeyUsage : 0, out var accessError));
        if (access == IntPtr.Zero) return cf.Code(accessError);
        privateAttributes.Add((MacNative.Constant("kSecAttrAccessControl"), access));
        var attributes = new List<(IntPtr, IntPtr)>
        {
            (MacNative.Constant("kSecAttrKeyType"), MacNative.Constant("kSecAttrKeyTypeECSECPrimeRandom")),
            (MacNative.Constant("kSecAttrKeySizeInBits"), cf.Number(256)),
            (MacNative.Constant("kSecPrivateKeyAttrs"), cf.Dictionary(privateAttributes)),
        };
        if (enclave) attributes.Add((MacNative.Constant("kSecAttrTokenID"), MacNative.Constant("kSecAttrTokenIDSecureEnclave")));
        if (_transient is null) attributes.Add((MacNative.Constant("kSecUseDataProtectionKeychain"), MacNative.Boolean(true)));
        var key = MacNative.SecKeyCreateRandomKey(cf.Dictionary(attributes), out var error);
        if (key == IntPtr.Zero) return cf.Code(error);
        if (_transient is null) Release(key);
        else _transient[alias] = key;
        return 0;
    }

    /// <summary>A retained reference (release it), or zero when there is no such key.</summary>
    private IntPtr Find(string alias)
    {
        if (_transient is not null) return _transient.TryGetValue(alias, out var held) ? MacNative.CFRetain(held) : IntPtr.Zero;
        using var cf = new MacNative();
        var status = MacNative.SecItemCopyMatching(Query(cf, alias, returnReference: true), out var key);
        if (status == 0) return key;
        // Without the entitlement nothing was ever stored, so "not there" is the truth; Generate then refuses.
        return status is MacNative.NotFound or MacNative.MissingEntitlement ? IntPtr.Zero : throw new SentomaruException("KeyUnavailable", "OSStatus " + status);
    }

    private static IntPtr Query(MacNative cf, string alias, bool returnReference)
    {
        var query = new List<(IntPtr, IntPtr)>
        {
            (MacNative.Constant("kSecClass"), MacNative.Constant("kSecClassKey")),
            (MacNative.Constant("kSecAttrApplicationTag"), cf.Data(System.Text.Encoding.UTF8.GetBytes(TagPrefix + alias))),
            (MacNative.Constant("kSecUseDataProtectionKeychain"), MacNative.Boolean(true)),
        };
        if (returnReference) query.Add((MacNative.Constant("kSecReturnRef"), MacNative.Boolean(true)));
        return cf.Dictionary(query);
    }

    private T Use<T>(string alias, Func<IntPtr, T> use)
    {
        var key = Find(alias);
        if (key == IntPtr.Zero) throw new SentomaruException("KeyInvalidated");
        try { return use(key); }
        finally { Release(key); }
    }

    private static void Release(IntPtr reference) => MacNative.CFRelease(reference);
}

/// <summary>The 32-byte key of the state protector, a generic password item of the data protection keychain (ThisDeviceOnly). Same
/// entitlement requirement as the signing keys. NOT exercised by the tests or the lab probe of this repository beyond the refusal.</summary>
[SupportedOSPlatform("macos")]
public static class MacKeychainSecret
{
    public static byte[] GetOrCreate()
    {
        var found = Read();
        if (found is not null) return found;
        using var cf = new MacNative();
        var item = Item(cf);
        item.Add((MacNative.Constant("kSecAttrAccessible"), MacNative.Constant("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly")));
        item.Add((MacNative.Constant("kSecValueData"), cf.Data(RandomNumberGenerator.GetBytes(32))));
        var status = MacNative.SecItemAdd(cf.Dictionary(item), IntPtr.Zero);
        if (status is not (0 or MacNative.Duplicate)) throw new SentomaruException("StorageUnavailable", "OSStatus " + status);
        return Read() ?? throw new SentomaruException("StorageUnavailable");
    }

    private static byte[]? Read()
    {
        using var cf = new MacNative();
        var query = Item(cf);
        query.Add((MacNative.Constant("kSecReturnData"), MacNative.Boolean(true)));
        var status = MacNative.SecItemCopyMatching(cf.Dictionary(query), out var data);
        if (status == MacNative.NotFound) return null;
        if (status != 0) throw new SentomaruException("StorageUnavailable", "OSStatus " + status);
        return cf.Bytes(cf.Own(data), IntPtr.Zero);
    }

    private static List<(IntPtr, IntPtr)> Item(MacNative cf) =>
    [
        (MacNative.Constant("kSecClass"), MacNative.Constant("kSecClassGenericPassword")),
        (MacNative.Constant("kSecAttrService"), cf.Text("br.com.ebees.sentomaru.state")),
        (MacNative.Constant("kSecUseDataProtectionKeychain"), MacNative.Boolean(true)),
    ];
}

/// <summary>Security.framework and CoreFoundation of the operating system. An instance releases what it created.</summary>
[SupportedOSPlatform("macos")]
internal sealed class MacNative : IDisposable
{
    internal const int MissingEntitlement = -34018, NotFound = -25300, Duplicate = -25299, Unimplemented = -4;
    internal const nint PrivateKeyUsage = 1 << 30;

    private const string Cf = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private const string Sec = "/System/Library/Frameworks/Security.framework/Security";
    private readonly List<IntPtr> _owned = [];

    public void Dispose()
    {
        foreach (var reference in _owned) CFRelease(reference);
    }

    internal IntPtr Own(IntPtr reference)
    {
        if (reference != IntPtr.Zero) _owned.Add(reference);
        return reference;
    }

    internal IntPtr Data(byte[] bytes) => Own(CFDataCreate(IntPtr.Zero, bytes, bytes.Length));
    internal IntPtr Text(string text) => Own(CFStringCreateWithCString(IntPtr.Zero, text, 0x08000100));   // UTF-8

    internal IntPtr Number(int value) => Own(CFNumberCreate(IntPtr.Zero, 9, ref value));   // kCFNumberIntType

    internal IntPtr Dictionary(List<(IntPtr Key, IntPtr Value)> pairs) => Own(CFDictionaryCreate(IntPtr.Zero,
        pairs.Select(p => p.Key).ToArray(), pairs.Select(p => p.Value).ToArray(), pairs.Count,
        Export(Cf, "kCFTypeDictionaryKeyCallBacks"), Export(Cf, "kCFTypeDictionaryValueCallBacks")));

    internal int Code(IntPtr error) => Own(error) == IntPtr.Zero ? Unimplemented : (int)CFErrorGetCode(error);

    internal byte[] Bytes(IntPtr data, IntPtr error)
    {
        if (data == IntPtr.Zero) throw new SentomaruException("KeyUnavailable", "OSStatus " + Code(error));
        var bytes = new byte[(int)CFDataGetLength(data)];
        Marshal.Copy(CFDataGetBytePtr(data), bytes, 0, bytes.Length);
        return bytes;
    }

    private static IntPtr Export(string library, string name) => NativeLibrary.GetExport(NativeLibrary.Load(library), name);
    internal static IntPtr Constant(string name) => Marshal.ReadIntPtr(Export(Sec, name));
    internal static IntPtr Boolean(bool value) => Marshal.ReadIntPtr(Export(Cf, value ? "kCFBooleanTrue" : "kCFBooleanFalse"));

    [DllImport(Cf)] internal static extern IntPtr CFRetain(IntPtr reference);
    [DllImport(Cf)] internal static extern void CFRelease(IntPtr reference);
    [DllImport(Cf)] internal static extern IntPtr CFDictionaryGetValue(IntPtr dictionary, IntPtr key);
    [DllImport(Cf)] [return: MarshalAs(UnmanagedType.U1)] internal static extern bool CFEqual(IntPtr a, IntPtr b);
    [DllImport(Cf)] private static extern IntPtr CFDataCreate(IntPtr allocator, byte[] bytes, nint length);
    [DllImport(Cf)] private static extern nint CFDataGetLength(IntPtr data);
    [DllImport(Cf)] private static extern IntPtr CFDataGetBytePtr(IntPtr data);
    [DllImport(Cf)] private static extern IntPtr CFStringCreateWithCString(IntPtr allocator, [MarshalAs(UnmanagedType.LPUTF8Str)] string text, uint encoding);
    [DllImport(Cf)] private static extern IntPtr CFNumberCreate(IntPtr allocator, nint type, ref int value);
    [DllImport(Cf)] private static extern IntPtr CFDictionaryCreate(IntPtr allocator, IntPtr[] keys, IntPtr[] values, nint count, IntPtr keyCallbacks, IntPtr valueCallbacks);
    [DllImport(Cf)] private static extern nint CFErrorGetCode(IntPtr error);

    [DllImport(Sec)] internal static extern IntPtr SecKeyCreateRandomKey(IntPtr attributes, out IntPtr error);
    [DllImport(Sec)] internal static extern IntPtr SecKeyCopyPublicKey(IntPtr key);
    [DllImport(Sec)] internal static extern IntPtr SecKeyCopyExternalRepresentation(IntPtr key, out IntPtr error);
    [DllImport(Sec)] internal static extern IntPtr SecKeyCopyAttributes(IntPtr key);
    [DllImport(Sec)] internal static extern IntPtr SecKeyCreateSignature(IntPtr key, IntPtr algorithm, IntPtr data, out IntPtr error);
    [DllImport(Sec)] internal static extern IntPtr SecAccessControlCreateWithFlags(IntPtr allocator, IntPtr protection, nint flags, out IntPtr error);
    [DllImport(Sec)] internal static extern int SecItemCopyMatching(IntPtr query, out IntPtr result);
    [DllImport(Sec)] internal static extern int SecItemAdd(IntPtr attributes, IntPtr result);
    [DllImport(Sec)] internal static extern int SecItemDelete(IntPtr query);
}

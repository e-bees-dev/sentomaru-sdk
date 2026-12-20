using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Sentomaru.Unity;
using Xunit;

namespace Sentomaru.Hybrid.Unity.Tests;

/// <summary>
/// G14 (#754, Unity): host tests of the UnityEngine-free pin logic (<c>sdk/dotnet/Sentomaru.Hybrid/SentomaruPins.cs</c>, the facade at netstandard2.1, the build the Unity package copies)
/// conditions, without Unity, a device or the network. The certificates are made here by .NET (<c>CertificateRequest</c>), and the
/// expected pin comes from .NET's own <c>ExportSubjectPublicKeyInfo</c>, not from the DER reader under test. Not proven here: the
/// <c>CertificateHandler</c> and <c>UnityWebRequest</c> glue (<c>Runtime/SentomaruUnityPinning.cs</c> needs UnityEngine), a TLS
/// handshake, the editor and a device.
/// </summary>
public class PinningTests
{
    private static string Pin(byte[] spki) => "sha256/" + Convert.ToBase64String(SHA256.HashData(spki));
    private static string FakePin(byte seed) => "sha256/" + Convert.ToBase64String(SHA256.HashData(new[] { seed }));

    private static X509Certificate2 Leaf(AsymmetricAlgorithm key, bool withVersion = true)
    {
        var name = new X500DistinguishedName("CN=lab-pin.test");
        var request = key switch
        {
            ECDsa ec => new CertificateRequest(name, ec, HashAlgorithmName.SHA256),
            RSA rsa => new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => throw new ArgumentException("key"),
        };
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
    }

    private static string Section(string host = "lab-pin.test", bool includeSubdomains = false, string? pins = null,
                                  string? backups = null, string expiration = "2027-03-31", string extra = "")
        => "{\"version\":\"1\",\"expiration\":\"" + expiration + "\",\"domains\":[{\"host\":\"" + host + "\",\"includeSubdomains\":" +
           (includeSubdomains ? "true" : "false") + ",\"pins\":[" + (pins ?? "\"" + FakePin(1) + "\"") + "],\"backupPins\":[" +
           (backups ?? "\"" + FakePin(2) + "\"") + "]" + extra + "}]}";

    [Fact]
    public void TheSpkiPinMatchesDotNetsOwnExportForEcAndRsa()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ec384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var rsa = RSA.Create(2048);
        foreach (var cert in new[] { Leaf(ec), Leaf(ec384), Leaf(rsa) })
            Assert.Equal(Pin(cert.PublicKey.ExportSubjectPublicKeyInfo()), SentomaruPins.SpkiPin(cert.RawData));
    }

    [Fact]
    public void BytesThatAreNotACertificateGiveNoPin()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var der = Leaf(ec).RawData;
        Assert.Null(SentomaruPins.SpkiPin(Array.Empty<byte>()));
        Assert.Null(SentomaruPins.SpkiPin(new byte[] { 0x30, 0x82, 0xFF, 0xFF }));
        Assert.Null(SentomaruPins.SpkiPin(der[..^1]));
        Assert.Null(SentomaruPins.SpkiPin([.. der, 0x00]));
        for (var cut = 1; cut < der.Length; cut += 37) Assert.Null(SentomaruPins.SpkiPin(der[..cut]));
    }

    [Fact]
    public void TheLeafIsAcceptedOnlyWithAPinnedOrBackupKeyOfItsHost()
    {
        using var pinned = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var backup = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (a, b, x) = (Leaf(pinned), Leaf(backup), Leaf(other));
        var pins = SentomaruPins.FromProfileSection(Section(includeSubdomains: true,
            pins: "\"" + SentomaruPins.SpkiPin(a.RawData) + "\"", backups: "\"" + SentomaruPins.SpkiPin(b.RawData) + "\""));
        Assert.True(pins.AcceptsLeaf("lab-pin.test", a.RawData));
        Assert.True(pins.AcceptsLeaf("lab-pin.test", b.RawData));
        Assert.True(pins.AcceptsLeaf("api.lab-pin.test", a.RawData));
        Assert.False(pins.AcceptsLeaf("lab-pin.test", x.RawData));
        Assert.False(pins.AcceptsLeaf("other.test", a.RawData)); // a host outside the section never gets the handler
        Assert.False(pins.AcceptsLeaf("lab-pin.test", new byte[] { 1, 2, 3 }));
    }

    [Fact]
    public void TheRefusalHasTheAndroidReasonAndMessage()
    {
        var pins = SentomaruPins.FromProfileSection(Section(includeSubdomains: true));
        var cleartext = pins.Refusal(new Uri("http://lab-pin.test/x"));
        Assert.NotNull(cleartext);
        Assert.Equal("cleartext", cleartext!.Reason);
        Assert.Equal("http to a pinned host was refused; nothing was sent.", cleartext.Message);
        Assert.IsAssignableFrom<IOException>(cleartext);
        var dot = pins.Refusal(new Uri("https://api.lab-pin.test./x"));
        Assert.Equal("trailing_dot", dot!.Reason);
        Assert.Equal("A pinned host with a trailing dot was refused; nothing was sent.", dot.Message);
        Assert.Null(pins.Refusal(new Uri("https://lab-pin.test/x")));
        Assert.Null(pins.Refusal(new Uri("http://other.test/x")));
    }

    [Fact]
    public void TheExpirationIsMidnightInTheZoneAndHttpStaysRefusedAfterIt()
    {
        var sp = TimeZoneInfo.FindSystemTimeZoneById("America/Sao_Paulo");
        var pins = SentomaruPins.FromProfileSection(Section());
        Assert.True(pins.IsActive(new DateTimeOffset(2027, 3, 31, 0, 0, 0, TimeSpan.FromHours(-3)), sp));
        Assert.False(pins.IsActive(new DateTimeOffset(2027, 3, 31, 0, 1, 0, TimeSpan.FromHours(-3)), sp));
        Assert.True(pins.IsActive(new DateTimeOffset(2027, 3, 31, 2, 59, 0, TimeSpan.Zero), sp));
        Assert.Equal("cleartext", pins.Refusal(new Uri("http://lab-pin.test/"))!.Reason);
    }

    [Fact]
    public void DomainForPrefersTheExactEntryThenTheLongestParent()
    {
        var json = "{\"version\":\"1\",\"expiration\":\"2027-03-31\",\"domains\":[" +
            "{\"host\":\"lab-pin.test\",\"includeSubdomains\":true,\"pins\":[\"" + FakePin(1) + "\"],\"backupPins\":[\"" + FakePin(2) + "\"]}," +
            "{\"host\":\"a.lab-pin.test\",\"includeSubdomains\":true,\"pins\":[\"" + FakePin(3) + "\"],\"backupPins\":[\"" + FakePin(4) + "\"]}]}";
        var pins = SentomaruPins.FromProfileSection(json);
        Assert.Equal("a.lab-pin.test", pins.DomainFor("x.a.lab-pin.test")!.Host);
        Assert.Equal("lab-pin.test", pins.DomainFor("LAB-PIN.test.")!.Host);
        Assert.Null(pins.DomainFor("lab-pin.test.other.test"));
    }

    [Fact]
    public void AMalformedSectionIsRefusedWithTheFieldPathOnly()
    {
        static string Path(string json) => Assert.Throws<ArgumentException>(() => SentomaruPins.FromProfileSection(json)).Message;
        var a = "\"" + FakePin(1) + "\"";
        Assert.Equal("network-pinning.domains.backupPins", Path(Section(backups: "")));
        Assert.Equal("network-pinning.domains.backupPins", Path(Section(backups: a)));
        Assert.Equal("network-pinning.domains.pins", Path(Section(pins: "\"sha256/not-a-pin\"")));
        Assert.Equal("network-pinning.domains.extra", Path(Section(extra: ",\"extra\":1")));
        Assert.Equal("network-pinning.version", Path(Section().Replace("\"version\":\"1\"", "\"version\":\"2\"")));
        Assert.Equal("network-pinning.expiration", Path(Section(expiration: "2027-02-30")));
        Assert.Equal("network-pinning.domains.host", Path(Section(host: "*.lab-pin.test")));
        Assert.Equal("network-pinning", Path("not json"));
        Assert.Equal("network-pinning", Path("[1]"));
    }
}

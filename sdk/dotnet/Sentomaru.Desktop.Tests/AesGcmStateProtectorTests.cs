using System.Security.Cryptography;
using Sentomaru.Hybrid;
using Xunit;

namespace Sentomaru.Desktop.Tests;

public sealed class AesGcmStateProtectorTests
{
    private readonly AesGcmStateProtector _protector;

    public AesGcmStateProtectorTests()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        _protector = new AesGcmStateProtector(() => key);
    }

    [Fact]
    public void Round_trip_with_a_fresh_nonce_each_time()
    {
        var plain = "state"u8.ToArray();
        var first = _protector.Protect(plain);
        Assert.NotEqual(first, _protector.Protect(plain));
        Assert.Equal(plain, _protector.Unprotect(first));
    }

    [Fact]
    public void Tampered_truncated_or_foreign_state_is_refused()
    {
        var sealedBytes = _protector.Protect("state"u8.ToArray());
        var other = new AesGcmStateProtector(() => RandomNumberGenerator.GetBytes(32));
        Assert.Equal("StorageUnavailable", Assert.Throws<SentomaruException>(() => other.Unprotect(sealedBytes)).Code);
        Assert.Equal("StorageUnavailable", Assert.Throws<SentomaruException>(() => _protector.Unprotect(sealedBytes[..10])).Code);
        sealedBytes[^1] ^= 1;
        Assert.Equal("StorageUnavailable", Assert.Throws<SentomaruException>(() => _protector.Unprotect(sealedBytes)).Code);
    }
}

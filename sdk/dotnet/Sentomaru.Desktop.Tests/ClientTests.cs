using System.Security.Cryptography;
using System.Text.Json;
using Sentomaru.Hybrid;
using Xunit;

namespace Sentomaru.Desktop.Tests;

public sealed class ClientTests : IDisposable
{
    private readonly Rig _rig = new();
    public void Dispose() => _rig.Dispose();

    private static string Code(Exception e) => Assert.IsType<SentomaruException>(e).Code;

    [Fact]
    public async Task Enrollment_declares_windows_none_and_the_state_survives_a_restart()
    {
        var client = _rig.Client();
        Assert.Equal("NotEnrolled", await client.StateAsync());
        var grant = await client.EnrollAsync(_rig.Challenge());
        using var body = JsonDocument.Parse(_rig.Server.Requests.Single().Body);
        Assert.Equal("windows-none", body.RootElement.GetProperty("attestationFormat").GetString());
        Assert.False(body.RootElement.TryGetProperty("attestationChain", out _));
        Assert.Equal("unsupported", body.RootElement.GetProperty("sdkModes").GetProperty("playIntegrity").GetString());
        Assert.Equal(("unknown", "notEvaluated"), (grant.HardwareStatus, grant.AttestationStatus));
        Assert.Equal("Enrolled", await _rig.Client().StateAsync());
        Assert.Equal(KeyProtection.Software, await client.KeyProtectionAsync());
    }

    [Fact]
    public async Task A_lost_answer_is_retried_with_the_same_bytes_and_the_same_key()
    {
        var client = _rig.Client();
        var challenge = _rig.Challenge();
        _rig.Server.Script.Enqueue(_ => throw new HttpRequestException("down"));
        Assert.Equal("NetworkUnavailable", Code(await Assert.ThrowsAsync<SentomaruException>(() => client.EnrollAsync(challenge))));
        Assert.Equal("EnrollmentRequired", await client.StateAsync());
        await client.EnrollAsync(challenge);
        Assert.Equal(_rig.Server.Requests[0].Body, _rig.Server.Requests[1].Body);
        Assert.Single(_rig.Keys.All);
    }

    [Fact]
    public async Task Requiring_hardware_without_a_TPM_never_falls_back_to_software_and_sends_nothing()
    {
        var error = await Assert.ThrowsAsync<SentomaruException>(() => _rig.Client().EnrollAsync(_rig.Challenge(), requiresHardware: true));
        Assert.Equal("KeyUnavailable", error.Code);
        Assert.Empty(_rig.Keys.All);
        Assert.Empty(_rig.Server.Requests);
    }

    [Fact]
    public async Task Rotation_proves_the_current_key_and_keeps_it_only_for_the_grace_period()
    {
        var client = _rig.Client();
        await client.EnrollAsync(_rig.Challenge());
        var (oldAlias, oldKey) = (_rig.Keys.All.Keys.Single(), _rig.Keys.All.Values.Single());
        var challenge = _rig.Challenge();
        await client.RotateAsync(challenge);
        using var body = JsonDocument.Parse(_rig.Server.Requests[1].Body);
        var predecessor = body.RootElement.GetProperty("predecessor");
        var newKey = Convert.FromBase64String(body.RootElement.GetProperty("publicKey").GetString()!);
        var message = string.Join('\n', "sentomaru-reenroll-v1", "org-a", "app-a", "hml", FakeServer.Installation, challenge.Id,
            Convert.ToHexString(SHA256.HashData(newKey)).ToLowerInvariant());
        Assert.True(oldKey.VerifyData(System.Text.Encoding.UTF8.GetBytes(message), Convert.FromBase64String(predecessor.GetProperty("signature").GetString()!), HashAlgorithmName.SHA256));
        Assert.True(_rig.Keys.Exists(oldAlias));
        _rig.Clock.Now += TimeSpan.FromDays(7);
        await client.StateAsync();
        Assert.False(_rig.Keys.Exists(oldAlias));
    }

    [Fact]
    public async Task A_refused_predecessor_drops_the_pending_rotation_of_a_resend()
    {
        var client = _rig.Client();
        await client.EnrollAsync(_rig.Challenge());
        _rig.Server.Script.Enqueue(_ => throw new IOException("lost"));
        await Assert.ThrowsAsync<SentomaruException>(() => client.RotateAsync(_rig.Challenge()));
        _rig.Server.Script.Enqueue(_ => new HttpAnswer(401, """{"code":"predecessor-invalid"}"""));
        Assert.Equal("ReenrollmentRefused", Code(await Assert.ThrowsAsync<SentomaruException>(() => client.RotateAsync(_rig.Challenge()))));
        Assert.Single(_rig.Keys.All);
        Assert.Equal("Enrolled", await client.StateAsync());
    }

    [Fact]
    public async Task Renewal_replaces_the_session_and_a_suspension_backs_off_while_keeping_the_grant()
    {
        var client = _rig.Client();
        var grant = await client.EnrollAsync(_rig.Challenge());
        _rig.Server.Script.Enqueue(_ => new HttpAnswer(403, """{"code":"installation-suspended"}"""));
        Assert.Equal("ServerRejected:SUSPENDED", Code(await Assert.ThrowsAsync<SentomaruException>(() => client.RenewAsync())));
        Assert.Equal("RenewalBackoff", Code(await Assert.ThrowsAsync<SentomaruException>(() => client.RenewAsync())));
        Assert.Equal(grant.SessionId, await client.SessionIdAsync());
        _rig.Clock.Now += TimeSpan.FromSeconds(5);
        var session = Guid.NewGuid().ToString();
        _rig.Server.Script.Enqueue(_ => new HttpAnswer(200, JsonSerializer.Serialize(new { installationId = grant.InstallationId, keyId = grant.KeyId, sessionId = session, ttlSeconds = 600 })));
        Assert.Equal(session, await client.RenewAsync());
        Assert.Equal("session_renew", _rig.Server.Requests[^1].Headers.Single(h => h.Key == "x-sentomaru-operation").Value);
    }

    [Fact]
    public async Task Session_unavailable_drops_the_grant_and_another_expected_session_renews_nothing()
    {
        var client = _rig.Client();
        await client.EnrollAsync(_rig.Challenge());
        Assert.Equal("Cancelled", Code(await Assert.ThrowsAsync<SentomaruException>(() => client.RenewAsync(Guid.NewGuid().ToString()))));
        Assert.Single(_rig.Server.Requests);
        _rig.Server.Script.Enqueue(_ => new HttpAnswer(403, """{"code":"session-unavailable"}"""));
        Assert.Equal("EnrollmentRequired", Code(await Assert.ThrowsAsync<SentomaruException>(() => client.RenewAsync())));
        Assert.Equal("EnrollmentRequired", await client.StateAsync());
    }

    [Fact]
    public async Task A_deleted_key_is_KeyInvalidated_and_reset_deletes_every_key_even_with_unreadable_state()
    {
        var client = _rig.Client();
        await client.EnrollAsync(_rig.Challenge());
        await client.RotateAsync(_rig.Challenge());
        File.WriteAllBytes(Path.Combine(_rig.Directory, _rig.Config.Identity + ".state"), [1, 2, 3]);
        Assert.Equal("StorageUnavailable", Code(await Assert.ThrowsAsync<SentomaruException>(() => client.StateAsync())));
        await client.ResetAsync();
        Assert.Empty(_rig.Keys.All);
        await client.EnrollAsync(_rig.Challenge());
        _rig.Keys.All.Clear();
        Assert.Equal("KeyInvalidated", await client.StateAsync());
    }

    [Fact]
    public async Task Through_the_shared_facade_the_bridge_contract_holds()
    {
        var native = new WindowsNativeSentomaru(config => new DesktopClient(config, _rig.Keys, new InstallationStore(_rig.Directory, config.Identity, new XorProtector()), _rig.Server, _rig.Clock));
        var sdk = new SentomaruSdk(native);
        Assert.Equal("NotInitialized", Code(await Assert.ThrowsAsync<SentomaruException>(() => sdk.StateAsync())));
        await sdk.InitializeAsync("org-a", "app-a", "hml", "https://consumer.example/enroll", ["consumer.example"]);
        Assert.Equal("ConfigurationError", Code(await Assert.ThrowsAsync<SentomaruException>(
            () => sdk.InitializeAsync("org-a", "app-a", "hml", "https://consumer.example/enroll", ["consumer.example", "evil.example"]))));
        var grant = await sdk.EnrollAsync(_rig.Challenge(), strongBox: true);
        Assert.Equal("unknown", grant["hardwareStatus"]);
        var headers = await sdk.SignAsync("POST", "https://consumer.example/pay", "pay", "{}"u8.ToArray());
        Assert.StartsWith("sig1=:", (string)headers["signature"]!);
        Assert.Null(await sdk.ReenrollmentReasonAsync());
        Assert.Equal("Unsupported", Code(await Assert.ThrowsAsync<SentomaruException>(() => sdk.CollectSignalsAsync())));
        Assert.Equal("Unsupported", Code(await Assert.ThrowsAsync<SentomaruException>(() => sdk.ReattestAsync())));
        await sdk.ResetAsync();
        Assert.Equal("NotEnrolled", await sdk.StateAsync());
    }

    [Theory]
    [InlineData("http://consumer.example/enroll")]
    [InlineData("https://other.example/enroll")]
    public void A_route_outside_https_or_the_allowlist_is_refused(string url) =>
        Assert.Throws<SentomaruException>(() => new DesktopConfig("org-a", "app-a", "hml", ["consumer.example"], url));
}

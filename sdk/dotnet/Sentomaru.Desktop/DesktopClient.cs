using System.Security.Cryptography;
using System.Text;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop;

/// <summary>Immutable configuration: the consumer's public routes only, never the private integrity API.</summary>
public sealed class DesktopConfig
{
    public DesktopConfig(string organization, string app, string environment, IReadOnlyCollection<string> allowedHosts, string enrollmentUrl,
        string? renewalUrl = null, TimeSpan? rotationGracePeriod = null, bool declaredEnforce = false, bool declaredInstallationResponse = false)
    {
        if (!new[] { organization, app, environment }.All(MessageRules.Slug().IsMatch)) throw new SentomaruException("ConfigurationError", "scope");
        if (allowedHosts.Count == 0 || allowedHosts.Any(h => h.Length == 0 || h.Any(c => !(char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '.' or '-'))))
            throw new SentomaruException("ConfigurationError", "allowedHosts");
        var grace = rotationGracePeriod ?? TimeSpan.FromDays(7);
        if (grace <= TimeSpan.Zero) throw new SentomaruException("ConfigurationError", "rotationGracePeriod");
        (Organization, App, Environment, EnrollmentUrl, RenewalUrl, RotationGracePeriod) = (organization, app, environment, enrollmentUrl, renewalUrl, grace);
        (DeclaredEnforce, DeclaredInstallationResponse) = (declaredEnforce, declaredInstallationResponse);
        AllowedHosts = allowedHosts.ToHashSet(StringComparer.Ordinal);
        CheckHost(enrollmentUrl);
        if (renewalUrl is not null) CheckHost(renewalUrl);
        Identity = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{organization}\n{app}\n{environment}\n{enrollmentUrl}"))).ToLowerInvariant();
    }

    public string Organization { get; }
    public string App { get; }
    public string Environment { get; }
    public IReadOnlySet<string> AllowedHosts { get; }
    public string EnrollmentUrl { get; }
    public string? RenewalUrl { get; }
    public TimeSpan RotationGracePeriod { get; }
    public bool DeclaredEnforce { get; }
    public bool DeclaredInstallationResponse { get; }
    public string Identity { get; }

    private void CheckHost(string url)
    {
        MessageRules.TargetUri(url);
        var rest = url["https://".Length..];
        var authority = rest[..rest.IndexOf('/')];
        if (!AllowedHosts.Contains(authority.Split(':')[0])) throw new SentomaruException("HostNotAllowed");
    }

    internal Dictionary<string, string> Headers(string session, string operation) => new()
    {
        ["content-type"] = "application/json", ["x-sentomaru-profile"] = P0Profile.Tag, ["x-sentomaru-org"] = Organization,
        ["x-sentomaru-app"] = App, ["x-sentomaru-environment"] = Environment, ["x-sentomaru-session"] = session, ["x-sentomaru-operation"] = operation,
    };
}

/// <summary>The lifecycle of one installation (NotEnrolled, EnrollmentRequired, Enrolled, KeyInvalidated), the same rules as the
/// Android SDK's SentomaruClient, without attestation: enrollment declares the format of its keys. One operation at a time.</summary>
public sealed class DesktopClient
{
    private const string SdkVersion = "1.0.0-rc.2";
    private static readonly TimeSpan RenewalMargin = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan[] SuspendedBackoff = [TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(60)];

    private readonly DesktopConfig _config;
    private readonly IInstallationKeys _keys;
    private readonly InstallationStore _store;
    private readonly ISignedTransport _transport;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DateTimeOffset _renewalBlockedUntil;
    private int _suspendedFailures;

    public DesktopClient(DesktopConfig config, IInstallationKeys keys, InstallationStore store, ISignedTransport transport, TimeProvider? clock = null)
        => (_config, _keys, _store, _transport, _clock) = (config, keys, store, transport, clock ?? TimeProvider.System);

    private string AliasPrefix => $"sentomaru.v1.{_config.Identity}.";
    private DateTimeOffset Now => _clock.GetUtcNow();

    public Task<string> StateAsync(CancellationToken ct = default) => Locked(() => Task.FromResult(State(Record())), ct);
    public Task<string?> SessionIdAsync(CancellationToken ct = default) => Locked(() => Task.FromResult(Record()?.Grant?.SessionId), ct);

    /// <summary>Where the current key is (local information, not proof); null when not enrolled.</summary>
    public Task<KeyProtection?> KeyProtectionAsync(CancellationToken ct = default) => Locked(() =>
    {
        var record = Record();
        return Task.FromResult(record is not null && _keys.Exists(record.Alias) ? _keys.Protection(record.Alias) : (KeyProtection?)null);
    }, ct);

    private string State(InstallationRecord? record)
    {
        if (record is null) return "NotEnrolled";
        if (record.Body is not null && !_keys.Exists(record.Alias)) return "KeyInvalidated";
        return record.Grant is null ? "EnrollmentRequired" : "Enrolled";
    }

    public Task<GrantState> EnrollAsync(EnrollmentChallenge challenge, bool requiresHardware = false, CancellationToken ct = default) => Locked(async () =>
    {
        var wanted = Challenge(challenge);
        var record = Record();
        if (State(record) == "KeyInvalidated") throw new SentomaruException("KeyInvalidated");
        if (record is not null)
        {
            if (record.Challenge != wanted || record.RequiresHardware != requiresHardware) throw new SentomaruException("EnrollmentRequired");
            if (record.Grant is not null) return record.Grant;
        }
        RequireLive(wanted);
        if (record is null)
        {
            record = new InstallationRecord(_config.Identity, AliasPrefix + "v1." + Guid.NewGuid(), wanted, requiresHardware, 1, null, null, [], null);
            _store.Write(record);   // ownership is on disk before the key exists
        }
        if (record.Body is null)
        {
            if (!_keys.Exists(record.Alias)) Generate(record.Alias, requiresHardware);
            record = record with { Body = Body(wanted.Token, _keys.PublicKey(record.Alias), requiresHardware, "") };
            _store.Write(record);   // the exact bytes are durable before the first send, so a retry is idempotent
        }
        var grant = await SendEnrollment(record.Alias, wanted, record.Body!, ct).ConfigureAwait(false);
        _store.Write(record with { Grant = grant });
        return grant;
    }, ct);

    public Task<GrantState> RotateAsync(EnrollmentChallenge challenge, bool requiresHardware = false, CancellationToken ct = default) => Locked(async () =>
    {
        var wanted = Challenge(challenge);
        var record = RequireEnrolled();
        RequireLive(wanted);
        var pending = record.Pending;
        if (pending is not null && (pending.Challenge != wanted || pending.RequiresHardware != requiresHardware))
        {
            if (pending.Sent)
            {
                // The server may have committed it and the answer was lost: resend it before giving it up.
                try { return await SendRotation(record, pending, ct).ConfigureAwait(false); }
                catch (SentomaruException e) when (e.Code is "ServerRejected:EXPIRED" or "ServerRejected:REVOKED" or "ServerRejected:CONFLICT") { }
                catch (SentomaruException e) when (e.Code == "ReenrollmentRefused")
                {
                    _keys.Delete(pending.Alias);
                    _store.Write(record with { Pending = null });
                    throw;
                }
            }
            _keys.Delete(pending.Alias);
            record = record with { Pending = null };
            _store.Write(record);
            pending = null;
        }
        if (pending is null)
        {
            var alias = AliasPrefix + $"v{record.Generation + 1}." + Guid.NewGuid();
            Generate(alias, requiresHardware);
            try
            {
                var publicKey = _keys.PublicKey(alias);
                var previous = record.Grant!.InstallationId;
                // contracts/api/reenrollment-v1.md: signed by the CURRENT key, bound to this challenge and the new key.
                var message = string.Join('\n', "sentomaru-reenroll-v1", _config.Organization, _config.App, _config.Environment, previous,
                    wanted.Id, Convert.ToHexString(SHA256.HashData(publicKey)).ToLowerInvariant());
                var proof = _keys.Sign(record.Alias, Encoding.UTF8.GetBytes(message));
                if (proof.Length != 64) throw new SentomaruException("KeyUnavailable");
                var member = $",\"predecessor\":{{\"installationId\":\"{previous}\",\"signature\":\"{Convert.ToBase64String(proof)}\"}}";
                pending = new PendingRotationState(alias, wanted, requiresHardware, Body(wanted.Token, publicKey, requiresHardware, member), false);
            }
            catch
            {
                _keys.Delete(alias);
                throw;
            }
        }
        return await SendRotation(record, pending, ct).ConfigureAwait(false);
    }, ct);

    private async Task<GrantState> SendRotation(InstallationRecord record, PendingRotationState pending, CancellationToken ct)
    {
        pending = pending with { Sent = true };
        _store.Write(record with { Pending = pending });   // marked before the send: the answer can be lost after the commit
        var grant = await SendEnrollment(pending.Alias, pending.Challenge, pending.Body, ct).ConfigureAwait(false);
        var retired = record.RetiredKeys.Append(new RetiredKeyState(record.Alias, Now + _config.RotationGracePeriod)).ToList();
        _store.Write(new InstallationRecord(_config.Identity, pending.Alias, pending.Challenge, pending.RequiresHardware, record.Generation + 1,
            pending.Body, grant, retired, null));
        ClearBackoff();
        return grant;
    }

    private async Task<GrantState> SendEnrollment(string alias, ChallengeState challenge, byte[] body, CancellationToken ct)
    {
        var signed = Sign("POST", _config.EnrollmentUrl, _config.Headers(challenge.Id, "enroll"), body, alias, challenge.Id);
        var grant = Answers.Enrollment(await Send(signed, ct).ConfigureAwait(false));
        if (grant.KeyId != challenge.Id) throw MessageRules.Invalid("PARAMS");
        return grant with { IssuedAt = Now };
    }

    /// <summary>Renews the grant when it is close to its end; never throws for a refusal (the request still goes out with the
    /// current grant and the server decides).</summary>
    public Task RenewIfDueAsync(CancellationToken ct = default) => Locked(async () =>
    {
        var record = Record();
        if (_config.RenewalUrl is null || State(record) != "Enrolled" || Now < _renewalBlockedUntil || !Due(record!.Grant!)) return true;
        try { await Renew(null, ct).ConfigureAwait(false); }
        catch (SentomaruException e) when (e.Code != "Cancelled") { }
        return true;
    }, ct);

    public Task<string> RenewAsync(string? expectedSessionId = null, CancellationToken ct = default) => Locked(async () =>
    {
        if (_config.RenewalUrl is not null && State(Record()) == "Enrolled" && Now < _renewalBlockedUntil) throw new SentomaruException("RenewalBackoff");
        return (await Renew(expectedSessionId, ct).ConfigureAwait(false)).SessionId;
    }, ct);

    /// <summary>Due when the grant's age reaches its lifetime minus the margin (120 s or a fifth, the smaller). Unknown age is due.</summary>
    private bool Due(GrantState grant)
    {
        if (grant.IssuedAt is not { } issued) return true;
        var ttl = TimeSpan.FromSeconds(grant.TtlSeconds ?? 600);
        return Now >= issued + ttl - (ttl / 5 < RenewalMargin ? ttl / 5 : RenewalMargin);
    }

    private async Task<GrantState> Renew(string? expectedSessionId, CancellationToken ct)
    {
        var url = _config.RenewalUrl ?? throw MessageRules.Invalid("PARAMS");
        var record = RequireEnrolled();
        var grant = record.Grant!;
        if (expectedSessionId is not null && grant.SessionId != expectedSessionId) throw new SentomaruException("Cancelled");
        var signed = Sign("POST", url, _config.Headers(grant.SessionId, "session_renew"), "{}"u8.ToArray(), record.Alias, grant.KeyId);
        var sentAt = Now;
        try
        {
            var renewed = Answers.Renewal(await Send(signed, ct).ConfigureAwait(false));
            if (renewed.KeyId != grant.KeyId || renewed.InstallationId != grant.InstallationId || !MessageRules.IsUuid(renewed.SessionId))
                throw MessageRules.Invalid("PARAMS");
            var next = grant with { SessionId = renewed.SessionId, IssuedAt = sentAt, TtlSeconds = renewed.TtlSeconds };
            _store.Write(record with { Grant = next });
            ClearBackoff();
            return next;
        }
        catch (SentomaruException e) when (e.Code == "EnrollmentRequired")
        {
            ClearBackoff();
            _store.Write(record with { Grant = null });
            throw;
        }
        catch (SentomaruException e) when (e.Code != "Cancelled")
        {
            var suspended = e.Code == "ServerRejected:SUSPENDED";
            _renewalBlockedUntil = sentAt + (suspended ? SuspendedBackoff[Math.Min(_suspendedFailures, 2)] : SuspendedBackoff[2]);
            _suspendedFailures = suspended ? _suspendedFailures + 1 : 0;
            throw;
        }
    }

    public Task<SignedRequest> SignAsync(string method, string targetUri, string operation, byte[] body,
        IReadOnlyDictionary<string, string>? optional = null, CancellationToken ct = default) => Locked(() =>
    {
        if (optional is not null && !optional.Keys.All(P0Profile.OptionalHeaders.Contains)) throw MessageRules.Invalid("HEADER_NAME");
        var record = RequireEnrolled();
        var headers = _config.Headers(record.Grant!.SessionId, operation);
        foreach (var (name, value) in optional ?? new Dictionary<string, string>()) headers[name] = value;
        return Task.FromResult(Sign(method, targetUri, headers, body, record.Alias, record.Grant.KeyId));
    }, ct);

    /// <summary>Local only: deletes every key this scope ever created and the state. Server revocation is the consumer's job.</summary>
    public Task ResetAsync(CancellationToken ct = default) => Locked(() =>
    {
        foreach (var alias in _store.Aliases()) _keys.Delete(alias);
        _store.SetAliases([]);
        _store.Write(null);
        ClearBackoff();
        return Task.FromResult(true);
    }, ct);

    private void ClearBackoff() => (_renewalBlockedUntil, _suspendedFailures) = (default, 0);

    private void Generate(string alias, bool requiresHardware)
    {
        _store.SetAliases(_store.Aliases().Append(alias));
        _keys.Generate(alias, requiresHardware);
    }

    private SignedRequest Sign(string method, string url, IReadOnlyDictionary<string, string> headers, byte[] body, string alias, string keyId)
    {
        var created = Now.ToUnixTimeSeconds();
        return P0Profile.Sign(method, url, headers, body, created, created + 60, Guid.NewGuid().ToString(), keyId, data => _keys.Sign(alias, data));
    }

    private async Task<HttpAnswer> Send(SignedRequest signed, CancellationToken ct)
    {
        try { return await _transport.SendAsync(signed, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw new SentomaruException("Cancelled"); }
        catch (Exception e) when (e is HttpRequestException or IOException or OperationCanceledException)
        {
            throw new SentomaruException("NetworkUnavailable", inner: e);
        }
    }

    /// <summary>The body is JSON of values already validated (base64, booleans, fixed tokens): nothing to escape.</summary>
    private byte[] Body(string token, byte[] publicKey, bool requiresHardware, string predecessor) => Encoding.UTF8.GetBytes(
        $"{{\"challenge\":\"{token}\",\"requiresHardware\":{(requiresHardware ? "true" : "false")},\"attestationFormat\":\"{_keys.AttestationFormat}\"," +
        $"\"publicKey\":\"{Convert.ToBase64String(publicKey)}\"{predecessor}," +
        $"\"sdkModes\":{{\"enforce\":{(_config.DeclaredEnforce ? "true" : "false")},\"installationResponse\":{(_config.DeclaredInstallationResponse ? "true" : "false")}," +
        $"\"playIntegrity\":\"unsupported\",\"sdk\":\"sentomaru_desktop\",\"sdkVersion\":\"{SdkVersion}\"}}}}");

    private static ChallengeState Challenge(EnrollmentChallenge challenge)
    {
        var token = new byte[33];
        if (!MessageRules.IsUuid(challenge.Id) || !Convert.TryFromBase64String(challenge.Token, token, out var length) || length != 32
            || Convert.ToBase64String(token, 0, 32) != challenge.Token)
            throw MessageRules.Invalid("PARAMS");
        return new ChallengeState(challenge.Id, challenge.Token, challenge.ExpiresAtEpochMs);
    }

    private void RequireLive(ChallengeState challenge)
    {
        if (Now.ToUnixTimeMilliseconds() >= challenge.ExpiresAtEpochMs) throw new SentomaruException("ChallengeExpired");
    }

    private InstallationRecord RequireEnrolled()
    {
        var record = Record();
        return State(record) switch { "Enrolled" => record!, var other => throw new SentomaruException(other == "NotEnrolled" ? "NotEnrolled" : other) };
    }

    private InstallationRecord? Record()
    {
        var record = _store.Read();
        if (record is null) return null;
        if (record.Identity != _config.Identity || !record.Alias.StartsWith(AliasPrefix, StringComparison.Ordinal))
            throw new SentomaruException("KeyInvalidated");
        var expired = record.RetiredKeys.Where(k => Now >= k.ExpiresAt).ToList();
        if (expired.Count == 0) return record;
        foreach (var key in expired) _keys.Delete(key.Alias);
        record = record with { RetiredKeys = record.RetiredKeys.Except(expired).ToList() };
        _store.Write(record);
        return record;
    }

    private async Task<T> Locked<T>(Func<Task<T>> action, CancellationToken ct)
    {
        try { await _gate.WaitAsync(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { throw new SentomaruException("Cancelled"); }
        try { return await action().ConfigureAwait(false); }
        finally { _gate.Release(); }
    }
}

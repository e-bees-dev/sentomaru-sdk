using System.Runtime.Versioning;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop;

/// <summary>What the host app chooses. The routes and the scope come through <c>initialize</c>, as in every layer.</summary>
public sealed class DesktopOptions
{
    public KeyStorage KeyStorage { get; set; } = KeyStorage.TpmPreferred;
    public string? StateDirectory { get; set; }
    public bool DeclaredEnforce { get; set; }
    public bool DeclaredInstallationResponse { get; set; }

    /// <summary>Per Windows user, not roaming: the key does not follow the profile to another machine.</summary>
    public static string DefaultStateDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Sentomaru");
}

/// <summary>The Windows desktop SDK (DS2): TPM through CNG, state under DPAPI.</summary>
public sealed class WindowsNativeSentomaru : DesktopNativeSentomaru
{
    [SupportedOSPlatform("windows")]
    public WindowsNativeSentomaru(DesktopOptions? options = null) : base(Build(options ?? new DesktopOptions()), options) { }

    /// <summary>Other keys, store or transport (tests, a host with its own HTTP stack).</summary>
    public WindowsNativeSentomaru(Func<DesktopConfig, DesktopClient> build, DesktopOptions? options = null) : base(build, options) { }

    [SupportedOSPlatform("windows")]
    private static Func<DesktopConfig, DesktopClient> Build(DesktopOptions chosen)
    {
        var transport = new HttpSignedTransport();
        return config => new DesktopClient(config, new CngInstallationKeys(chosen.KeyStorage),
            new InstallationStore(chosen.StateDirectory ?? DesktopOptions.DefaultStateDirectory, config.Identity, new DpapiStateProtector()), transport);
    }
}

/// <summary>The macOS desktop SDK (DS3): Secure Enclave and keychain; needs a signed app with keychain entitlements.</summary>
[SupportedOSPlatform("macos")]
public sealed class MacNativeSentomaru(DesktopOptions? options = null) : DesktopNativeSentomaru(Build(options ?? new DesktopOptions()), options)
{
    private static Func<DesktopConfig, DesktopClient> Build(DesktopOptions chosen)
    {
        var transport = new HttpSignedTransport();
        return config => new DesktopClient(config, new MacInstallationKeys(chosen.KeyStorage),
            new InstallationStore(chosen.StateDirectory ?? DesktopOptions.DefaultStateDirectory, config.Identity,
                new AesGcmStateProtector(MacKeychainSecret.GetOrCreate)), transport);
    }
}

/// <summary>
/// <see cref="INativeSentomaru"/> in process, on <see cref="DesktopClient"/>. Use it as <c>new SentomaruSdk(native)</c>.
/// What has no desktop equivalent yet answers <c>Unsupported</c> (reattestation, sealed values, screen marks, malware list) and so
/// do signals: an empty list would read as "nothing found".
/// </summary>
public class DesktopNativeSentomaru : INativeSentomaru
{
    private readonly Func<DesktopConfig, DesktopClient> _build;
    private readonly DesktopOptions _options;
    private readonly object _initialize = new();
    private InitializeSecurityLock? _lock;
    private DesktopClient? _client;

    protected DesktopNativeSentomaru(Func<DesktopConfig, DesktopClient> build, DesktopOptions? options)
        => (_build, _options) = (build, options ?? new DesktopOptions());

    /// <summary>Where the current key is. Local information, never proof; null before <c>initialize</c> or enrollment.</summary>
    public Task<KeyProtection?> KeyProtectionAsync(CancellationToken ct = default) =>
        _client?.KeyProtectionAsync(ct) ?? Task.FromResult<KeyProtection?>(null);

    public async Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default)
    {
        if (method == "initialize") { Initialize(args); return null; }
        var client = _client;
        if (client is null)
        {
            return method == "reset" ? null : throw new SentomaruException("NotInitialized");
        }
        switch (method)
        {
            case "state": return await client.StateAsync(cancellationToken).ConfigureAwait(false);
            case "reenrollmentReason": return null;
            case "sessionId": return await client.SessionIdAsync(cancellationToken).ConfigureAwait(false);
            case "reset": await client.ResetAsync(cancellationToken).ConfigureAwait(false); return null;
            case "enroll":
            case "rotate":
                // strongBox has no meaning on Windows and is ignored, as on iOS.
                var challenge = Challenge(args);
                var hardware = Get(args, "requiresHardware") as bool? ?? false;
                var grant = method == "enroll"
                    ? await client.EnrollAsync(challenge, hardware, cancellationToken).ConfigureAwait(false)
                    : await client.RotateAsync(challenge, hardware, cancellationToken).ConfigureAwait(false);
                return new Dictionary<string, object?>
                {
                    ["installationId"] = grant.InstallationId, ["keyId"] = grant.KeyId, ["sessionId"] = grant.SessionId,
                    ["hardwareStatus"] = grant.HardwareStatus, ["attestationStatus"] = grant.AttestationStatus,
                };
            case "sign":
                await client.RenewIfDueAsync(cancellationToken).ConfigureAwait(false);
                var signed = await client.SignAsync(Text(args, "method", "METHOD"), Text(args, "targetUri", "TARGET_URI"),
                    Text(args, "operation", "HEADER_VALUE"), Get(args, "body") as byte[] ?? [],
                    Get(args, "optional") as IReadOnlyDictionary<string, string>, cancellationToken).ConfigureAwait(false);
                return signed.Headers.ToDictionary(h => h.Key, h => (object?)h.Value);
            case "renewSession": return await client.RenewAsync(Get(args, "expectedSessionId") as string, cancellationToken).ConfigureAwait(false);
            default: throw new SentomaruException("Unsupported", method);
        }
    }

    private void Initialize(IReadOnlyDictionary<string, object?> args)
    {
        lock (_initialize)
        {
            if (_lock is null) InitializeSecurityLock.Validate(args);
            else _lock.CheckSubsequentCall(args);
            var grace = Get(args, "rotationGracePeriodDays") as int?;
            var config = new DesktopConfig(Text(args, "organization", "PARAMS"), Text(args, "app", "PARAMS"), Text(args, "environment", "PARAMS"),
                (IReadOnlyList<string>)args["allowedHosts"]!, (string)args["enrollmentUrl"]!, Get(args, "renewalUrl") as string,
                grace is null ? null : TimeSpan.FromDays(grace.Value), _options.DeclaredEnforce, _options.DeclaredInstallationResponse);
            // The same scope again keeps the client (and its renewal backoff).
            if (_client is null || _identity != config.Identity) (_client, _identity) = (_build(config), config.Identity);
            _lock ??= InitializeSecurityLock.FromFirstCall(args);
        }
    }

    private string? _identity;

    private static object? Get(IReadOnlyDictionary<string, object?> args, string name) => args.TryGetValue(name, out var v) ? v : null;

    private static string Text(IReadOnlyDictionary<string, object?> args, string name, string reason) =>
        Get(args, name) as string ?? throw new SentomaruException("InvalidRequest:" + reason);

    private static EnrollmentChallenge Challenge(IReadOnlyDictionary<string, object?> args) =>
        Get(args, "challenge") is IReadOnlyDictionary<string, object?> map && map.TryGetValue("id", out var id) && id is string i
            && map.TryGetValue("token", out var token) && token is string t && map.TryGetValue("expiresAtEpochMs", out var at) && at is long expires
            ? new EnrollmentChallenge(i, t, expires, map.TryGetValue("attestationChallengeB64", out var a) && a is string s ? s : "")
            : throw new SentomaruException("InvalidRequest:PARAMS");
}

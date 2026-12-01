using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sentomaru.AspNetCore;

namespace RaspLabHost;

/// <summary>
/// Lab only (biometria roteiro of the showcase): the four routes of the transaction key (D-25, `transaction-keys-v1`), forwarded as
/// the app signed them. The paths are the defaults of the Flutter plugin's `SentomaruTransactionKeys`. They live here, not in the
/// third-party sample, so the sample the integration guide quotes does not change. The lab login trusts the network, so no
/// caller check is made (the installation key authorizes each step).
/// </summary>
[ApiController]
[Route("api/v1/integridade/transaction-keys")]
public sealed class LabTransactionKeysController(ISentomaruClient sentomaru, IOptions<SentomaruClientOptions> options,
    ILogger<LabTransactionKeysController> logger) : SentomaruEnrollmentControllerBase(sentomaru, options, logger)
{
    protected override Task<IActionResult?> AuthorizeCallerAsync(CallerContextDto caller, CancellationToken cancellationToken) =>
        Task.FromResult<IActionResult?>(null);

    [HttpPost("challenges")]
    public Task<IActionResult> Challenge(CancellationToken ct) => CreateTransactionKeyChallengeAsync(null, ct);

    [HttpPost("")]
    public Task<IActionResult> Enroll(CancellationToken ct) => EnrollTransactionKeyAsync(null, ct);

    [HttpPost("status")]
    public Task<IActionResult> Status(CancellationToken ct) => GetTransactionKeyStatusAsync(null, ct);

    [HttpPost("revocations")]
    public Task<IActionResult> Revoke(CancellationToken ct) => RevokeTransactionKeyAsync(null, ct);
}

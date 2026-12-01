using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sentomaru.AspNetCore;

namespace RaspLabHost;

/// <summary>
/// Lab only (E-06, the same contract the ExampleBackend and ExampleApp hosts follow): after the lab login the app asks the host to bind the IdP session
/// to the app's hardware grant. The host computes the hash from the claims of the lab login (<c>sub</c> and <c>sid</c>, see
/// <see cref="LabSession"/>); the token never reaches Sentomaru. Active only with <c>Lab__RequireBinding=true</c>, which is also what makes the
/// host refuse a purchase without a bound session (<see cref="LabBinding"/>) and what the heartbeat declares as <c>RequireBinding</c>.
/// </summary>
[ApiController]
[Route("api/v1/integridade/bind-session")]
public sealed class LabBindingController(ISentomaruClient sentomaru, IOptions<SentomaruClientOptions> options) : ControllerBase
{
    public sealed record Body(Guid InstallationId, Guid GrantSessionId);

    [HttpPost("")]
    public async Task<IActionResult> Bind([FromBody] Body body, CancellationToken ct)
    {
        if (!LabBinding.Required) return NotFound(new { code = "binding-off" });
        var auth = await HttpContext.AuthenticateAsync(LabSession.SchemeName);
        var hash = SentomaruTokenBinding.ForPrincipal(options.Value, auth.Principal);
        var sub = auth.Principal?.FindFirst("sub")?.Value;
        if (hash is null || sub is null) return Unauthorized(new { code = "binding-required" });
        var result = await sentomaru.BindSessionAsync(new SessionBindingRequestDto
        {
            InstallationId = body.InstallationId,
            GrantSessionId = body.GrantSessionId,
            SubjectRef = sub,
            ExternalTokenBindingHash = hash,
            IdpIssuerSlug = options.Value.TokenBindingIdpIssuer!,
        }, ct);
        return result.Succeeded ? StatusCode(201, new { status = "bound" }) : StatusCode(result.StatusCode is > 0 ? result.StatusCode : 502, new { code = result.ErrorCode ?? "bind-failed" });
    }
}

/// <summary>Lab only: whether the host enforces the session binding on the purchase routes.</summary>
public static class LabBinding
{
    public static bool Required => string.Equals(Environment.GetEnvironmentVariable("Lab__RequireBinding"), "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>The purchase routes: a request without a lab login session (no <c>sid</c>) is refused before any evaluation.</summary>
    public static bool IsProtected(HttpRequest request) =>
        request.Method == HttpMethods.Post && request.Path.StartsWithSegments("/pedidos");

    public static bool HasSession(ClaimsPrincipal? principal) =>
        principal?.Identity?.IsAuthenticated == true && !string.IsNullOrWhiteSpace(principal.FindFirst("sid")?.Value);
}

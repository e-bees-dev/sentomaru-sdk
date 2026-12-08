using System.Collections.Concurrent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.30.0 (#587): persisted or cached hardware session binding for a caller (<c>subject</c>, <c>tenant</c>, optional <c>sessionKey</c>).
/// Stores only non-PII technical identifiers (installation id, optional grant session id, optional external token binding hash) and expiry.
/// </summary>
public sealed record SentomaruSessionBindingRecord(
    string Subject,
    string Tenant,
    string? SessionKey,
    Guid InstallationId,
    Guid? GrantSessionId,
    string? ExternalTokenBindingHash,
    DateTimeOffset ExpiresAt);

/// <summary>
/// 4.30.0 (#587): pluggable store for mobile session-to-installation bindings used by <see cref="SentomaruRequireIntegrityAttribute"/>
/// and <see cref="SentomaruRequireIntegrityEndpointFilter"/>. Register a Redis/SQL implementation to share bindings across nodes,
/// or use the built-in <see cref="SentomaruMemorySessionBindingStore"/> for single-node hosts and tests.
/// </summary>
public interface ISentomaruSessionBindingStore
{
    Task<SentomaruSessionBindingRecord?> GetAsync(string subject, string tenant, string? sessionKey, CancellationToken cancellationToken = default);
    Task SetAsync(SentomaruSessionBindingRecord record, CancellationToken cancellationToken = default);
    Task RemoveAsync(string subject, string tenant, string? sessionKey, CancellationToken cancellationToken = default);
}

/// <summary>Thread-safe in-memory <see cref="ISentomaruSessionBindingStore"/> with automatic TTL expiration.</summary>
public sealed class SentomaruMemorySessionBindingStore(TimeProvider? clock = null) : ISentomaruSessionBindingStore
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly ConcurrentDictionary<string, SentomaruSessionBindingRecord> _entries = new(StringComparer.Ordinal);

    private static string Key(string subject, string tenant, string? sessionKey) =>
        $"{tenant}\u001f{subject}\u001f{sessionKey ?? ""}";

    public Task<SentomaruSessionBindingRecord?> GetAsync(string subject, string tenant, string? sessionKey, CancellationToken cancellationToken = default)
    {
        var key = Key(subject, tenant, sessionKey);
        if (_entries.TryGetValue(key, out var existing))
        {
            if (existing.ExpiresAt > _clock.GetUtcNow())
                return Task.FromResult<SentomaruSessionBindingRecord?>(existing);
            _entries.TryRemove(new KeyValuePair<string, SentomaruSessionBindingRecord>(key, existing));
        }
        return Task.FromResult<SentomaruSessionBindingRecord?>(null);
    }

    public Task SetAsync(SentomaruSessionBindingRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        _entries[Key(record.Subject, record.Tenant, record.SessionKey)] = record;
        return Task.CompletedTask;
    }

    public Task RemoveAsync(string subject, string tenant, string? sessionKey, CancellationToken cancellationToken = default)
    {
        _entries.TryRemove(Key(subject, tenant, sessionKey), out _);
        return Task.CompletedTask;
    }
}

/// <summary>
/// 4.30.0 (#587): declarative Mobile Gate attribute for MVC controllers/actions. Delegates cryptographic proof and policy
/// evaluation to <see cref="SentomaruEvaluationPipeline.DecideAsync"/>, and optionally enforces session-to-installation
/// binding via <see cref="ISentomaruSessionBindingStore"/> so a stolen bearer token cannot be replayed from a different device.
/// </summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = false, Inherited = true)]
public sealed class SentomaruRequireIntegrityAttribute : Attribute, IAsyncActionFilter
{
    public string Operation { get; }
    public DeviceAssuranceLevel AssuranceLevel { get; set; } = DeviceAssuranceLevel.ZeroTrust;
    public bool AllowOperationReplay { get; set; }
    public string? PublicBaseUrlOverride { get; set; }
    public string? OperationRules { get; set; }

    /// <summary>
    /// When true and <see cref="ISentomaruSessionBindingStore"/> is registered, verifies that the verified
    /// <see cref="SentomaruObservation.InstallationId"/> matches the caller's stored session binding (403 <c>session-binding-mismatch</c>).
    /// </summary>
    public bool RequireSessionBinding { get; set; }

    /// <summary>When <see cref="RequireSessionBinding"/> is true and no binding exists yet, records the verified installation automatically.</summary>
    public bool AutoBindOnFirstSuccess { get; set; } = true;

    /// <summary>TTL for auto-bound session records in seconds (default 86400 = 24h).</summary>
    public int BindingTtlSeconds { get; set; } = 86_400;

    public SentomaruRequireIntegrityAttribute(string operation)
    {
        Operation = operation ?? throw new ArgumentNullException(nameof(operation));
    }

    public SentomaruRequireIntegrityAttribute(string operation, DeviceAssuranceLevel assuranceLevel)
    {
        Operation = operation ?? throw new ArgumentNullException(nameof(operation));
        AssuranceLevel = assuranceLevel;
    }

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var httpContext = context.HttpContext;
        var logger = httpContext.RequestServices.GetService<ILogger<SentomaruRequireIntegrityAttribute>>();
        var (decision, bindingError) = await SentomaruRequireIntegrityCore.EvaluateAsync(
            httpContext,
            new SentomaruEvaluationOptions(Operation)
            {
                AssuranceLevel = AssuranceLevel,
                AllowOperationReplay = AllowOperationReplay,
                PublicBaseUrlOverride = PublicBaseUrlOverride,
                OperationRules = OperationRules,
            },
            RequireSessionBinding,
            AutoBindOnFirstSuccess,
            TimeSpan.FromSeconds(Math.Clamp(BindingTtlSeconds, 60, 30 * 86_400)),
            logger);

        if (decision.Kind == SentomaruDecisionKind.Refuse)
        {
            context.Result = new ObjectResult(decision.Error) { StatusCode = decision.StatusCode };
            return;
        }
        if (bindingError is not null)
        {
            context.Result = new ObjectResult(bindingError) { StatusCode = StatusCodes.Status403Forbidden };
            return;
        }

        var executed = await next();
        var failed = executed is not null && (
            (executed.Exception is not null && !executed.ExceptionHandled) ||
            executed.Result is Microsoft.AspNetCore.Mvc.Infrastructure.IStatusCodeActionResult { StatusCode: >= 500 });
        if (failed)
            await SentomaruRequireIntegrityCore.TryReleaseOperationAsync(httpContext, decision, Operation, logger);
    }
}

/// <summary>
/// 4.30.0 (#587): Minimal API <see cref="IEndpointFilter"/> equivalent of <see cref="SentomaruRequireIntegrityAttribute"/>.
/// Wire with <c>app.MapPost("/pix", ...).RequireSentomaruIntegrity("pix_transfer")</c>.
/// </summary>
public sealed class SentomaruRequireIntegrityEndpointFilter : IEndpointFilter
{
    private readonly string _operation;
    private readonly DeviceAssuranceLevel _assuranceLevel;
    private readonly bool _allowOperationReplay;
    private readonly string? _publicBaseUrlOverride;
    private readonly string? _operationRules;
    private readonly bool _requireSessionBinding;
    private readonly bool _autoBindOnFirstSuccess;
    private readonly TimeSpan _bindingTtl;

    public SentomaruRequireIntegrityEndpointFilter(
        string operation,
        DeviceAssuranceLevel assuranceLevel = DeviceAssuranceLevel.ZeroTrust,
        bool allowOperationReplay = false,
        string? publicBaseUrlOverride = null,
        string? operationRules = null,
        bool requireSessionBinding = false,
        bool autoBindOnFirstSuccess = true,
        TimeSpan? bindingTtl = null)
    {
        _operation = operation ?? throw new ArgumentNullException(nameof(operation));
        _assuranceLevel = assuranceLevel;
        _allowOperationReplay = allowOperationReplay;
        _publicBaseUrlOverride = publicBaseUrlOverride;
        _operationRules = operationRules;
        _requireSessionBinding = requireSessionBinding;
        _autoBindOnFirstSuccess = autoBindOnFirstSuccess;
        var ttl = bindingTtl ?? TimeSpan.FromHours(24);
        _bindingTtl = ttl < TimeSpan.FromMinutes(1) ? TimeSpan.FromMinutes(1) : ttl;
    }

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var httpContext = context.HttpContext;
        var logger = httpContext.RequestServices.GetService<ILogger<SentomaruRequireIntegrityEndpointFilter>>();
        var (decision, bindingError) = await SentomaruRequireIntegrityCore.EvaluateAsync(
            httpContext,
            new SentomaruEvaluationOptions(_operation)
            {
                AssuranceLevel = _assuranceLevel,
                AllowOperationReplay = _allowOperationReplay,
                PublicBaseUrlOverride = _publicBaseUrlOverride,
                OperationRules = _operationRules,
            },
            _requireSessionBinding,
            _autoBindOnFirstSuccess,
            _bindingTtl,
            logger);

        if (decision.Kind == SentomaruDecisionKind.Refuse)
            return Results.Json(decision.Error, statusCode: decision.StatusCode);
        if (bindingError is not null)
            return Results.Json(bindingError, statusCode: StatusCodes.Status403Forbidden);

        try
        {
            var result = await next(context);
            if (result is IStatusCodeHttpResult { StatusCode: >= 500 })
                await SentomaruRequireIntegrityCore.TryReleaseOperationAsync(httpContext, decision, _operation, logger);
            return result;
        }
        catch
        {
            await SentomaruRequireIntegrityCore.TryReleaseOperationAsync(httpContext, decision, _operation, logger);
            throw;
        }
    }
}

public static class SentomaruRequireIntegrityEndpointExtensions
{
    /// <summary>4.30.0 (#587): attaches <see cref="SentomaruRequireIntegrityEndpointFilter"/> to a Minimal API endpoint.</summary>
    public static RouteHandlerBuilder RequireSentomaruIntegrity(
        this RouteHandlerBuilder builder,
        string operation,
        DeviceAssuranceLevel assuranceLevel = DeviceAssuranceLevel.ZeroTrust,
        bool allowOperationReplay = false,
        bool requireSessionBinding = false,
        bool autoBindOnFirstSuccess = true,
        string? operationRules = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddEndpointFilter(new SentomaruRequireIntegrityEndpointFilter(
            operation,
            assuranceLevel,
            allowOperationReplay,
            operationRules: operationRules,
            requireSessionBinding: requireSessionBinding,
            autoBindOnFirstSuccess: autoBindOnFirstSuccess));
    }
}

internal static class SentomaruRequireIntegrityCore
{
    public const string SessionBindingMismatchCode = "session-binding-mismatch";

    public static async Task<(SentomaruDecision Decision, object? BindingError)> EvaluateAsync(
        HttpContext httpContext,
        SentomaruEvaluationOptions evalOptions,
        bool requireSessionBinding,
        bool autoBindOnFirstSuccess,
        TimeSpan bindingTtl,
        ILogger? logger)
    {
        var decision = await SentomaruEvaluationPipeline.DecideAsync(httpContext, evalOptions, logger);
        if (decision.Kind == SentomaruDecisionKind.Refuse)
            return (decision, null);

        if (!requireSessionBinding)
            return (decision, null);

        var store = httpContext.RequestServices.GetService<ISentomaruSessionBindingStore>();
        if (store is null)
            return (decision, null);

        var observation = SentomaruIntegrityAttribute.Observation(httpContext);
        var installationId = observation?.InstallationId ?? decision.Evaluation?.InstallationId;
        if (installationId is null || installationId == Guid.Empty)
            return (decision, null);

        var resolver = httpContext.RequestServices.GetService<ISentomaruContextResolver>() ?? new DefaultSentomaruContextResolver();
        var caller = resolver.ResolveContext(httpContext);
        if (string.IsNullOrWhiteSpace(caller.Subject) || string.IsNullOrWhiteSpace(caller.Tenant))
            return (decision, null);

        var sessionKey = httpContext.User.FindFirst("sid")?.Value ?? httpContext.User.FindFirst("jti")?.Value;
        var existing = await store.GetAsync(caller.Subject, caller.Tenant, sessionKey, httpContext.RequestAborted);
        if (existing is not null && existing.InstallationId != installationId.Value)
        {
            logger?.LogWarning("Sentomaru: session binding mismatch for operation {Operation}.", evalOptions.Operation);
            return (decision, new { error = SessionBindingMismatchCode, detail = "Installation does not match active session binding." });
        }

        if (existing is null && autoBindOnFirstSuccess)
        {
            var clock = httpContext.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System;
            await store.SetAsync(new SentomaruSessionBindingRecord(
                caller.Subject,
                caller.Tenant,
                sessionKey,
                installationId.Value,
                null,
                null,
                clock.GetUtcNow().Add(bindingTtl)), httpContext.RequestAborted);
        }

        return (decision, null);
    }

    public static async Task TryReleaseOperationAsync(HttpContext httpContext, SentomaruDecision decision, string fallbackOperation, ILogger? logger)
    {
        if (decision.Reason != SentomaruProceedReason.Verified || decision.Evaluation is not { } evaluation) return;
        if (evaluation.FirstAdmission != true || evaluation.OperationId is not { } admittedId) return;

        var client = httpContext.RequestServices.GetService<ISentomaruClient>();
        if (client is null) return;

        var operation = httpContext.Items[SentomaruIntegrityAttribute.OperationItem] as string ?? fallbackOperation;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var released = await client.ReleaseOperationAsync(evaluation.InstallationId, admittedId, timeout.Token);
            if (!released.Succeeded)
                logger?.LogWarning("Sentomaru: could not release operation id for {Operation} ({Code}).", operation, released.ErrorCode);
        }
        catch (Exception ex)
        {
            logger?.LogWarning("Sentomaru: release of operation id for {Operation} failed: {Type}.", operation, ex.GetType().Name);
        }
    }
}

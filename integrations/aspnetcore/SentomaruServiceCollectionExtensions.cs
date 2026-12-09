using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>
/// Dependency injection extensions for registering Sentomaru integrity services.
/// </summary>
public static class SentomaruServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ISentomaruClient"/> and typed <see cref="SentomaruClient"/> with optional configuration.
    /// </summary>
    public static IServiceCollection AddSentomaruClient(
        this IServiceCollection services,
        Action<SentomaruClientOptions>? configure = null)
    {
        var optionsBuilder = services.AddOptions<SentomaruClientOptions>();
        if (configure is not null)
        {
            optionsBuilder.Configure(configure);
        }
        // FailOpen / http BaseAddress outside Development stop the host at startup instead of silently degrading.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<SentomaruClientOptions>, SentomaruClientOptionsValidator>());
        // 4.19.0: every [SentomaruIntegrity(OperationRules = "...")] names a configured set (every environment).
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<SentomaruClientOptions>, SentomaruOperationRulesValidator>());
        optionsBuilder.ValidateOnStart();
        services.TryAddSingleton<SentomaruNotices>();

        services.AddHttpClient<ISentomaruClient, SentomaruClient>((sp, client) =>
        {
            var options = sp.GetRequiredService<IOptions<SentomaruClientOptions>>().Value;
            if (options.BaseAddress is not null)
            {
                client.BaseAddress = options.BaseAddress;
            }
            if (options.ClientTimeout > TimeSpan.Zero)
            {
                client.Timeout = options.ClientTimeout;
            }
        });

        services.AddHostedService<SentomaruHeartbeatService>();

        return services;
    }

    /// <summary>
    /// 4.24.0: registers one more Sentomaru scope in the same host under <paramref name="name"/>: named options, a named <see cref="HttpClient"/> and a KEYED
    /// <see cref="ISentomaruClient"/> (.NET keyed services), so one host can hold, for example, the app scope plus two web scopes, each with its own organization, app,
    /// environment and workload credential. Resolve it with <c>[FromKeyedServices("name")] ISentomaruClient client</c> or <c>sp.GetRequiredKeyedService&lt;ISentomaruClient&gt;("name")</c>.
    /// The registration without a name (<see cref="AddSentomaruClient(IServiceCollection, Action{SentomaruClientOptions}?)"/>) is untouched and can be used together with this one.
    /// The named options go through the same startup validation. A named client does NOT run the consumer heartbeat (that hosted service reads the default registration only).
    /// </summary>
    public static IServiceCollection AddSentomaruClient(
        this IServiceCollection services,
        string name,
        Action<SentomaruClientOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(configure);
        services.AddOptions<SentomaruClientOptions>(name).Configure(configure).ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<SentomaruClientOptions>, SentomaruClientOptionsValidator>());
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<SentomaruClientOptions>, SentomaruOperationRulesValidator>());
        services.TryAddSingleton<SentomaruNotices>();

        var httpName = NamedHttpClient(name);
        services.AddHttpClient(httpName, (sp, client) =>
        {
            var options = sp.GetRequiredService<IOptionsMonitor<SentomaruClientOptions>>().Get(name);
            if (options.BaseAddress is not null) client.BaseAddress = options.BaseAddress;
            if (options.ClientTimeout > TimeSpan.Zero) client.Timeout = options.ClientTimeout;
        });
        services.AddKeyedTransient<ISentomaruClient>(name, (sp, _) => new SentomaruClient(
            sp.GetRequiredService<IHttpClientFactory>().CreateClient(httpName),
            Options.Create(sp.GetRequiredService<IOptionsMonitor<SentomaruClientOptions>>().Get(name)),
            sp.GetRequiredService<ILogger<SentomaruClient>>()));
        return services;
    }

    private static string NamedHttpClient(string name) => "Sentomaru.AspNetCore:" + name;

    /// <summary>
    /// Registers <see cref="ISentomaruClient"/> configured from an <see cref="IConfiguration"/> section.
    /// </summary>
    public static IServiceCollection AddSentomaruClient(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = SentomaruClientOptions.DefaultSectionName)
    {
        services.Configure<SentomaruClientOptions>(configuration.GetSection(sectionName));
        return services.AddSentomaruClient();
    }

    /// <summary>
    /// 4.17.0: registers the web observation (needs <see cref="AddSentomaruClient(IServiceCollection, Action{SentomaruClientOptions}?)"/>): <see cref="ISentomaruWebObserver"/>,
    /// the outcome store (the file one when <see cref="SentomaruWebObservationOptions.OutcomeDirectory"/> is set, else in memory; register your own
    /// <see cref="ISentomaruWebOutcomeStore"/> to replace it), <see cref="SentomaruWebObservationMetrics"/> and the optional weekly export service. Everything is off
    /// until <see cref="SentomaruWebObservationOptions.Enabled"/> is true. The host then calls <see cref="ISentomaruWebObserver.ObserveChallenge"/> where it knows the challenge verdict.
    /// </summary>
    public static IServiceCollection AddSentomaruWebObservation(
        this IServiceCollection services,
        Action<SentomaruWebObservationOptions>? configure = null)
    {
        var optionsBuilder = services.AddOptions<SentomaruWebObservationOptions>();
        if (configure is not null) optionsBuilder.Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<SentomaruWebObservationMetrics>();
        services.TryAddSingleton<ISentomaruWebOutcomeStore>(sp =>
            sp.GetRequiredService<IOptions<SentomaruWebObservationOptions>>().Value.OutcomeDirectory is { Length: > 0 } dir
                ? new SentomaruFileWebOutcomeStore(dir)
                : new SentomaruMemoryWebOutcomeStore());
        services.TryAddScoped<ISentomaruWebObserver, SentomaruWebObserver>();
        services.AddHostedService<SentomaruWebOutcomeExportService>();
        return services;
    }

    /// <summary>4.17.0: same as above, configured from an <see cref="IConfiguration"/> section (default <c>Sentomaru:Web</c>).</summary>
    public static IServiceCollection AddSentomaruWebObservation(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = "Sentomaru:Web")
    {
        services.Configure<SentomaruWebObservationOptions>(configuration.GetSection(sectionName));
        return services.AddSentomaruWebObservation();
    }

    /// <summary>
    /// 4.28.0 (#587): registers multi-site web routing (<see cref="ISentomaruSiteRouter"/>), fail-open web policy evaluation
    /// (<see cref="ISentomaruWebPolicyEvaluator"/>) and browser CSP report relay (<see cref="ISentomaruCspReportRelay"/>),
    /// eliminating per-host HTTP client, rate-limiting and origin-routing boilerplate in multi-origin backends.
    /// Register a custom <see cref="ISentomaruTelemetrySink"/> before or after to wire Prometheus/OpenTelemetry counters.
    /// </summary>
    public static IServiceCollection AddSentomaruWebSites(
        this IServiceCollection services,
        Action<SentomaruWebSitesOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        var optionsBuilder = services.AddOptions<SentomaruWebSitesOptions>();
        if (configure is not null) optionsBuilder.Configure(configure);

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<ISentomaruTelemetrySink, NullSentomaruTelemetrySink>();
        var httpBuilder = services.AddHttpClient(SentomaruSiteRouter.HttpClientName, (sp, client) =>
        {
            var opts = sp.GetRequiredService<IOptionsMonitor<SentomaruWebSitesOptions>>().CurrentValue;
            if (opts.BaseAddress is not null) client.BaseAddress = opts.BaseAddress;
            var longestMs = Math.Max(opts.PolicyTimeoutMilliseconds, opts.CspRelayTimeoutMilliseconds);
            client.Timeout = TimeSpan.FromMilliseconds(Math.Clamp(longestMs, 100, 30_000) + 1000);
            // ExampleBackend#1837 (on by default): a bounded answer. A larger one fails the call, and every component treats that as fail-open.
            client.MaxResponseContentBufferSize = Math.Clamp(opts.MaxResponseBytes, 4096, 16 * 1024 * 1024);
        });
        // ExampleBackend#1837 (privacy, on by default): the default IHttpClientFactory logging writes the request URL, and
        // DELETE web/session-keys/{sessionRef} carries the session reference in it. No logger on this client, and no redirect is followed
        // (the workload credential never goes to another address). A host that replaces the primary handler must keep AllowAutoRedirect off.
        httpBuilder.RemoveAllLoggers();
        httpBuilder.ConfigurePrimaryHttpMessageHandler((handler, _) =>
        {
            switch (handler)
            {
                case SocketsHttpHandler sockets: sockets.AllowAutoRedirect = false; break;
                case HttpClientHandler classic: classic.AllowAutoRedirect = false; break;
            }
        });
        services.TryAddSingleton(sp =>
        {
            var opts = sp.GetRequiredService<IOptionsMonitor<SentomaruWebSitesOptions>>().CurrentValue.CircuitBreaker;
            return new SentomaruCircuitBreaker(opts, sp.GetRequiredService<TimeProvider>());
        });
        httpBuilder.AddHttpMessageHandler(sp =>
        {
            var opts = sp.GetRequiredService<IOptionsMonitor<SentomaruWebSitesOptions>>().CurrentValue.CircuitBreaker;
            return opts.Enabled
                ? (DelegatingHandler)new SentomaruCircuitBreakerHandler(sp.GetRequiredService<SentomaruCircuitBreaker>())
                : new PassThroughDelegatingHandler();
        });
        services.TryAddSingleton<ISentomaruSiteRouter, SentomaruSiteRouter>();
        services.TryAddSingleton<ISentomaruWebPolicyEvaluator, SentomaruWebPolicyEvaluator>();
        services.TryAddSingleton<ISentomaruCspReportRelay, SentomaruCspReportRelay>();
        services.TryAddSingleton<ISentomaruWebSessionGuard, SentomaruWebSessionGuard>();
        services.TryAddSingleton<ISentomaruWebLoginFraudReporter, SentomaruWebLoginFraudReporter>();
        services.TryAddSingleton<ISentomaruPasskeyWitness, SentomaruPasskeyWitness>();
        return services;
    }

    private sealed class PassThroughDelegatingHandler : DelegatingHandler { }

    /// <summary>4.28.0 (#587): same as above, configured from an <see cref="IConfiguration"/> section (default <c>Sentomaru:WebSites</c>).</summary>
    public static IServiceCollection AddSentomaruWebSites(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = SentomaruWebSitesOptions.DefaultSectionName)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        services.Configure<SentomaruWebSitesOptions>(configuration.GetSection(sectionName));
        return services.AddSentomaruWebSites();
    }

    /// <summary>
    /// 4.30.0 (#587): registers the built-in in-memory <see cref="ISentomaruSessionBindingStore"/> for
    /// <see cref="SentomaruRequireIntegrityAttribute"/> and <see cref="SentomaruRequireIntegrityEndpointFilter"/>.
    /// Register your own <see cref="ISentomaruSessionBindingStore"/> before calling this to use Redis/SQL instead.
    /// </summary>
    public static IServiceCollection AddSentomaruSessionBinding(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<ISentomaruSessionBindingStore, SentomaruMemorySessionBindingStore>();
        return services;
    }

    /// <summary>
    /// 4.30.0 (#587): registers <typeparamref name="TStore"/> as <see cref="ISentomaruFraudOutcomeStore"/> and adds
    /// <see cref="SentomaruFraudOutcomeDispatcher"/> as a hosted background service (opt-in via <c>Enabled = true</c>).
    /// </summary>
    public static IServiceCollection AddSentomaruFraudOutcomeDispatcher<TStore>(
        this IServiceCollection services,
        Action<SentomaruFraudOutcomeDispatcherOptions>? configure = null)
        where TStore : class, ISentomaruFraudOutcomeStore
    {
        ArgumentNullException.ThrowIfNull(services);
        var optionsBuilder = services.AddOptions<SentomaruFraudOutcomeDispatcherOptions>();
        if (configure is not null) optionsBuilder.Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<ISentomaruTelemetrySink, NullSentomaruTelemetrySink>();
        services.TryAddSingleton<ISentomaruFraudOutcomeStore, TStore>();
        services.TryAddSingleton<SentomaruFraudOutcomeDispatcher>();
        services.AddHostedService(sp => sp.GetRequiredService<SentomaruFraudOutcomeDispatcher>());
        return services;
    }

    /// <summary>4.30.0 (#587): same as above, configured from an <see cref="IConfiguration"/> section (default <c>Sentomaru:FraudOutcomeDispatcher</c>).</summary>
    public static IServiceCollection AddSentomaruFraudOutcomeDispatcher<TStore>(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = SentomaruFraudOutcomeDispatcherOptions.DefaultSectionName)
        where TStore : class, ISentomaruFraudOutcomeStore
    {
        ArgumentNullException.ThrowIfNull(configuration);
        services.Configure<SentomaruFraudOutcomeDispatcherOptions>(configuration.GetSection(sectionName));
        return services.AddSentomaruFraudOutcomeDispatcher<TStore>();
    }

    /// <summary>
    /// 4.38.0 (Plano 46 finding 15): registers the options of <see cref="SentomaruLlmGuardrailMiddleware"/> (Observe by default).
    /// Use with <c>app.UseSentomaruLlmGuardrails()</c> and <c>.WithSentomaruLlmGuardrails()</c> on the routes that call an LLM or MCP tool.
    /// </summary>
    public static IServiceCollection AddSentomaruLlmGuardrails(
        this IServiceCollection services,
        Action<SentomaruLlmGuardrailOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        var builder = services.AddOptions<SentomaruLlmGuardrailOptions>();
        if (configure is not null) builder.Configure(configure);
        builder.Validate(o => o.MaxBodyBytes is > 0 and <= 1024 * 1024, "Sentomaru:LlmGuardrails:MaxBodyBytes must be 1..1048576.").ValidateOnStart();
        services.TryAddSingleton<SentomaruLlmGuardrailRegistration>();
        return services;
    }

    /// <summary>4.38.0: <see cref="AddSentomaruLlmGuardrails(IServiceCollection, Action{SentomaruLlmGuardrailOptions}?)"/> bound to a
    /// configuration section (Enforce, RewriteBody, MaxBodyBytes, AllowedMcpTools as an array).</summary>
    public static IServiceCollection AddSentomaruLlmGuardrails(this IServiceCollection services, IConfiguration section)
    {
        ArgumentNullException.ThrowIfNull(section);
        return services.AddSentomaruLlmGuardrails(o =>
        {
            o.Enforce = section.GetValue("Enforce", o.Enforce);
            o.RewriteBody = section.GetValue("RewriteBody", o.RewriteBody);
            o.MaxBodyBytes = section.GetValue("MaxBodyBytes", o.MaxBodyBytes);
            foreach (var tool in section.GetSection("AllowedMcpTools").GetChildren())
                if (!string.IsNullOrWhiteSpace(tool.Value)) o.AllowedMcpTools.Add(tool.Value);
        });
    }

    /// <summary>
    /// (#607) Registers the in-process <see cref="ISentomaruContextRateLimiter"/> that <c>[SentomaruRateLimit]</c> and
    /// <c>RequireSentomaruRateLimit</c> need. The default mode only observes.
    /// </summary>
    public static IServiceCollection AddSentomaruContextRateLimiter(
        this IServiceCollection services,
        Action<SentomaruContextRateLimitOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        var options = new SentomaruContextRateLimitOptions();
        configure?.Invoke(options);
        services.TryAddSingleton<ISentomaruContextRateLimiter>(sp =>
            new SentomaruSlidingWindowRateLimiter(options, sp.GetService<TimeProvider>()));
        return services;
    }

    /// <summary>
    /// Plano 46 / W-B11 (#608, ExampleBackend#1819): registers <see cref="ISentomaruLeakedPasswordChecker"/> backed by
    /// <see cref="IHttpClientFactory"/> with configurable k-anonymous range endpoint, 2s fail-open timeout, and opt-in flag.
    /// </summary>
    public static IHttpClientBuilder AddSentomaruLeakedPasswordChecker(
        this IServiceCollection services,
        Action<SentomaruLeakedPasswordOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        if (configure is not null)
            services.Configure(configure);

        var httpBuilder = services.AddHttpClient(SentomaruKAnonLeakedPasswordChecker.HttpClientName);
        services.TryAddSingleton<ISentomaruLeakedPasswordChecker>(sp =>
        {
            var opts = sp.GetRequiredService<IOptionsMonitor<SentomaruLeakedPasswordOptions>>();
            var factory = sp.GetRequiredService<IHttpClientFactory>();
            // One client per check, so the factory can rotate handlers (DNS) under this singleton.
            return new SentomaruKAnonLeakedPasswordChecker(() => factory.CreateClient(SentomaruKAnonLeakedPasswordChecker.HttpClientName), () => opts.CurrentValue);
        });
        return httpBuilder;
    }

    /// <summary>Plano 46 / W-B11 (#608, ExampleBackend#1819): registers <see cref="ISentomaruLeakedPasswordChecker"/> bound to a configuration section.</summary>
    public static IHttpClientBuilder AddSentomaruLeakedPasswordChecker(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = SentomaruLeakedPasswordOptions.DefaultSectionName)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        services.Configure<SentomaruLeakedPasswordOptions>(configuration.GetSection(sectionName));
        return services.AddSentomaruLeakedPasswordChecker();
    }
}

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Sentomaru.AspNetCore;
using ThirdPartyApi;

namespace RaspLabHost;

public static class Program
{
    /// <summary>Names the certificate carries: LabHosts (comma separated, the addresses the devices use) plus localhost.</summary>
    public static IReadOnlyList<string> CertificateNames(string? labHosts) =>
        ["localhost", "127.0.0.1", .. (labHosts ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];

    /// <summary>The host, built but not started. <paramref name="overrides"/> lets the tests swap the transport to Sentomaru.</summary>
    public static WebApplication Build(string[] args, Action<IServiceCollection>? overrides = null)
    {
        // Lab__CertificateFile (+ Lab__CertificatePassword): the run's own certificate, trusted by the device build; else
        // a new one at each start (the Android instrumented test pins its digest).
        var pfx = Environment.GetEnvironmentVariable("Lab__CertificateFile");
        var certificate = string.IsNullOrEmpty(pfx)
            ? LabCertificate.Create(CertificateNames(Environment.GetEnvironmentVariable("Lab__Hosts")), TimeProvider.System)
            : LabCertificate.Load(pfx, Environment.GetEnvironmentVariable("Lab__CertificatePassword") ?? "");
        // Session binding (E-06): the heartbeat declares RequireBinding only when this host really refuses a purchase without a bound session.
        if (LabBinding.Required)
        {
            Environment.SetEnvironmentVariable("Sentomaru__HeartbeatFeatures__RequireBinding", "true");
            Environment.SetEnvironmentVariable("Sentomaru__TokenBindingIdpIssuer", Environment.GetEnvironmentVariable("Sentomaru__TokenBindingIdpIssuer") ?? "rasp-lab-idp");
        }
        if (LabFraud.Enabled) Environment.SetEnvironmentVariable("Sentomaru__HeartbeatFeatures__Fraud", "true");
        var app = SampleApp.Build(args, services =>
        {
            services.AddAuthentication(LabSession.SchemeName).AddScheme<AuthenticationSchemeOptions, LabSession>(LabSession.SchemeName, _ => { });
            services.Configure<KestrelServerOptions>(kestrel => kestrel.ConfigureHttpsDefaults(https => https.ServerCertificate = certificate));
            // Lab only: shows the round that the adapter marked the step-up as proceeded (HttpContext.Items), without touching the sample the guide quotes.
            services.AddTransient<IStartupFilter, StepUpProceededHeader>();
            services.AddTransient<LabGeo.LogHandler>();
            services.AddHttpClient("ISentomaruClient").AddHttpMessageHandler<LabGeo.LogHandler>();
            // The lab controllers (transaction keys, policy switch) live in this assembly, not in the sample's: register it.
            services.AddControllers().AddApplicationPart(typeof(Program).Assembly);
            overrides?.Invoke(services);
        });
        // The laboratory login trusts the network: it never runs as a production host.
        if (!app.Environment.IsDevelopment())
            throw new InvalidOperationException("The rasp-lab host runs only with ASPNETCORE_ENVIRONMENT=Development.");
        Console.WriteLine($"rasp-lab host certificate sha256: {LabCertificate.Sha256(certificate)}");
        return app;
    }

    public static void Main(string[] args) => Build(args).Run();

    private sealed class StepUpProceededHeader : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, pipeline) =>
            {
                if (LabBinding.Required && LabBinding.IsProtected(context.Request))
                {
                    var auth = await context.AuthenticateAsync(LabSession.SchemeName);
                    if (!LabBinding.HasSession(auth.Principal))
                    {
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        await context.Response.WriteAsJsonAsync(new { code = "binding-required" });
                        return;
                    }
                }
                LabGeo.Tamper(context.Request);
                context.Response.OnStarting(() =>
                {
                    if (context.Items[SentomaruIntegrityAttribute.StepUpProceededItem] is true)
                        context.Response.Headers["X-Lab-StepUp-Proceeded"] = "true";
                    return Task.CompletedTask;
                });
                if (Environment.GetEnvironmentVariable("Lab__LogErrors") == "true")
                {
                    // Lab diagnostics only: the closed error answers (code, attestationReason) of the host, never request data.
                    var original = context.Response.Body;
                    await using var buffer = new MemoryStream();
                    context.Response.Body = buffer;
                    try { await pipeline(); }
                    finally
                    {
                        buffer.Position = 0;
                        if (context.Response.StatusCode >= 400 || context.Request.Path.Value!.EndsWith("/reattestations", StringComparison.Ordinal))
                        {
                            var text = new StreamReader(buffer, leaveOpen: true).ReadToEnd();
                            Console.WriteLine($"lab-error {context.Request.Path} {context.Response.StatusCode} {(text.Length > 300 ? text[..300] : text)}");
                            if (context.Response.StatusCode == 400 && context.Request.Headers.TryGetValue("x-sentomaru-signals", out var sig))
                                Console.WriteLine($"lab-signals len={sig.ToString().Length} {(sig.ToString().Length > 1500 ? sig.ToString()[..1500] : sig.ToString())}");
                            buffer.Position = 0;
                        }
                        await buffer.CopyToAsync(original);
                        context.Response.Body = original;
                    }
                }
                else await pipeline();
                if (LabFraud.Enabled && LabFraud.IsPurchase(context.Request))
                {
                    try { await LabFraud.EvaluateAsync(context); }
                    catch (Exception) { /* the evaluation is advisory: a failure never changes the purchase answer */ }
                }
            });
            next(app);
        };
    }
}

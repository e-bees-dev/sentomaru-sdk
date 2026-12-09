using System.Text.Json;
using Sentomaru.Desktop.LabProbe;
using Xunit;

namespace Sentomaru.Desktop.Tests;

/// <summary>The shape of the lab probe's one JSON line (ops/lab-desktop-tpm/ds2-probe). In-memory keys: proves nothing about Windows.</summary>
public sealed class ProbeTests : IDisposable
{
    private static readonly string[] Checks =
    [
        "dpapi_roundtrip", "fallback_reported_as_software", "lifecycle_enroll", "lifecycle_renew", "lifecycle_reset", "lifecycle_rotate",
        "requires_hardware_refuses_fallback", "requires_hardware_refuses_software_mode", "software_mode_reported_as_software",
        "state_encrypted_at_rest", "tpm_key_created", "tpm_key_deleted", "tpm_key_not_exportable", "tpm_sign_verify",
        "vectors_negative_refused", "vectors_positive_signed_by_tpm",
    ];

    private readonly Rig _rig = new();
    public void Dispose() => _rig.Dispose();

    private static string Vectors()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "verification/sdk/vectors/sdk-vectors-v1.json"))) directory = directory.Parent;
        return File.ReadAllText(Path.Combine(directory.FullName, "verification/sdk/vectors/sdk-vectors-v1.json"));
    }

    private Task<(bool Ok, string Json)> Run(bool machineHasTpm) => Probe.RunAsync(new ProbeEnvironment("test",
        (storage, tpmAvailable) => new MemoryKeys { HasTpm = machineHasTpm && tpmAvailable && storage != KeyStorage.Software },
        new XorProtector(), _ => true), Vectors(), _rig.Directory);

    [Fact]
    public async Task One_line_with_every_check_true_when_the_machine_behaves()
    {
        var (ok, json) = await Run(machineHasTpm: true);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        Assert.DoesNotContain('\n', json);
        Assert.Equal(["probe", "schema", "ok", "os", "vectorsPositive", "vectorsNegative", "checks", "errors"], root.EnumerateObject().Select(p => p.Name));
        Assert.Equal(Checks, root.GetProperty("checks").EnumerateObject().Select(p => p.Name));
        Assert.True(ok, json);
        Assert.True(root.GetProperty("vectorsPositive").GetInt32() >= 30);
    }

    [Fact]
    public async Task A_machine_without_a_TPM_is_not_ok_and_names_what_failed()
    {
        var (ok, json) = await Run(machineHasTpm: false);
        using var document = JsonDocument.Parse(json);
        Assert.False(ok);
        Assert.False(document.RootElement.GetProperty("checks").GetProperty("tpm_key_created").GetBoolean());
        Assert.Equal("KeyUnavailable", document.RootElement.GetProperty("errors").GetProperty("tpm_key_created").GetString());
    }
}

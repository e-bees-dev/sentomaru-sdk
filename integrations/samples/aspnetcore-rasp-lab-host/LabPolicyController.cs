using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace RaspLabHost;

/// <summary>
/// Lab only: the showcase app's settings pick which published policy the lab server runs. The choice is written to the file
/// `Lab__PolicySwitchFile`, which the lab runner (`verification/run_lab_roteiro.py`, guided mode) watches and applies to the scope.
/// Never a production route: the host refuses to start outside Development.
/// </summary>
[ApiController]
[Route("lab/politica")]
public sealed partial class LabPolicyController : ControllerBase
{
    [GeneratedRegex(@"^padrao-2\.2\.0(\+[a-z-]{1,24})?$")]
    private static partial Regex Allowed();

    public sealed record Choice(string? Politica);

    private static string? SwitchFile => Environment.GetEnvironmentVariable("Lab__PolicySwitchFile");

    [HttpPost("")]
    public IActionResult Set([FromBody] Choice choice)
    {
        if (string.IsNullOrEmpty(SwitchFile)) return NotFound(new { code = "switch-off" });
        if (choice.Politica is null || !Allowed().IsMatch(choice.Politica)) return BadRequest(new { code = "unknown-policy" });
        System.IO.File.WriteAllText(SwitchFile, choice.Politica);
        return Ok(new { politica = choice.Politica });
    }

    [HttpGet("")]
    public IActionResult Get() =>
        string.IsNullOrEmpty(SwitchFile) || !System.IO.File.Exists(SwitchFile) ? Ok(new { politica = (string?)null }) : Ok(new { politica = System.IO.File.ReadAllText(SwitchFile).Trim() });
}

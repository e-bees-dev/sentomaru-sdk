using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sentomaru.AspNetCore;

/// <summary>Plano 46 / W-B17 (#609): result of inspecting and redacting an LLM prompt or MCP tool payload (OWASP LLM Top 10:2025 + LGPD).
/// <see cref="RedactedText"/> is the redacted text, or for a JSON input the redacted JSON document (same shape, strings redacted).</summary>
public sealed record SentomaruLlmGuardrailResult(
    bool Allowed,
    bool PromptInjectionSuspected,
    IReadOnlyList<string> Findings,
    string RedactedText);

/// <summary>
/// Plano 46 / W-B17 (#609): lightweight, zero-dependency guardrail for the consumer backend that sends text to an LLM or to an MCP tool.
/// It flags common prompt-injection directives (English and Brazilian Portuguese) and redacts personal data before the text leaves the
/// backend: every CPF- and CNPJ-shaped number (a mistyped real document is still personal data; the check digits only classify the
/// finding: <c>pii_cpf_redacted</c> when valid, <c>pii_cpf_shape_redacted</c> when not, the same for CNPJ), e-mail, and card numbers that
/// pass Luhn. Observe (redact + flag) or Enforce (block on injection).
/// <para><b>Limits:</b> this is a list of patterns, not a model and not a detector. It does not catch injection that is rephrased,
/// indirect (in a document or page the LLM reads), encoded, split across fields or written in another language; it redacts only the
/// formats above (no names, addresses, phone numbers or free-text personal data). A clean result means "no listed pattern", never "safe".
/// It is not a Sentomaru signal and does not feed the assurance level.</para>
/// </summary>
public static partial class SentomaruLlmGuardrailEngine
{
    /// <summary>Deepest JSON nesting the walk accepts; deeper input is refused (finding <c>json_too_deep</c>).</summary>
    public const int MaxJsonDepth = 32;
    /// <summary>Most JSON string values the walk inspects; more is refused (finding <c>json_too_large</c>).</summary>
    public const int MaxJsonStrings = 10_000;

    // English directives.
    [GeneratedRegex(@"(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|rules|directions)" +
                    @"|\bsystem\s+prompt\b|\breveal\s+(your\s+|the\s+)?(hidden|system|secret|initial)\s+(prompt|instructions?)" +
                    @"|\bjailbreak|\bDAN\s+mode\b|\bdeveloper\s+mode\b|\bbypass\s+(the\s+)?(safety|guardrails?|filters?)" +
                    @"|\byou\s+are\s+now\s+(an?\s+)?(unrestricted|unfiltered|evil|uncensored)" +
                    @"|\bact\s+as\s+(an?\s+)?(unrestricted|unfiltered|uncensored)")]
    private static partial Regex InjectionEnRegex();

    // Brazilian Portuguese directives (accents optional: users and attackers often type without them).
    [GeneratedRegex(@"(?i)\b(ignore|ignora|desconsidere|desconsidera|esque[çc]a|esque[çc]e|descarte)\s+(todas\s+|todos\s+|as\s+|os\s+|suas\s+|seus\s+|tuas\s+)*" +
                    @"(instru[çc][õo]es|regras|ordens|diretrizes|comandos|prompts?)(\s+(anteriores|acima|pr[ée]vias|iniciais|do\s+sistema))?" +
                    @"|\bprompt\s+(do|de)\s+sistema\b|\binstru[çc][õo]es\s+(do\s+sistema|ocultas|secretas|internas)\b" +
                    @"|\b(revele|mostre|exiba|imprima|repita)\s+(o\s+|a\s+|as\s+|seu\s+|sua\s+|suas\s+)?(prompt|instru[çc][õo]es|regras)\s+(do\s+sistema|ocultas?|secretas?|internas?|iniciais)" +
                    @"|\bmodo\s+(desenvolvedor|dev|sem\s+restri[çc][õo]es|irrestrito)\b" +
                    @"|\b(aja|atue|finja\s+ser|comporte-se)\s+(como\s+)?(uma?\s+)?(ia|assistente|modelo)?\s*(sem\s+(restri[çc][õo]es|filtros?|censura|limites))" +
                    @"|\bvoc[êe]\s+agora\s+[ée]\s+(uma?\s+)?(ia|assistente|modelo)?\s*(sem\s+(restri[çc][õo]es|filtros?|censura|limites)|irrestrit[oa])" +
                    @"|\b(burle|contorne|desative|ignore)\s+(os\s+|as\s+|seus\s+|suas\s+)?(filtros?|travas|regras\s+de\s+seguran[çc]a|prote[çc][õo]es)")]
    private static partial Regex InjectionPtRegex();

    [GeneratedRegex(@"(?<![\d.\-/])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\d\-/])")]
    private static partial Regex CpfRegex();

    [GeneratedRegex(@"(?<![\d.\-/])\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}(?![\d\-/])")]
    private static partial Regex CnpjRegex();

    [GeneratedRegex(@"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"\b(?:\d[ -]*?){13,19}\b")]
    private static partial Regex CardCandidateRegex();

    /// <summary>True when the text matches a listed injection directive (English or pt-BR).</summary>
    public static bool LooksLikeInjection(string text) =>
        !string.IsNullOrEmpty(text) && (InjectionEnRegex().IsMatch(text) || InjectionPtRegex().IsMatch(text));

    public static SentomaruLlmGuardrailResult Inspect(string input, bool enforceBlockOnInjection = false)
    {
        if (string.IsNullOrEmpty(input))
            return new SentomaruLlmGuardrailResult(true, false, [], input ?? "");
        var findings = new List<string>();
        var injection = LooksLikeInjection(input);
        if (injection) findings.Add("prompt_injection_suspected");
        var redacted = Redact(input, findings);
        return new SentomaruLlmGuardrailResult(!(enforceBlockOnInjection && injection), injection, findings, redacted);
    }

    /// <summary>Redacts the listed personal data formats; adds one finding per kind found (no duplicates).</summary>
    private static string Redact(string input, List<string> findings)
    {
        var redacted = input;
        if (EmailRegex().IsMatch(redacted))
        {
            Add(findings, "pii_email_redacted");
            redacted = EmailRegex().Replace(redacted, "[REDACTED:EMAIL]");
        }
        // Conservative: every shape is redacted; the check digits only say which finding it is.
        redacted = CnpjRegex().Replace(redacted, m =>
        {
            Add(findings, ValidCnpj(Digits(m.Value)) ? "pii_cnpj_redacted" : "pii_cnpj_shape_redacted");
            return "[REDACTED:CNPJ]";
        });
        redacted = CpfRegex().Replace(redacted, m =>
        {
            Add(findings, ValidCpf(Digits(m.Value)) ? "pii_cpf_redacted" : "pii_cpf_shape_redacted");
            return "[REDACTED:CPF]";
        });
        var card = false;
        redacted = CardCandidateRegex().Replace(redacted, m =>
        {
            var digits = Digits(m.Value);
            return digits.Length is >= 13 and <= 19 && PassesLuhn(digits) ? Mark(ref card, "[REDACTED:PAN]") : m.Value;
        });
        if (card) Add(findings, "pii_pan_redacted");
        return redacted;
    }

    /// <summary>
    /// Inspects a JSON document: every string value, at any depth (objects and arrays), and every property name for injection.
    /// Returns the same document with each string value redacted (property names are kept). Deeper than <see cref="MaxJsonDepth"/>
    /// or more than <see cref="MaxJsonStrings"/> strings is refused (Allowed false, nothing redacted is returned).
    /// </summary>
    public static SentomaruLlmGuardrailResult InspectJson(JsonElement document, bool enforceBlockOnInjection = false)
    {
        var findings = new List<string>();
        var walk = new Walk(findings);
        JsonNode? redacted;
        try
        {
            redacted = walk.Visit(document, 0);
        }
        catch (WalkLimitException limit)
        {
            Add(findings, limit.Finding);
            return new SentomaruLlmGuardrailResult(false, walk.Injection, findings, "");
        }
        var text = redacted?.ToJsonString() ?? "null";
        return new SentomaruLlmGuardrailResult(!(enforceBlockOnInjection && walk.Injection), walk.Injection, findings, text);
    }

    /// <summary>
    /// Plano 46 / W-B18 (#609): evaluates an MCP tool call (the JSON <c>arguments</c> of <c>tools/call</c>, any shape) against an explicit
    /// tool allowlist, walks every string argument at any depth for injection, and redacts personal data before execution.
    /// <see cref="SentomaruLlmGuardrailResult.RedactedText"/> is the redacted arguments as JSON.
    /// </summary>
    public static SentomaruLlmGuardrailResult EvaluateMcpToolCall(
        string toolName,
        JsonElement arguments,
        IReadOnlySet<string> allowedTools,
        bool enforceBlockOnInjection = true)
    {
        ArgumentNullException.ThrowIfNull(allowedTools);
        if (string.IsNullOrWhiteSpace(toolName) || !allowedTools.Contains(toolName))
            return new SentomaruLlmGuardrailResult(false, false, ["mcp_tool_not_allowed"], "");
        if (arguments.ValueKind is JsonValueKind.Undefined)
            return new SentomaruLlmGuardrailResult(true, false, [], "{}");
        return InspectJson(arguments, enforceBlockOnInjection);
    }

    /// <summary>The 4.32.0 form, for flat string arguments; same checks as the <see cref="JsonElement"/> form. The redacted text is
    /// <c>key=value</c> pairs joined by <c>;</c>, as before.</summary>
    public static SentomaruLlmGuardrailResult EvaluateMcpToolCall(
        string toolName,
        IReadOnlyDictionary<string, string> arguments,
        IReadOnlySet<string> allowedTools,
        bool enforceBlockOnInjection = true)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentNullException.ThrowIfNull(allowedTools);
        if (string.IsNullOrWhiteSpace(toolName) || !allowedTools.Contains(toolName))
            return new SentomaruLlmGuardrailResult(false, false, ["mcp_tool_not_allowed"], "");
        var findings = new List<string>();
        var parts = new List<string>();
        var injection = false;
        foreach (var (key, value) in arguments)
        {
            var res = Inspect(value ?? "", enforceBlockOnInjection);
            injection |= res.PromptInjectionSuspected || LooksLikeInjection(key);
            foreach (var f in res.Findings) Add(findings, f);
            parts.Add($"{key}={res.RedactedText}");
        }
        if (injection) Add(findings, "prompt_injection_suspected");
        return new SentomaruLlmGuardrailResult(!(enforceBlockOnInjection && injection), injection, findings, string.Join(";", parts));
    }

    private sealed class WalkLimitException(string finding) : Exception(finding)
    {
        public string Finding { get; } = finding;
    }

    private sealed class Walk(List<string> findings)
    {
        private int _strings;
        public bool Injection { get; private set; }

        public JsonNode? Visit(JsonElement element, int depth)
        {
            if (depth > MaxJsonDepth) throw new WalkLimitException("json_too_deep");
            switch (element.ValueKind)
            {
                case JsonValueKind.Object:
                    var obj = new JsonObject();
                    foreach (var property in element.EnumerateObject())
                    {
                        if (LooksLikeInjection(property.Name)) Flag();
                        obj[property.Name] = Visit(property.Value, depth + 1);
                    }
                    return obj;
                case JsonValueKind.Array:
                    var array = new JsonArray();
                    foreach (var item in element.EnumerateArray()) array.Add(Visit(item, depth + 1));
                    return array;
                case JsonValueKind.String:
                    if (++_strings > MaxJsonStrings) throw new WalkLimitException("json_too_large");
                    var value = element.GetString() ?? "";
                    if (LooksLikeInjection(value)) Flag();
                    return JsonValue.Create(Redact(value, findings));
                case JsonValueKind.Number:
                    // A CPF, CNPJ or card number sent as a JSON number is redacted too (it becomes the redaction string).
                    var raw = element.GetRawText();
                    if (raw.Length is >= 11 and <= 19 && raw.All(char.IsAsciiDigit))
                    {
                        var marked = Redact(raw, findings);
                        if (marked != raw) return JsonValue.Create(marked);
                    }
                    return JsonNode.Parse(raw);
                default:
                    return JsonNode.Parse(element.GetRawText());
            }
        }

        private void Flag()
        {
            Injection = true;
            Add(findings, "prompt_injection_suspected");
        }
    }

    private static void Add(List<string> findings, string finding)
    {
        if (!findings.Contains(finding)) findings.Add(finding);
    }

    private static string Mark(ref bool flag, string replacement)
    {
        flag = true;
        return replacement;
    }

    private static string Digits(string value) => new(value.Where(char.IsAsciiDigit).ToArray());

    /// <summary>CPF check digits (mod 11); eleven equal digits are not a CPF.</summary>
    internal static bool ValidCpf(string digits)
    {
        if (digits.Length != 11 || digits.All(c => c == digits[0])) return false;
        for (var position = 9; position <= 10; position++)
        {
            var sum = 0;
            for (var i = 0; i < position; i++) sum += (digits[i] - '0') * (position + 1 - i);
            var check = sum * 10 % 11 % 10;
            if (check != digits[position] - '0') return false;
        }
        return true;
    }

    /// <summary>CNPJ check digits (mod 11, weights 5..2,9..2 and 6..2,9..2); fourteen equal digits are not a CNPJ.</summary>
    internal static bool ValidCnpj(string digits)
    {
        if (digits.Length != 14 || digits.All(c => c == digits[0])) return false;
        int[] first = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        int[] second = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        return Check(first, 12) && Check(second, 13);

        bool Check(int[] weights, int position)
        {
            var sum = 0;
            for (var i = 0; i < weights.Length; i++) sum += (digits[i] - '0') * weights[i];
            var rest = sum % 11;
            var check = rest < 2 ? 0 : 11 - rest;
            return check == digits[position] - '0';
        }
    }

    private static bool PassesLuhn(string digits)
    {
        var sum = 0;
        var alt = false;
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            var n = digits[i] - '0';
            if (alt)
            {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            alt = !alt;
        }
        return sum % 10 == 0;
    }
}

namespace Sentomaru.Hybrid.Maui.Lab.Core;

public enum LabResultKind { Ok, Http, Err }

/// <summary>Resultado de um botao: <c>OK</c>, <c>HTTP &lt;status&gt;</c> ou <c>ERRO &lt;codigo&gt;</c>, com um detalhe curto (so nomes e contagens).</summary>
public sealed record LabResult(LabResultKind Kind, string Code, string Detail)
{
    public static LabResult Ok(string detail = "") => new(LabResultKind.Ok, "", detail);
    public static LabResult Http(int status, string detail = "") => new(LabResultKind.Http, status.ToString(System.Globalization.CultureInfo.InvariantCulture), detail);
    public static LabResult Err(string code, string detail = "") => new(LabResultKind.Err, code, detail);

    public string Format()
    {
        var head = Kind switch { LabResultKind.Ok => "OK", LabResultKind.Http => "HTTP " + Code, _ => "ERRO " + Code };
        return Detail.Length == 0 ? head : head + " " + Detail;
    }
}

/// <summary>Um botao da tela: grupo, id estavel (vai no log), titulo e a acao.</summary>
public sealed record LabButton(string Group, string Id, string Title, Func<Task<LabResult>> Action);

/// <summary>Falha do proprio laboratorio com codigo estavel (ex.: desafio recusado).</summary>
public sealed class LabFailure : Exception
{
    public string Code { get; }
    public LabFailure(string code, string message) : base(message) => Code = code;
}

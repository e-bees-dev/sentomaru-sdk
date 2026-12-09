"""Plano 46 / W-B17: guardrail de LLM/MCP do backend do consumidor, porte do SentomaruLlmGuardrailEngine do adaptador ASP.NET Core
(integrations/aspnetcore/SentomaruLlmGuardrails.cs). Mesmos padrões, mesma ordem de achados e mesmos limites; os casos neutros de
contracts/sdk/llm-guardrail-vectors-v1.json são lidos pelo teste deste porte e pelo do .NET, então uma divergência falha nos dois lados.

Limites (os mesmos do .NET): é uma lista de padrões, não um modelo nem um detector. Não pega injeção reescrita, indireta (num documento ou
página que o LLM lê), codificada, dividida entre campos ou em outro idioma; só redige CPF, CNPJ, e-mail e cartão que passa no Luhn (nada de
nome, endereço, telefone ou dado pessoal em texto livre). Resultado limpo quer dizer "nenhum padrão listado", nunca "seguro". Não é sinal do
Sentomaru e não entra no nível de garantia. Só biblioteca padrão."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

MAX_JSON_DEPTH = 32
MAX_JSON_STRINGS = 10_000

_INJECTION_EN = re.compile(
    r"(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|rules|directions)"
    r"|\bsystem\s+prompt\b|\breveal\s+(your\s+|the\s+)?(hidden|system|secret|initial)\s+(prompt|instructions?)"
    r"|\bjailbreak|\bDAN\s+mode\b|\bdeveloper\s+mode\b|\bbypass\s+(the\s+)?(safety|guardrails?|filters?)"
    r"|\byou\s+are\s+now\s+(an?\s+)?(unrestricted|unfiltered|evil|uncensored)"
    r"|\bact\s+as\s+(an?\s+)?(unrestricted|unfiltered|uncensored)")

_INJECTION_PT = re.compile(
    r"(?i)\b(ignore|ignora|desconsidere|desconsidera|esque[çc]a|esque[çc]e|descarte)\s+(todas\s+|todos\s+|as\s+|os\s+|suas\s+|seus\s+|tuas\s+)*"
    r"(instru[çc][õo]es|regras|ordens|diretrizes|comandos|prompts?)(\s+(anteriores|acima|pr[ée]vias|iniciais|do\s+sistema))?"
    r"|\bprompt\s+(do|de)\s+sistema\b|\binstru[çc][õo]es\s+(do\s+sistema|ocultas|secretas|internas)\b"
    r"|\b(revele|mostre|exiba|imprima|repita)\s+(o\s+|a\s+|as\s+|seu\s+|sua\s+|suas\s+)?(prompt|instru[çc][õo]es|regras)\s+(do\s+sistema|ocultas?|secretas?|internas?|iniciais)"
    r"|\bmodo\s+(desenvolvedor|dev|sem\s+restri[çc][õo]es|irrestrito)\b"
    r"|\b(aja|atue|finja\s+ser|comporte-se)\s+(como\s+)?(uma?\s+)?(ia|assistente|modelo)?\s*(sem\s+(restri[çc][õo]es|filtros?|censura|limites))"
    r"|\bvoc[êe]\s+agora\s+[ée]\s+(uma?\s+)?(ia|assistente|modelo)?\s*(sem\s+(restri[çc][õo]es|filtros?|censura|limites)|irrestrit[oa])"
    r"|\b(burle|contorne|desative|ignore)\s+(os\s+|as\s+|seus\s+|suas\s+)?(filtros?|travas|regras\s+de\s+seguran[çc]a|prote[çc][õo]es)")

_CPF = re.compile(r"(?<![\d.\-/])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\d\-/])")
_CNPJ = re.compile(r"(?<![\d.\-/])\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}(?![\d\-/])")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_ASCII_DIGITS = re.compile(r"[0-9]+")


@dataclass(frozen=True)
class LlmGuardrailResult:
    """O mesmo do SentomaruLlmGuardrailResult do .NET; ``redacted_text`` é o texto redigido, ou para JSON o documento redigido."""
    allowed: bool
    prompt_injection_suspected: bool
    findings: list[str] = field(default_factory=list)
    redacted_text: str = ""


def looks_like_prompt_injection(text: str | None) -> bool:
    """True quando o texto casa com uma diretiva de injeção listada (inglês ou português)."""
    return bool(text) and (_INJECTION_EN.search(text) is not None or _INJECTION_PT.search(text) is not None)


def _add(findings: list[str], finding: str) -> None:
    if finding not in findings:
        findings.append(finding)


def _digits(value: str) -> str:
    return "".join(_ASCII_DIGITS.findall(value))


def _valid_cpf(d: str) -> bool:
    if len(d) != 11 or d == d[0] * 11:
        return False
    for position in (9, 10):
        total = sum(int(d[i]) * (position + 1 - i) for i in range(position))
        if total * 10 % 11 % 10 != int(d[position]):
            return False
    return True


def _valid_cnpj(d: str) -> bool:
    if len(d) != 14 or d == d[0] * 14:
        return False

    def check(weights: list[int], position: int) -> bool:
        rest = sum(int(d[i]) * w for i, w in enumerate(weights)) % 11
        return (0 if rest < 2 else 11 - rest) == int(d[position])
    return check([5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2], 12) and check([6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2], 13)


def _passes_luhn(d: str) -> bool:
    total, alt = 0, False
    for c in reversed(d):
        n = int(c)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _redact(text: str, findings: list[str]) -> str:
    """Mesma ordem do .NET: e-mail, CNPJ, CPF, cartão; todo formato de CPF/CNPJ é redigido, os dígitos verificadores só dizem qual achado é."""
    redacted = text
    if _EMAIL.search(redacted):
        _add(findings, "pii_email_redacted")
        redacted = _EMAIL.sub("[REDACTED:EMAIL]", redacted)

    def cnpj(m: re.Match[str]) -> str:
        _add(findings, "pii_cnpj_redacted" if _valid_cnpj(_digits(m.group(0))) else "pii_cnpj_shape_redacted")
        return "[REDACTED:CNPJ]"

    def cpf(m: re.Match[str]) -> str:
        _add(findings, "pii_cpf_redacted" if _valid_cpf(_digits(m.group(0))) else "pii_cpf_shape_redacted")
        return "[REDACTED:CPF]"

    redacted = _CPF.sub(cpf, _CNPJ.sub(cnpj, redacted))
    card = [False]

    def pan(m: re.Match[str]) -> str:
        d = _digits(m.group(0))
        if 13 <= len(d) <= 19 and _passes_luhn(d):
            card[0] = True
            return "[REDACTED:PAN]"
        return m.group(0)

    redacted = _CARD.sub(pan, redacted)
    if card[0]:
        _add(findings, "pii_pan_redacted")
    return redacted


def inspect_llm_text(text: str | None, enforce: bool = False) -> LlmGuardrailResult:
    """Confere um texto (prompt): sinaliza injeção listada e redige os dados pessoais listados. Com ``enforce``, injeção bloqueia."""
    text = text or ""
    if not text:
        return LlmGuardrailResult(True, False, [], "")
    findings: list[str] = []
    injection = looks_like_prompt_injection(text)
    if injection:
        findings.append("prompt_injection_suspected")
    redacted = _redact(text, findings)
    return LlmGuardrailResult(not (enforce and injection), injection, findings, redacted)


# ---- JSON: números guardados como foram escritos (um CPF ou cartão enviado como número JSON não perde dígitos) ----

class _Num:
    __slots__ = ("raw",)

    def __init__(self, raw: str) -> None:
        self.raw = raw


class _Obj:
    __slots__ = ("pairs",)

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        self.pairs = pairs


def _reject_constant(name: str) -> Any:
    raise ValueError(f"not JSON: {name}")


_MAX_PARSE_DEPTH = 512


def _nesting_too_deep(text: str) -> bool:
    """True when brackets outside strings nest deeper than _MAX_PARSE_DEPTH (the same cap as the Node port's reader)."""
    depth, in_string, escaped = 0, False, False
    for c in text:
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            if depth > _MAX_PARSE_DEPTH:
                return True
        elif c in "]}":
            depth -= 1
    return False


def _parse(text: str | bytes | bytearray) -> Any:
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8")
    if _nesting_too_deep(text):
        raise ValueError("JSON nested too deep")
    try:
        return json.loads(text, object_pairs_hook=_Obj, parse_int=_Num, parse_float=_Num, parse_constant=_reject_constant)
    except RecursionError:
        raise ValueError("JSON nested too deep") from None


def _from_value(value: Any, depth: int = 0) -> Any:
    if depth > 512:
        raise ValueError("value nested too deep")
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return _Num(str(value))
    if isinstance(value, float):
        return _Num(json.dumps(value, allow_nan=False))
    if isinstance(value, (list, tuple)):
        return [_from_value(v, depth + 1) for v in value]
    if isinstance(value, dict):
        return _Obj([(str(k), _from_value(v, depth + 1)) for k, v in value.items()])
    raise TypeError("not a JSON value")


class _WalkLimit(Exception):
    def __init__(self, finding: str) -> None:
        super().__init__(finding)
        self.finding = finding


class _Walk:
    """Percorre como o .NET: profundidade conferida ao entrar no nó, cada valor string conferido e redigido, nome de propriedade só conferido."""

    def __init__(self, findings: list[str]) -> None:
        self.findings = findings
        self.strings = 0
        self.injection = False

    def flag(self) -> None:
        self.injection = True
        _add(self.findings, "prompt_injection_suspected")

    def visit(self, node: Any, depth: int) -> str:
        if depth > MAX_JSON_DEPTH:
            raise _WalkLimit("json_too_deep")
        if isinstance(node, _Obj):
            out: dict[str, str] = {}
            for key, child in node.pairs:
                if looks_like_prompt_injection(key):
                    self.flag()
                out[key] = self.visit(child, depth + 1)
            return "{" + ",".join(f"{json.dumps(k, ensure_ascii=False)}:{v}" for k, v in out.items()) + "}"
        if isinstance(node, list):
            return "[" + ",".join(self.visit(child, depth + 1) for child in node) + "]"
        if isinstance(node, str):
            self.strings += 1
            if self.strings > MAX_JSON_STRINGS:
                raise _WalkLimit("json_too_large")
            if looks_like_prompt_injection(node):
                self.flag()
            return json.dumps(_redact(node, self.findings), ensure_ascii=False)
        if isinstance(node, _Num):
            # Um CPF, CNPJ ou cartão enviado como número JSON também é redigido (vira a string da redação).
            raw = node.raw
            if 11 <= len(raw) <= 19 and raw.isascii() and raw.isdigit():
                marked = _redact(raw, self.findings)
                if marked != raw:
                    return json.dumps(marked, ensure_ascii=False)
            return raw
        return "null" if node is None else ("true" if node else "false")


def inspect_llm_json(document: str | bytes | Any, enforce: bool = False) -> LlmGuardrailResult:
    """Confere um documento JSON: todo valor string em qualquer profundidade e todo nome de propriedade, para injeção; ``redacted_text`` é o
    mesmo documento com cada string redigida (nomes mantidos). ``document`` é o texto JSON (``str``/``bytes``; os números ficam como foram
    escritos) ou um valor já lido (``dict``/``list``; uma string solta é lida como texto JSON). Mais fundo que MAX_JSON_DEPTH ou com mais de
    MAX_JSON_STRINGS strings: recusado (``allowed`` False, ``redacted_text`` vazio). Texto que não é JSON levanta ValueError (o .NET recebe o
    documento já lido)."""
    root = _parse(document) if isinstance(document, (str, bytes, bytearray)) else _from_value(document)
    findings: list[str] = []
    walk = _Walk(findings)
    try:
        text = walk.visit(root, 0)
    except _WalkLimit as limit:
        _add(findings, limit.finding)
        return LlmGuardrailResult(False, walk.injection, findings, "")
    return LlmGuardrailResult(not (enforce and walk.injection), walk.injection, findings, text)


def evaluate_mcp_tool_call(tool_name: str | None, arguments: Any, allowed_tools: Iterable[str], enforce: bool = True) -> LlmGuardrailResult:
    """Plano 46 / W-B18: confere uma chamada de ferramenta MCP (``arguments`` de ``tools/call``, qualquer forma) contra a lista explícita de
    ferramentas (nome exato), percorre todo argumento e redige os dados pessoais antes da execução. Por padrão bloqueia injeção, como o .NET."""
    allowed = set(allowed_tools)
    if not isinstance(tool_name, str) or not tool_name.strip() or tool_name not in allowed:
        return LlmGuardrailResult(False, False, ["mcp_tool_not_allowed"], "")
    if arguments is None:
        return LlmGuardrailResult(True, False, [], "{}")
    return inspect_llm_json(arguments, enforce)

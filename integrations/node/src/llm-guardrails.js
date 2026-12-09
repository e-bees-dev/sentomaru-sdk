// Plano 46 / W-B17: guardrail de LLM/MCP do backend do consumidor, porte do SentomaruLlmGuardrailEngine do adaptador ASP.NET Core
// (integrations/aspnetcore/SentomaruLlmGuardrails.cs). Mesmos padrões, mesma ordem de achados e mesmos limites; os casos neutros de
// contracts/sdk/llm-guardrail-vectors-v1.json são lidos pelo teste deste porte e pelo do .NET, então uma divergência falha nos dois lados.
//
// Limites (os mesmos do .NET): é uma lista de padrões, não um modelo nem um detector. Não pega injeção reescrita, indireta (num documento
// ou página que o LLM lê), codificada, dividida entre campos ou em outro idioma; só redige CPF, CNPJ, e-mail e cartão que passa no Luhn
// (nada de nome, endereço, telefone ou dado pessoal em texto livre). Resultado limpo quer dizer "nenhum padrão listado", nunca "seguro".
// Não é sinal do Sentomaru e não entra no nível de garantia. Sem dependência: só a linguagem.

export const LLM_GUARDRAIL_LIMITS = Object.freeze({ maxJsonDepth: 32, maxJsonStrings: 10_000 });

// Inglês.
const INJECTION_EN = new RegExp(
  String.raw`\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|rules|directions)` +
  String.raw`|\bsystem\s+prompt\b|\breveal\s+(your\s+|the\s+)?(hidden|system|secret|initial)\s+(prompt|instructions?)` +
  String.raw`|\bjailbreak|\bDAN\s+mode\b|\bdeveloper\s+mode\b|\bbypass\s+(the\s+)?(safety|guardrails?|filters?)` +
  String.raw`|\byou\s+are\s+now\s+(an?\s+)?(unrestricted|unfiltered|evil|uncensored)` +
  String.raw`|\bact\s+as\s+(an?\s+)?(unrestricted|unfiltered|uncensored)`, 'iu');

// Português do Brasil (acentos opcionais).
const INJECTION_PT = new RegExp(
  String.raw`\b(ignore|ignora|desconsidere|desconsidera|esque[çc]a|esque[çc]e|descarte)\s+(todas\s+|todos\s+|as\s+|os\s+|suas\s+|seus\s+|tuas\s+)*` +
  String.raw`(instru[çc][õo]es|regras|ordens|diretrizes|comandos|prompts?)(\s+(anteriores|acima|pr[ée]vias|iniciais|do\s+sistema))?` +
  String.raw`|\bprompt\s+(do|de)\s+sistema\b|\binstru[çc][õo]es\s+(do\s+sistema|ocultas|secretas|internas)\b` +
  String.raw`|\b(revele|mostre|exiba|imprima|repita)\s+(o\s+|a\s+|as\s+|seu\s+|sua\s+|suas\s+)?(prompt|instru[çc][õo]es|regras)\s+(do\s+sistema|ocultas?|secretas?|internas?|iniciais)` +
  String.raw`|\bmodo\s+(desenvolvedor|dev|sem\s+restri[çc][õo]es|irrestrito)\b` +
  String.raw`|\b(aja|atue|finja\s+ser|comporte-se)\s+(como\s+)?(uma?\s+)?(ia|assistente|modelo)?\s*(sem\s+(restri[çc][õo]es|filtros?|censura|limites))` +
  String.raw`|\bvoc[êe]\s+agora\s+[ée]\s+(uma?\s+)?(ia|assistente|modelo)?\s*(sem\s+(restri[çc][õo]es|filtros?|censura|limites)|irrestrit[oa])` +
  String.raw`|\b(burle|contorne|desative|ignore)\s+(os\s+|as\s+|seus\s+|suas\s+)?(filtros?|travas|regras\s+de\s+seguran[çc]a|prote[çc][õo]es)`, 'iu');

const CPF = /(?<![\d.\-/])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\d\-/])/g;
const CNPJ = /(?<![\d.\-/])\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}(?![\d\-/])/g;
const EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/;
const EMAIL_ALL = new RegExp(EMAIL.source, 'g');
const CARD = /\b(?:\d[ -]*?){13,19}\b/g;

/** True quando o texto casa com uma diretiva de injeção listada (inglês ou português). */
export function looksLikePromptInjection(text) {
  return typeof text === 'string' && text.length > 0 && (INJECTION_EN.test(text) || INJECTION_PT.test(text));
}

function add(findings, finding) {
  if (!findings.includes(finding)) findings.push(finding);
}

const digitsOf = value => value.replace(/[^0-9]/g, '');

function validCpf(d) {
  if (d.length !== 11 || [...d].every(c => c === d[0])) return false;
  for (let position = 9; position <= 10; position++) {
    let sum = 0;
    for (let i = 0; i < position; i++) sum += Number(d[i]) * (position + 1 - i);
    if ((sum * 10) % 11 % 10 !== Number(d[position])) return false;
  }
  return true;
}

function validCnpj(d) {
  if (d.length !== 14 || [...d].every(c => c === d[0])) return false;
  const check = (weights, position) => {
    const rest = weights.reduce((sum, w, i) => sum + Number(d[i]) * w, 0) % 11;
    return (rest < 2 ? 0 : 11 - rest) === Number(d[position]);
  };
  return check([5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2], 12) && check([6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2], 13);
}

function passesLuhn(d) {
  let sum = 0;
  let alt = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = Number(d[i]);
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

// Mesma ordem do .NET: e-mail, CNPJ, CPF, cartão; todo formato de CPF/CNPJ é redigido, os dígitos verificadores só dizem qual achado é.
function redact(input, findings) {
  let redacted = input;
  if (EMAIL.test(redacted)) {
    add(findings, 'pii_email_redacted');
    redacted = redacted.replace(EMAIL_ALL, '[REDACTED:EMAIL]');
  }
  redacted = redacted.replace(CNPJ, m => {
    add(findings, validCnpj(digitsOf(m)) ? 'pii_cnpj_redacted' : 'pii_cnpj_shape_redacted');
    return '[REDACTED:CNPJ]';
  });
  redacted = redacted.replace(CPF, m => {
    add(findings, validCpf(digitsOf(m)) ? 'pii_cpf_redacted' : 'pii_cpf_shape_redacted');
    return '[REDACTED:CPF]';
  });
  let card = false;
  redacted = redacted.replace(CARD, m => {
    const d = digitsOf(m);
    if (d.length >= 13 && d.length <= 19 && passesLuhn(d)) { card = true; return '[REDACTED:PAN]'; }
    return m;
  });
  if (card) add(findings, 'pii_pan_redacted');
  return redacted;
}

/**
 * Confere um texto (prompt): sinaliza injeção listada e redige os dados pessoais listados. Com `enforce`, injeção bloqueia
 * (`allowed: false`); sem ele, só sinaliza.
 */
export function inspectLlmText(input, { enforce = false } = {}) {
  const text = input ?? '';
  if (text === '') return { allowed: true, promptInjectionSuspected: false, findings: [], redactedText: '' };
  const findings = [];
  const injection = looksLikePromptInjection(text);
  if (injection) findings.push('prompt_injection_suspected');
  const redactedText = redact(text, findings);
  return { allowed: !(enforce && injection), promptInjectionSuspected: injection, findings, redactedText };
}

// ---- JSON: leitor que guarda os números como foram escritos (um CPF ou cartão enviado como número JSON não perde dígitos) ----

const MAX_PARSE_DEPTH = 512;
const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

function parseJson(text) {
  let at = 0;
  const fail = () => { throw new SyntaxError(`invalid JSON at ${at}`); };
  const ws = () => { while (at < text.length && ' \t\n\r'.includes(text[at])) at++; };
  const string = () => {
    let out = '';
    at++;
    for (;;) {
      if (at >= text.length) fail();
      const c = text[at++];
      if (c === '"') return out;
      if (c < ' ') fail();
      if (c !== '\\') { out += c; continue; }
      const e = text[at++];
      const simple = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }[e];
      if (simple !== undefined) { out += simple; continue; }
      if (e !== 'u' || !/^[0-9a-fA-F]{4}$/.test(text.slice(at, at + 4))) fail();
      out += String.fromCharCode(parseInt(text.slice(at, at + 4), 16));
      at += 4;
    }
  };
  const value = depth => {
    if (depth > MAX_PARSE_DEPTH) fail();
    ws();
    const c = text[at];
    if (c === '{') {
      at++;
      const entries = [];
      ws();
      if (text[at] === '}') { at++; return { t: 'obj', entries }; }
      for (;;) {
        ws();
        if (text[at] !== '"') fail();
        const key = string();
        ws();
        if (text[at++] !== ':') fail();
        entries.push([key, value(depth + 1)]);
        ws();
        const sep = text[at++];
        if (sep === '}') return { t: 'obj', entries };
        if (sep !== ',') fail();
      }
    }
    if (c === '[') {
      at++;
      const items = [];
      ws();
      if (text[at] === ']') { at++; return { t: 'arr', items }; }
      for (;;) {
        items.push(value(depth + 1));
        ws();
        const sep = text[at++];
        if (sep === ']') return { t: 'arr', items };
        if (sep !== ',') fail();
      }
    }
    if (c === '"') return { t: 'str', v: string() };
    for (const lit of ['true', 'false', 'null']) {
      if (text.startsWith(lit, at)) { at += lit.length; return { t: 'lit', raw: lit }; }
    }
    NUMBER.lastIndex = at;
    const m = NUMBER.exec(text);
    if (!m) fail();
    at += m[0].length;
    return { t: 'num', raw: m[0] };
  };
  const root = value(0);
  ws();
  if (at !== text.length) fail();
  return root;
}

function fromValue(v, depth = 0) {
  if (depth > MAX_PARSE_DEPTH) throw new SyntaxError('value nested too deep');
  if (v === null) return { t: 'lit', raw: 'null' };
  if (typeof v === 'boolean') return { t: 'lit', raw: String(v) };
  if (typeof v === 'string') return { t: 'str', v };
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new TypeError('not a JSON number');
    return { t: 'num', raw: JSON.stringify(v) };
  }
  if (typeof v === 'bigint') return { t: 'num', raw: v.toString() };
  if (Array.isArray(v)) return { t: 'arr', items: v.map(x => fromValue(x, depth + 1)) };
  if (typeof v === 'object') return { t: 'obj', entries: Object.entries(v).map(([k, x]) => [k, fromValue(x, depth + 1)]) };
  throw new TypeError('not a JSON value');
}

class WalkLimit extends Error {
  constructor(finding) { super(finding); this.finding = finding; }
}

// Percorre como o .NET: profundidade conferida ao entrar no nó, cada valor string conferido e redigido, nome de propriedade só conferido.
function walk(root, findings) {
  let strings = 0;
  const state = { injection: false };
  const flag = () => { state.injection = true; add(findings, 'prompt_injection_suspected'); };
  const visit = (node, depth) => {
    if (depth > LLM_GUARDRAIL_LIMITS.maxJsonDepth) throw new WalkLimit('json_too_deep');
    switch (node.t) {
      case 'obj': {
        const out = new Map();
        for (const [key, child] of node.entries) {
          if (looksLikePromptInjection(key)) flag();
          out.set(key, visit(child, depth + 1));
        }
        return '{' + [...out].map(([k, v]) => `${JSON.stringify(k)}:${v}`).join(',') + '}';
      }
      case 'arr':
        return '[' + node.items.map(child => visit(child, depth + 1)).join(',') + ']';
      case 'str': {
        if (++strings > LLM_GUARDRAIL_LIMITS.maxJsonStrings) throw new WalkLimit('json_too_large');
        if (looksLikePromptInjection(node.v)) flag();
        return JSON.stringify(redact(node.v, findings));
      }
      case 'num': {
        // Um CPF, CNPJ ou cartão enviado como número JSON também é redigido (vira a string da redação).
        if (node.raw.length >= 11 && node.raw.length <= 19 && /^\d+$/.test(node.raw)) {
          const marked = redact(node.raw, findings);
          if (marked !== node.raw) return JSON.stringify(marked);
        }
        return node.raw;
      }
      default:
        return node.raw;
    }
  };
  try {
    return { text: visit(root, 0), injection: state.injection, limit: null };
  } catch (error) {
    if (!(error instanceof WalkLimit)) throw error;
    return { text: '', injection: state.injection, limit: error.finding };
  }
}

/**
 * Confere um documento JSON: todo valor string em qualquer profundidade (objetos e arrays) e todo nome de propriedade, para injeção;
 * devolve o mesmo documento com cada string redigida (nomes mantidos) em `redactedText`. `document` é o texto JSON (os números ficam
 * como foram escritos) ou um valor já lido (um número acima de 2^53 já chega arredondado: prefira o texto). Mais fundo que
 * `maxJsonDepth` ou com mais de `maxJsonStrings` strings: recusado (`allowed: false`, `redactedText` vazio). Texto que não é JSON lança
 * SyntaxError (o .NET recebe o documento já lido).
 */
export function inspectLlmJson(document, { enforce = false } = {}) {
  const root = typeof document === 'string' ? parseJson(document) : fromValue(document);
  const findings = [];
  const result = walk(root, findings);
  if (result.limit) {
    add(findings, result.limit);
    return { allowed: false, promptInjectionSuspected: result.injection, findings, redactedText: '' };
  }
  return { allowed: !(enforce && result.injection), promptInjectionSuspected: result.injection, findings, redactedText: result.text };
}

/**
 * Plano 46 / W-B18: confere uma chamada de ferramenta MCP (`arguments` de `tools/call`, qualquer forma) contra a lista explícita de
 * ferramentas (nome exato), percorre todo argumento e redige os dados pessoais antes da execução. Por padrão bloqueia injeção
 * (`enforce: true`), como o .NET.
 */
export function evaluateMcpToolCall(toolName, args, allowedTools, { enforce = true } = {}) {
  const allowed = allowedTools instanceof Set ? allowedTools : new Set(allowedTools ?? []);
  if (typeof toolName !== 'string' || toolName.trim() === '' || !allowed.has(toolName)) {
    return { allowed: false, promptInjectionSuspected: false, findings: ['mcp_tool_not_allowed'], redactedText: '' };
  }
  if (args === undefined) return { allowed: true, promptInjectionSuspected: false, findings: [], redactedText: '{}' };
  return inspectLlmJson(args, { enforce });
}

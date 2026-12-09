import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { LLM_GUARDRAIL_LIMITS, evaluateMcpToolCall, inspectLlmJson, inspectLlmText, looksLikePromptInjection } from '../src/index.js';

// Plano 46 / W-B17: os casos neutros que o .NET (SentomaruLlmGuardrailTests) e o Python também leem
// (contracts/sdk/llm-guardrail-vectors-v1.json); a saída esperada vem do motor .NET, então divergir aqui falha este teste.
const vectors = JSON.parse(readFileSync(new URL('../../../contracts/sdk/llm-guardrail-vectors-v1.json', import.meta.url), 'utf8'));

function assertJsonResult(actual, expected, name) {
  assert.equal(actual.allowed, expected.allowed, `${name}: allowed`);
  assert.equal(actual.promptInjectionSuspected, expected.promptInjectionSuspected, `${name}: injection`);
  assert.deepEqual(actual.findings, expected.findings, `${name}: findings`);
  if (expected.redacted === null) assert.equal(actual.redactedText, '', `${name}: nothing returned`);
  else assert.deepEqual(JSON.parse(actual.redactedText), expected.redacted, `${name}: redacted`);
}

test('the limits are the .NET ones', () => {
  assert.deepEqual({ ...LLM_GUARDRAIL_LIMITS }, vectors.limits);
});

test('inspectLlmText matches the shared vectors', () => {
  assert.ok(vectors.inspect.length >= 40);
  for (const c of vectors.inspect) {
    assert.deepEqual(inspectLlmText(c.input, { enforce: c.enforce }), c.expected, c.name);
    assert.equal(looksLikePromptInjection(c.input), c.expected.promptInjectionSuspected, c.name);
  }
});

test('inspectLlmJson matches the shared vectors', () => {
  for (const c of vectors.inspectJson) assertJsonResult(inspectLlmJson(c.input, { enforce: c.enforce }), c.expected, c.name);
});

test('evaluateMcpToolCall matches the shared vectors', () => {
  for (const c of vectors.mcpToolCall) {
    assertJsonResult(evaluateMcpToolCall(c.tool, c.arguments, c.allowedTools, { enforce: c.enforce }), c.expected, c.name);
  }
});

test('numbers keep every digit from the JSON text, and a parsed value gives the same result when it is safe', () => {
  const raw = inspectLlmJson('{"small":12345678901234567,"pan":4111111111111111}');
  assert.equal(raw.redactedText, '{"small":12345678901234567,"pan":"[REDACTED:PAN]"}');
  const c = vectors.inspectJson.find(v => v.name === 'nested strings, numbers and property names');
  assertJsonResult(inspectLlmJson(JSON.parse(c.input), { enforce: c.enforce }), c.expected, `${c.name} (value)`);
});

test('more strings than the limit is refused, the limit itself passes', () => {
  const many = n => JSON.stringify(Array.from({ length: n }, () => 'a'));
  assert.deepEqual(inspectLlmJson(many(LLM_GUARDRAIL_LIMITS.maxJsonStrings + 1)),
    { allowed: false, promptInjectionSuspected: false, findings: ['json_too_large'], redactedText: '' });
  assert.equal(inspectLlmJson(many(LLM_GUARDRAIL_LIMITS.maxJsonStrings)).allowed, true);
});

test('text that is not JSON throws instead of passing', () => {
  for (const bad of ['', '{', '{"a":1,}', '[1 2]', 'NaN', "{'a':1}", '{"a":"\u0001"}', '[' .repeat(600) + ']'.repeat(600)]) {
    assert.throws(() => inspectLlmJson(bad), SyntaxError, JSON.stringify(bad.slice(0, 20)));
  }
});

test('an MCP call without arguments is an empty object, as in .NET', () => {
  assert.deepEqual(evaluateMcpToolCall('t', undefined, ['t']), { allowed: true, promptInjectionSuspected: false, findings: [], redactedText: '{}' });
});

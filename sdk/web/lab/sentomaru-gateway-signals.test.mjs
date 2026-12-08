import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readGatewaySignals, declaredFamily, SCHEMA } from './sentomaru-gateway-signals.mjs';

const CHROME = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36';
const FIREFOX = 'Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0';
const SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15';
const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1';
const fetchMeta = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'navigate', 'accept-language': 'pt-BR,pt;q=0.9' };
const JA4_VALUE = 't13d1516h2_8daaf6152771_02713d6af862';

test('off unless enabled is exactly true', () => {
  assert.equal(readGatewaySignals(), null);
  assert.equal(readGatewaySignals({ enabled: 'true', headers: { 'user-agent': CHROME } }), null);
});

test('the declared family is one of three or null', () => {
  assert.deepEqual(declaredFamily(CHROME), { family: 'chromium', major: 149 });
  assert.deepEqual(declaredFamily(FIREFOX), { family: 'firefox', major: 151 });
  assert.deepEqual(declaredFamily(SAFARI), { family: 'safari', major: 26 });
  assert.deepEqual(declaredFamily(IPHONE), { family: 'safari', major: 18 });
  assert.equal(declaredFamily('curl/8.4.0'), null);
  assert.equal(declaredFamily(undefined), null);
});

test('S5 is false for coherent headers of each family', () => {
  const coherent = [
    { 'user-agent': CHROME, 'sec-ch-ua': '"Chromium";v="149"', ...fetchMeta },
    { 'user-agent': FIREFOX, ...fetchMeta },
    { 'user-agent': SAFARI, ...fetchMeta },
  ];
  for (const headers of coherent) assert.equal(readGatewaySignals({ enabled: true, headers }).signals.s5, false, headers['user-agent']);
});

test('S5 is true when the headers contradict the declared family', () => {
  const incoherent = [
    { 'user-agent': CHROME, ...fetchMeta },                                  // Chrome without its client hint
    { 'user-agent': FIREFOX, 'sec-ch-ua': '"Chromium";v="149"', ...fetchMeta }, // Firefox with a Chromium hint
    { 'user-agent': SAFARI, 'accept-language': 'pt-BR' },                     // modern Safari without Fetch Metadata
    { 'user-agent': CHROME, 'sec-ch-ua': '"Chromium";v="149"', 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate' }, // no Accept-Language
  ];
  for (const headers of incoherent) assert.equal(readGatewaySignals({ enabled: true, headers }).signals.s5, true, JSON.stringify(headers));
});

test('S5 is null without headers or with an agent outside the three families', () => {
  assert.equal(readGatewaySignals({ enabled: true }).signals.s5, null);
  assert.equal(readGatewaySignals({ enabled: true, headers: { 'user-agent': 'curl/8.4.0', ...fetchMeta } }).signals.s5, null);
});

test('headers as ordered pairs keep the first value of a repeated name, in any case', () => {
  const headers = [['User-Agent', CHROME], ['Sec-CH-UA', '"Chromium"'], ['Sec-Fetch-Site', 'none'], ['Sec-Fetch-Mode', 'navigate'], ['Accept-Language', 'pt-BR'], ['user-agent', 'curl/8']];
  assert.equal(readGatewaySignals({ enabled: true, headers }).signals.s5, false);
});

test('S6 stays null unless the consumer terminates TLS, the JA4 is well formed and the table has the family', () => {
  const headers = { 'user-agent': CHROME };
  const table = { chromium: ['t13d1516h2'] };
  assert.equal(readGatewaySignals({ enabled: true, headers, ja4: JA4_VALUE, ja4Table: table }).signals.s6, null);
  assert.equal(readGatewaySignals({ enabled: true, headers, tlsTerminatedHere: true, ja4: JA4_VALUE }).signals.s6, null);
  assert.equal(readGatewaySignals({ enabled: true, headers, tlsTerminatedHere: true, ja4: 'not-a-ja4', ja4Table: table }).signals.s6, null);
  assert.equal(readGatewaySignals({ enabled: true, headers, tlsTerminatedHere: true, ja4: JA4_VALUE, ja4Table: table }).signals.s6, false);
  assert.equal(readGatewaySignals({ enabled: true, headers, tlsTerminatedHere: true, ja4: JA4_VALUE, ja4Table: { chromium: ['t13d0000h2'] } }).signals.s6, true);
});

test('S7 is a closed band of the rate in a short window, or null', () => {
  const band = rhythm => readGatewaySignals({ enabled: true, rhythm }).signals.s7;
  assert.equal(band({ count: 5, windowSeconds: 60 }), 'baixo');
  assert.equal(band({ count: 30, windowSeconds: 60 }), 'medio');
  assert.equal(band({ count: 20, windowSeconds: 10 }), 'alto');
  assert.equal(band({ count: 5, windowSeconds: 0 }), null);
  assert.equal(band({ count: 5, windowSeconds: 301 }), null);
  assert.equal(band({ count: -1, windowSeconds: 60 }), null);
  assert.equal(band(undefined), null);
});

test('the result carries only the schema, the version and three values: nothing from the input', () => {
  const result = readGatewaySignals({ enabled: true, headers: { 'user-agent': CHROME, 'x-forwarded-for': '203.0.113.9', ...fetchMeta }, tlsTerminatedHere: true, ja4: JA4_VALUE, ja4Table: { chromium: ['t13d1516h2'] }, rhythm: { count: 3, windowSeconds: 60 } });
  assert.deepEqual(Object.keys(result), ['schema', 'reader', 'signals']);
  assert.deepEqual(Object.keys(result.signals), ['s5', 's6', 's7']);
  assert.equal(result.schema, SCHEMA);
  const text = JSON.stringify(result);
  for (const leaked of ['Mozilla', '203.0.113.9', 't13d', 'pt-BR', 'same-origin']) assert.ok(!text.includes(leaked), leaked);
});

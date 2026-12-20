// Laboratorio de eventos (Capacitor e Cordova): TODA a logica do roteiro, sem DOM e sem plugin. Fonte unica em
// sdk/capacitor/example/public/lab-core.js; a copia do Cordova (sdk/cordova/example/www/js/lab-core.js) e igual byte a byte
// (um teste compara). UMD: <script> no WebView (window.SentomaruLabCore) e require() nos testes.
//
// Regras (docs/sdk/lab-eventos-especificacao-2026-11-18.md):
//  - so HML: qualquer outro `environment` e recusado ANTES de falar com o SDK;
//  - o log leva so NOMES e RESULTADOS: nunca valor de sinal, sessionId, chave, assinatura, cabecalho assinado, desafio ou token;
//  - uma linha por botao: `SentomaruLab <botao> OK|ERRO <codigo>|HTTP <status> [detalhe curto]`.
// O SDK (`sdk`) e a fachada tipada (createSentomaru) ou window.Sentomaru; `http`, `files` e `config` sao injetados para o teste
// rodar sem aparelho, sem rede e sem plugin.
'use strict';
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SentomaruLabCore = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  const TAG = 'SentomaruLab';
  const SMOKE_TAG = 'SentomaruSmoke';
  const LAB_ENVIRONMENT = 'hml';
  const LAB_APP_ID = 'br.com.ebees.sentomaru.lab';
  const SIGNALS_HEADER = 'x-sentomaru-signals';
  const ZERO_SIGNER = '0'.repeat(64);
  const SEALED_KEY = 'lab_sealed'; // ativo selado do app de teste; `sealedKey` no lab-config.json troca
  const REQUIRED_CONFIG = ['organization', 'app', 'environment', 'enrollmentUrl', 'allowedHost', 'challengeUrl', 'labBase', 'demoUser'];
  // Escopos do HML (um por plataforma); o app e o mesmo (br.com.ebees.sentomaru.lab).
  const SCOPES = {
    android: { organization: 'poc-eval', app: 'lab-android', base: 'https://exemplos-hml.sentomaru.com.br/android' },
    ios: { organization: 'poc-eval', app: 'lab-ios', base: 'https://exemplos-hml.sentomaru.com.br/ios' },
  };
  // Subconjunto offline do contrato que o script de aparelho le (ops/devices/a9-d22-hibridos.sh).
  const SMOKE_METHODS = ['initialize', 'state', 'collectSignals', 'collectSignalsSnapshot', 'sessionId'];
  // A fumaca nao fala com servidor: se o app nao tem lab-config.json, ela inicializa com estes valores de exemplo.
  const SMOKE_FALLBACK_CONFIG = Object.freeze({
    organization: 'org.example', app: 'lab.example', environment: 'hml',
    enrollmentUrl: 'https://api.hml.example/v1/org.example/lab.example/hml/installations', allowedHost: 'api.hml.example',
    challengeUrl: 'https://api.hml.example/integrity/challenges', labBase: 'https://api.hml.example/lab', demoUser: 'lab',
  });

  // ---- Redator: rede de seguranca final. Qualquer sequencia que PARECA segredo vira [oculto] antes de ir ao log. ---------
  const SECRET_PATTERNS = [
    /\bBearer\s+\S+/gi,
    /\b(?:sig|sess|session|token|key|secret|signature)[\w-]*\s*[:=]\s*\S+/gi,
    /[A-Za-z0-9+/_-]{32,}={0,2}/g, // base64/hex/uuid sem hifen: sessionId, chave, assinatura, digest, token, desafio
    /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, // uuid
  ];
  function redact(text) {
    let out = String(text);
    for (const p of SECRET_PATTERNS) out = out.replace(p, '[oculto]');
    return out;
  }

  // ---- Configuracao ----------------------------------------------------------------------------------------------------
  /** Devolve `{ok:true, config}` ou `{ok:false, reason}`. So HML; nada de segredo na mensagem. */
  function validateConfig(raw, platform) {
    if (!raw || typeof raw !== 'object') return { ok: false, reason: 'sem lab-config.json' };
    if (raw.environment !== LAB_ENVIRONMENT) return { ok: false, reason: 'RECUSADO: o laboratorio so roda em hml (ambiente diferente de hml)' };
    // Escopo cruzado: um build Android com o escopo do iOS (ou o contrario) mediria a plataforma errada. So os escopos reais
    // (lab-android/lab-ios e as bases /android e /ios) sao conferidos; valores de exemplo passam.
    if (platform === 'android' || platform === 'ios') {
      const other = SCOPES[platform === 'ios' ? 'android' : 'ios'];
      // `app` do outro escopo ou variante dele (`lab-ios-capacitor`, escopo proprio do Capacitor iOS no HML, B6): conta como o outro.
      const sameApp = (a) => typeof a === 'string' && (a === other.app || a.indexOf(other.app + '-') === 0);
      const crossed = [sameApp(raw.app), typeof raw.labBase === 'string' && (raw.labBase.replace(/\/+$/, '') === other.base || raw.labBase.indexOf(other.base + '-') === 0),
        typeof raw.enrollmentUrl === 'string' && (raw.enrollmentUrl.indexOf('/' + other.organization + '/' + other.app + '/') >= 0 ||
          raw.enrollmentUrl.indexOf('/' + other.organization + '/' + other.app + '-') >= 0)];
      if (crossed.some(Boolean)) return { ok: false, reason: 'RECUSADO: configuracao do escopo ' + other.app + ' num app ' + platform };
    }
    for (const k of REQUIRED_CONFIG) {
      if (typeof raw[k] !== 'string' || raw[k].length === 0) return { ok: false, reason: 'campo ausente: ' + k };
    }
    for (const k of ['enrollmentUrl', 'challengeUrl', 'labBase']) {
      if (!/^https:\/\//.test(raw[k])) return { ok: false, reason: k + ' precisa ser https' };
    }
    const base = raw.enrollmentUrl.endsWith('/installations') ? raw.enrollmentUrl.slice(0, -'/installations'.length) : raw.enrollmentUrl;
    return {
      ok: true,
      config: {
        organization: raw.organization, app: raw.app, environment: raw.environment, enrollmentUrl: raw.enrollmentUrl,
        allowedHost: raw.allowedHost, challengeUrl: raw.challengeUrl, labBase: raw.labBase.replace(/\/+$/, ''), demoUser: raw.demoUser,
        operation: typeof raw.operation === 'string' && raw.operation ? raw.operation : 'lab_basica',
        signedUrl: typeof raw.signedUrl === 'string' && raw.signedUrl ? raw.signedUrl : raw.labBase.replace(/\/+$/, '') + '/basica',
        renewalUrl: base + '/sessions', reattestationChallengeUrl: base + '/reattestations/challenges',
        reattestationSubmitUrl: base + '/reattestations',
        playIntegrityCloudProjectNumber: typeof raw.playIntegrityCloudProjectNumber === 'number' ? raw.playIntegrityCloudProjectNumber : undefined,
        expectedSignerDigest: typeof raw.expectedSignerDigest === 'string' && /^[0-9a-fA-F:]{64,95}$/.test(raw.expectedSignerDigest) ? raw.expectedSignerDigest : null,
        sealedKey: typeof raw.sealedKey === 'string' && raw.sealedKey ? raw.sealedKey : SEALED_KEY,
        autorun: raw.autorun === 'auto' || raw.autorun === 'policy' ? raw.autorun : null,
      },
    };
  }

  // ---- Disparo sem toque: URL (sentomarulab://lab?mode=auto|policy), query (?labmode=policy) ou flag (-labauto/-labpolicy) -----
  function parseLaunchMode(input) {
    if (typeof input !== 'string' || input === '') return null;
    if (/(^|\s)-labpolicy(\s|$)/.test(input)) return 'policy';
    if (/(^|\s)-labauto(\s|$)/.test(input)) return 'auto';
    const m = /[?&](?:mode|labmode)=(auto|policy)(?:&|#|$)/.exec(input);
    return m ? m[1] : null;
  }

  // Reset antes do roteiro (equivale ao -labreset do lab nativo iOS): URL `sentomarulab://lab?mode=policy&reset=1` ou flag `-labreset`.
  // Apaga a identidade herdada (no iPhone o Keychain sobrevive a desinstalacao) e o roteiro inscreve de novo.
  function parseLaunchReset(input) {
    if (typeof input !== 'string' || input === '') return false;
    return /(^|\s)-labreset(\s|$)/.test(input) || /[?&]reset=(?:1|true)(?:&|#|$)/.test(input);
  }

  // Versao do SO lida do user agent do WebView (sem plugin extra): "Android 15" ou "iOS 18.1". So o numero, nada do aparelho.
  function osVersionOf(ua) {
    const s = typeof ua === 'string' ? ua : '';
    let m = /Android (\d+(?:\.\d+)*)/.exec(s); if (m) return 'Android ' + m[1];
    m = /OS (\d+(?:_\d+)*) like Mac OS X/.exec(s); if (m) return 'iOS ' + m[1].replace(/_/g, '.');
    return 'desconhecida';
  }

  // Versao real do SO, lida do snapshot de sinais do proprio SDK (observacao `os_version`: `release`, e `platform` no iOS), sem
  // plugin extra. O user agent do WebView congela a versao (iOS 18.7 num iPhone com 27.2.1; Android 10 em versoes novas).
  // So o numero e a plataforma; null quando o snapshot nao traz uma versao textual curta.
  function osVersionFromSnapshot(snap, platform) {
    const obs = (snap && snap.observations) || [];
    const o = obs.filter(function (x) { return x && x.capabilityId === 'os_version' && x.state === 'DETECTED'; })[0];
    const rel = o && o.data ? o.data.release : undefined;
    if (typeof rel !== 'string' || !/^[0-9][0-9A-Za-z._-]{0,19}$/.test(rel)) return null;
    return (platform === 'ios' ? 'iOS ' : 'Android ') + rel;
  }

  // Valor de um campo da concessao so se for texto curto de estado (nome de enum), nunca um valor de segredo.
  function statusOf(grant, key) {
    const v = grant ? grant[key] : undefined;
    return typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,40}$/.test(v) ? v : (v === undefined ? 'ausente' : 'nao-textual');
  }

  // `primeiraAdmissao` da resposta da rota repetivel (E08a/E08b): so o booleano, no corpo ou num objeto de primeiro nivel; sem o campo,
  // diz que nao veio (nunca inventa o valor esperado).
  function admissionOf(text) {
    let body;
    try { body = JSON.parse(text); } catch (_) { return ' primeiraAdmissao=corpo-nao-json'; }
    const find = function (o) { return o && typeof o === 'object' && typeof o.primeiraAdmissao === 'boolean' ? o.primeiraAdmissao : undefined; };
    let v = find(body);
    if (v === undefined && body && typeof body === 'object') for (const k of Object.keys(body)) { v = find(body[k]); if (v !== undefined) break; }
    return ' primeiraAdmissao=' + (v === undefined ? 'ausente-no-corpo' : String(v));
  }

  // ---- Cabecalho x-sentomaru-signals ------------------------------------------------------------------------------------
  // Montado pelo facade (`sdk.signalsHeader({rasp, expectedSignerDigests})`: Capacitor `signalsHeader(Sentomaru, ...)` de
  // sdk/capacitor/src/signals.ts, Cordova `window.Sentomaru.signalsHeader`); o laboratorio so o passa em `optional` do `sign`.

  // ---- Botoes ----------------------------------------------------------------------------------------------------------
  // `calls`: o que o botao chama no facade (a tabela de docs/sdk/lab-eventos-especificacao-2026-11-18.md, secao 5), na ordem. O teste
  // roda cada botao com um facade falso e exige que as chamadas batam com esta tabela.
  const GROUPS = [
    {
      id: 'ciclo', title: 'Ciclo de vida', buttons: [
        { id: 'init', log: 'Inicializar', label: 'Inicializar', calls: ['initialize', 'collectSignalsSnapshot'] },
        { id: 'state', log: 'Estado', label: 'Estado / motivo de re-enroll', calls: ['state', 'reenrollmentReason'] },
        { id: 'enroll', log: 'Enroll', label: 'Enroll (desafio)', calls: ['enroll'] },
        { id: 'rotate', log: 'Rotacionar chave', label: 'Rotacionar chave', calls: ['rotate'] },
        { id: 'renew', log: 'Renovar sessao', label: 'Renovar sessão', calls: ['renewSession'] },
        { id: 'reattestDue', log: 'Reatestacao devida', label: 'Reatestação devida?', calls: ['reattestationDue'] },
        { id: 'reset', log: 'Resetar', label: 'Resetar (apaga o estado)', calls: ['reset'] },
        { id: 'all', log: 'Roteiro completo', label: 'Executar roteiro completo', calls: [] },
        { id: 'policy', log: 'Eventos das politicas', label: 'Executar TODOS os eventos das políticas', calls: [] },
        { id: 'smoke', log: 'Fumaca D22', label: 'Executar fumaça D22', calls: SMOKE_METHODS },
      ],
    },
    {
      id: 'sinais', title: 'Sinais do aparelho (root/jailbreak, depurador, emulador, hook)', buttons: [
        { id: 'signals', log: 'Coletar sinais', label: 'Coletar sinais', calls: ['collectSignals'] },
        { id: 'snapRasp', log: 'Snapshot RASP', label: 'Snapshot com RASP', calls: ['collectSignalsSnapshot'] },
        { id: 'snapWrong', log: 'Snapshot assinatura trocada', label: 'Snapshot: assinatura do app trocada (simula repack)', calls: ['collectSignalsSnapshot'] },
      ],
    },
    {
      id: 'assinadas', title: 'Requisições assinadas (o servidor decide)', buttons: [
        { id: 'signedOk', log: 'POST assinado valido', label: 'POST assinado válido', calls: ['sign'] },
        { id: 'tamper', log: 'Corpo adulterado', label: 'Corpo adulterado após assinar', calls: [] },
        { id: 'replay', log: 'Replay', label: 'Repetir a mesma requisição (replay)', calls: [] },
        { id: 'burst', log: 'Rajada 20', label: 'Rajada de 20 assinadas', calls: ['sign'] },
        { id: 'wrongHost', log: 'Outro host', label: 'Assinar para outro host (fora da lista)', calls: ['sign'] },
      ],
    },
    {
      // Utilitarios: metodos do contrato sem evento de politica (fora de E01-E15 e do roteiro completo). So nomes e tamanhos no log, nunca o conteudo.
      id: 'utilitarios', title: 'Utilitários (fora dos eventos E01–E15)', buttons: [
        { id: 'sealedConfig', log: 'Selado: configurar', label: 'Selado: configurar (sem texto simples)', calls: ['sealedConfigure'] },
        { id: 'sealedLoad', log: 'Selado: bytes', label: 'Selado: ler bytes', calls: ['sealedLoad'] },
        { id: 'sealedStr', log: 'Selado: texto', label: 'Selado: ler texto', calls: ['sealedString'] },
        { id: 'reattestIfDue', log: 'Reatestar se devido', label: 'Reatestar se devido', calls: ['reattestIfDue'] },
      ],
    },
  ];

  const ALL_STEPS = ['init', 'state', 'enroll', 'state', 'signals', 'snapRasp', 'snapWrong', 'renew', 'reattestDue', 'signedOk', 'tamper', 'replay', 'burst', 'wrongHost', 'rotate'];

  function createLab(deps) {
    const sdk = deps.sdk;
    const http = deps.http; // { post(url, headers, bodyText) -> Promise<{status, text}> }  (nunca rejeita por status HTTP)
    const framework = deps.framework || 'capacitor';
    const platform = deps.platform === 'ios' ? 'ios' : 'android';
    const sink = deps.sink || function () {};   // (linha) -> void: console, tela
    const files = deps.files || null;           // { append(linha) -> Promise }: lab.log no armazenamento do app
    const now = deps.now || function () { return new Date(); };
    const rawConfig = deps.config;
    const encoder = new TextEncoder();

    const verdict = validateConfig(rawConfig, platform);
    let cfg = verdict.ok ? verdict.config : null;
    let busy = false;
    let initialized = false;
    let last = null;       // { body, headers }  ultima assinada valida (para adulterar/repetir)
    let lastCode = '';
    let lastAdmission = '';
    let writes = Promise.resolve();

    function emit(line) {
      const safe = redact(line);
      try { sink(safe); } catch (_) { /* o sink nunca derruba o roteiro */ }
      if (files) writes = writes.then(function () { return files.append(now().toISOString() + ' ' + safe + '\n'); }).catch(function () { /* arquivo e conveniencia */ });
    }
    function line(button, status, detail) { emit(TAG + ' ' + button + ' ' + status + (detail ? ' ' + detail : '')); }
    function smokeLine(text) { try { sink(SMOKE_TAG + ': ' + text); } catch (_) { /* idem */ } }

    function need() {
      if (!cfg) throw labError('ConfigurationError', verdict.reason);
      return cfg;
    }
    function sealedKey() { return need().sealedKey; }
    function labError(code, message) { const e = new Error(message || code); e.code = code; return e; }
    function codeOf(e) { return e && typeof e.code === 'string' ? e.code : (e && e.name) || 'Error'; }
    // 28/11: o bridge acrescenta ` attestation-reason=<token>` (so no 422 hardware-not-proven) e ` server-code=<codigo>` (sempre por ultimo)
    // a mensagem de ServerRejected; o lab imprime so esses dois tokens limitados, nunca texto livre do servidor.
    function rejectionDetail(m) {
      const out = [];
      const a = /(?:^|\s)attestation-reason=([a-z][a-z0-9_]{2,63})(?=\s|$)/.exec(m);
      if (a) out.push('attestation-reason=' + a[1]);
      const c = /(?:^|\s)server-code=([a-z][a-z0-9-]{2,63})$/.exec(m);
      if (c) out.push('server-code=' + c[1]);
      return out.join(' ');
    }

    // ---- HTTP -----------------------------------------------------------------------------------------------------------
    function textBody(obj) { return JSON.stringify(obj); } // corpos so com [A-Za-z0-9_-]: JSON.stringify(JSON.parse(x)) === x
    async function postRaw(url, headers, bodyText) {
      const reply = await http.post(url, headers, bodyText);
      const m = /"code"\s*:\s*"([A-Za-z0-9_:.-]{1,60})"/.exec((reply && reply.text) || '');
      lastCode = m ? ' [' + m[1] + ']' : '';
      lastAdmission = admissionOf(reply && reply.text);
      return reply ? reply.status : 0;
    }
    function baseHeaders() { return { 'Content-Type': 'application/json', 'X-Demo-User': need().demoUser }; }

    // O desafio vem de POST challengeUrl e e um OBJETO no bridge nativo (uma string nunca e valida).
    async function fetchChallenge() {
      const c = need();
      const reply = await http.post(c.challengeUrl, baseHeaders(), '{}');
      if (!reply || (reply.status !== 201 && reply.status !== 200)) throw labError('ChallengeHttp', 'desafio HTTP ' + (reply && reply.status));
      let body;
      try { body = JSON.parse(reply.text); } catch (_) { throw labError('ChallengeInvalid', 'resposta do desafio nao e JSON'); }
      const expires = typeof body.expiresAt === 'number' ? body.expiresAt : Date.parse(body.expiresAt);
      if (typeof body.challengeId !== 'string' || typeof body.challenge !== 'string' || typeof body.attestationChallenge !== 'string' || !Number.isFinite(expires)) {
        throw labError('ChallengeInvalid', 'resposta do desafio incompleta');
      }
      return { id: body.challengeId, token: body.challenge, expiresAtEpochMs: expires, attestationChallengeB64: body.attestationChallenge };
    }

    // ---- Passos (cada um devolve o detalhe de sucesso, ou {http, detail}; excecao vira ERRO) --------------------------
    const impl = {
      async init() {
        // Regra do laboratorio: so HML. Recusado aqui, antes de qualquer chamada ao SDK.
        const c = need();
        await sdk.initialize({
          organization: c.organization, app: c.app, environment: c.environment, enrollmentUrl: c.enrollmentUrl, allowedHosts: [c.allowedHost],
          renewalUrl: c.renewalUrl, reattestationChallengeUrl: c.reattestationChallengeUrl, reattestationSubmitUrl: c.reattestationSubmitUrl,
          reattestationMinIntervalSeconds: 60, playIntegrityCloudProjectNumber: c.playIntegrityCloudProjectNumber,
        });
        initialized = true;
        let os = null;
        try { os = osVersionFromSnapshot(await sdk.collectSignalsSnapshot(), platform); } catch (e) { os = null; }
        // Sem o valor nativo, cai no user agent e avisa que ele e congelado (nunca o numero do UA sem aviso).
        if (os === null) os = osVersionOf(deps.userAgent !== undefined ? deps.userAgent : (typeof navigator !== 'undefined' ? navigator.userAgent : '')) + ' (do user agent do WebView, congelado)';
        return 'ambiente ' + framework + '/' + platform + ' ' + os;
      },
      async state() {
        const st = await sdk.state();
        const why = await sdk.reenrollmentReason();
        return 'estado ' + st + (why ? ' (motivo de re-enroll: ' + why + ')' : '');
      },
      async enroll() {
        const grant = await sdk.enroll({ challenge: await fetchChallenge() });
        return 'campos da concessao: ' + Object.keys(grant || {}).join(',') + '; hardwareStatus=' + statusOf(grant, 'hardwareStatus') + '; attestationStatus=' + statusOf(grant, 'attestationStatus');
      },
      async rotate() {
        const grant = await sdk.rotate({ challenge: await fetchChallenge() });
        return 'campos: ' + Object.keys(grant || {}).join(',');
      },
      async renew() { await sdk.renewSession(); return ''; },
      async reattestDue() { return String(await sdk.reattestationDue()); },
      async reset() { await sdk.reset(); return 'proximo enroll cria identidade nova'; },
      // Utilitarios. A chave e o nome de um ativo selado do app (config `sealedKey`, padrao SEALED_KEY); o conteudo nunca vai ao log.
      async sealedConfig() { await sdk.sealedConfigure({ allowPlainFallback: false }); return 'configurado, sem fallback em texto simples'; },
      async sealedLoad() { const b = await sdk.sealedLoad(sealedKey()); return (b && typeof b.length === 'number' ? b.length : 0) + ' bytes'; },
      async sealedStr() { const t = await sdk.sealedString(sealedKey()); return 'texto de ' + (typeof t === 'string' ? t.length : 0) + ' caracteres'; },
      async reattestIfDue() { const r = await sdk.reattestIfDue(); return 'resultado ' + ((r && r.outcome) || 'desconhecido') + (r && r.outcome === 'notNow' ? ' (' + r.reason + ')' : r && r.outcome === 'refused' ? ' (' + r.code + ')' : ''); },
      async signals() { const l = await sdk.collectSignals(); return (Array.isArray(l) ? l.length : 0) + ' item(ns)'; },
      async snapRasp() {
        const r = await sdk.collectSignalsSnapshot({ rasp: true });
        return 'campos: ' + Object.keys(r || {}).join(',') + '; ' + ((r && r.observations) || []).length + ' observacoes';
      },
      async snapWrong() {
        const r = await sdk.collectSignalsSnapshot({ rasp: true, expectedSignerDigests: [ZERO_SIGNER] });
        // so o ESTADO do sinal (nome e estado, nunca o digest): mostra se o SDK marcou a divergencia (Android: DETECTED) ou nao
        const obs = (r && r.observations) || [];
        const sig = obs.filter(function (o) { return o && o.capabilityId === 'app_signing_digest'; })[0];
        return 'campos: ' + Object.keys(r || {}).join(',') + '; ' + obs.length + ' observacoes; app_signing_digest=' + (sig ? String(sig.state) : 'ausente') + ' (Android: deve divergir; iOS: UNSUPPORTED)';
      },
      async signedOk() {
        const c = need();
        const body = textBody({ lab: 'ok' });
        const headers = await signRequest(c.signedUrl, body, c.operation, {});
        last = { body: body, headers: headers };
        const status = await postRaw(c.signedUrl, Object.assign(baseHeaders(), headers), body);
        return { http: status, detail: 'cabecalhos: ' + Object.keys(headers).join(',') };
      },
      async tamper() {
        const c = need();
        if (!last) return { skip: 'Rode antes o POST assinado valido.' };
        const status = await postRaw(c.signedUrl, Object.assign(baseHeaders(), last.headers), textBody({ lab: 'ADULTERADO' }));
        return { http: status, detail: 'corpo adulterado com a assinatura antiga (esperado: recusa)' };
      },
      async replay() {
        const c = need();
        if (!last) return { skip: 'Rode antes o POST assinado valido.' };
        const status = await postRaw(c.signedUrl, Object.assign(baseHeaders(), last.headers), last.body);
        return { http: status, detail: 'mesma requisicao reenviada (esperado: recusa por repeticao)' };
      },
      async burst() { return burst(need().signedUrl, need().operation); },
      async wrongHost() {
        try { await sdk.sign({ method: 'POST', targetUri: 'https://example.com/lab', operation: need().operation, body: encoder.encode('{}') }); }
        catch (e) { return 'recusado antes de assinar: ' + codeOf(e) + ' (esperado: HostNotAllowed)'; }
        return 'assinou (inesperado)';
      },
    };

    // Assina a requisicao (e, se pedido, anexa x-sentomaru-signals em `optional`: coberto pela assinatura e enviado igual).
    async function signRequest(url, bodyText, operation, extra, withSignals, wrongSigner, operationId) {
      const optional = Object.assign({}, extra || {});
      if (operationId) optional['x-sentomaru-operation-id'] = operationId;
      let signals = null;
      if (withSignals) {
        if (typeof sdk.signalsHeader !== 'function') throw labError('ChannelError', 'o facade nao tem signalsHeader');
        // Com `expectedSignerDigest` no lab-config, os sinais normais levam `app_signer_mismatch` (o digest real do APK): uma politica que cita
        // esse sinal nao devolve SIGNALS_MISSING em operacao sensivel (E06/E07). Sem ele, so o RASP.
        const expected = wrongSigner ? [ZERO_SIGNER] : (need().expectedSignerDigest ? [need().expectedSignerDigest] : null);
        signals = await sdk.signalsHeader(expected ? { rasp: true, expectedSignerDigests: expected } : { rasp: true });
        optional[SIGNALS_HEADER] = signals;
      }
      const reply = await sdk.sign({ method: 'POST', targetUri: url, operation: operation, body: encoder.encode(bodyText), optional: Object.keys(optional).length ? optional : undefined });
      const headers = {};
      for (const k of Object.keys(reply || {})) {
        const v = reply[k];
        if (typeof v !== 'string' || /[\r\n]/.test(v) || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(k)) throw labError('ChannelError', 'resposta nativa de sign com cabecalho invalido');
        headers[k] = v;
      }
      if (signals) headers[SIGNALS_HEADER] = signals;
      if (operationId) headers['x-sentomaru-operation-id'] = operationId;
      return headers;
    }

    async function burst(url, operation) {
      let ok = 0, no = 0;
      for (let i = 0; i < 20; i++) {
        const body = textBody({ lab: 'burst' + i });
        const headers = await signRequest(url, body, operation, {});
        const s = await postRaw(url, Object.assign(baseHeaders(), headers), body);
        if (s >= 200 && s < 300) ok++; else no++;
      }
      return ok + ' aceitas, ' + no + ' recusadas';
    }

    // ---- Executor de botao -----------------------------------------------------------------------------------------------
    async function step(logName, fn) {
      lastCode = '';
      try {
        const r = await fn();
        if (r && typeof r === 'object' && r.skip) { line(logName, 'OK', r.skip); return { ok: true }; }
        if (r && typeof r === 'object' && typeof r.http === 'number') { line(logName, 'HTTP ' + r.http + lastCode, r.detail); return { ok: true, http: r.http }; }
        line(logName, 'OK', typeof r === 'string' ? r : '');
        return { ok: true };
      } catch (e) {
        const m = e && typeof e.message === 'string' ? e.message : '';
        // contrato hybrid-bridge-v1: reatestacao e ativo selado so existem no Android; no iOS o nativo responde Unimplemented e isso e o esperado
        if (platform === 'ios' && /^not ?implemented$|^unimplemented$/i.test(codeOf(e))) { line(logName, 'N/A', 'sem equivalente no iOS (Android apenas)'); return { ok: true, na: true }; }
        line(logName, 'ERRO ' + codeOf(e), rejectionDetail(m) || (m && m !== codeOf(e) ? m.slice(0, 120) : ''));
        return { ok: false, code: codeOf(e) };
      }
    }

    function findButton(id) {
      for (const g of GROUPS) for (const b of g.buttons) if (b.id === id) return b;
      return null;
    }

    async function runStep(id) {
      const b = findButton(id);
      if (!b) throw new Error('botao desconhecido: ' + id);
      return step(b.log, impl[id]);
    }

    async function ensureReady(logName) {
      // O botao de eventos inicializa e inscreve sozinho se preciso. Falha aqui e de AMBIENTE: o roteiro para.
      if (!initialized) { const r = await step(logName + ' Inicializar', impl.init); if (!r.ok) return r; }
      let st = '';
      try { st = String(await sdk.state()); } catch (e) { line(logName + ' Estado', 'ERRO ' + codeOf(e)); return { ok: false, code: codeOf(e) }; }
      const norm = st.toLowerCase().replace(/[^a-z]/g, '');
      if (norm === 'enrollmentrequired') {
        // inscricao pendente (ou sessao descartada): o SDK recusa um desafio novo ate o reset (doc do enroll: "call reset()")
        const r = await step(logName + ' Reset (inscricao pendente)', impl.reset); if (!r.ok) return r;
      }
      if (norm !== 'enrolled') return step(logName + ' Enroll', impl.enroll);
      return { ok: true };
    }

    async function runAll() {
      const erros = []; let na = 0;
      for (const id of ALL_STEPS) {
        if (id === 'enroll') {
          // ja inscrito: o roteiro nao repete o Enroll (o SDK recusaria); registra e segue.
          let st = ''; try { st = String(await sdk.state()); } catch (_) { st = ''; }
          if (st.toLowerCase().replace(/[^a-z]/g, '') === 'enrolled') { line('Enroll', 'OK', 'ja inscrito (pulado)'); continue; }
        }
        const r = await runStep(id);
        // Falha ao inicializar (ou config recusada, p.ex. prod): o resto nao tem o que fazer.
        if (id === 'init' && !r.ok) { line('Roteiro completo', 'ERRO ' + r.code, 'parou: nao inicializou'); return; }
        if (!r.ok) erros.push(findButton(id).log); else if (r.na) na++;
      }
      // So OK quando nenhum passo falhou; lista os passos em ERRO e conta os N/A.
      if (erros.length === 0) line('Roteiro completo', 'OK', 'N/A=' + na);
      else line('Roteiro completo', 'ERRO', 'passos em ERRO: ' + erros.join(', ') + '; N/A=' + na);
    }

    async function event(id, what, expected, fn) {
      lastCode = ''; lastAdmission = '';
      let got;
      try {
        const r = await fn();
        got = typeof r === 'number' ? 'HTTP ' + r + lastCode + (id.indexOf('E08') === 0 ? lastAdmission : '') : r;
      } catch (e) {
        got = platform === 'ios' && /^not ?implemented$|^unimplemented$/i.test(codeOf(e)) ? 'N/A sem equivalente no iOS (Android apenas)' : 'ERRO ' + codeOf(e);
      }
      const ok = !/^ERRO/.test(got);
      line(id, got.startsWith('HTTP') || got.startsWith('ERRO') || got.startsWith('N/A') ? got : 'OK ' + got, what + ' (esperado: ' + expected + ')');
      return ok;
    }

    async function opPost(route, op, signed, o) {
      o = o || {};
      const c = need();
      const url = c.labBase + '/' + route;
      const body = textBody({ lab: op });
      let headers = {};
      if (signed) headers = await signRequest(url, body, op, {}, !!o.signals, !!o.wrongSigner, o.operationId);
      return postRaw(url, Object.assign(baseHeaders(), headers), body);
    }

    async function runPolicyEvents() {
      line('Eventos das politicas', 'OK', 'inicio: confira cada evento no Console de HML (Confianca/Politicas)');
      const ready = await ensureReady('Eventos');
      if (!ready.ok) { line('Eventos das politicas', 'ERRO ' + (ready.code || 'ambiente'), 'parou: falha de ambiente (nenhum evento disparado)'); return; }
      const c = need();
      await event('E01', 'sem prova em operacao ZeroTrust', '401 proof-required', function () { return opPost('basica', 'lab_basica', false); });
      await event('E02', 'telemetria sem prova (Observe)', '200, registrada como desprotegida', function () { return opPost('observar', 'lab_observar', false); });
      await event('E03', 'assinada valida, sem sinais', '200 (allow) ou regra que exige sinais', function () { return opPost('basica', 'lab_basica', true); });
      await event('E04', 'assinada com sinais RASP', '200 em aparelho saudavel; deny se root/debug/emulador', function () { return opPost('basica', 'lab_basica', true, { signals: true }); });
      await event('E05', 'assinatura do app trocada nos sinais (repack)', '403 APP_SIGNING_DIGEST_MISMATCH', function () { return opPost('basica', 'lab_basica', true, { signals: true, wrongSigner: true }); });
      await event('E06', 'operacao sensivel com sinais', '200 com hardware/App Attest; 403 HARDWARE_ATTESTATION_REQUIRED sem', function () { return opPost('sensivel', 'lab_sensivel', true, { signals: true }); });
      await event('E07', 'alto valor (transferir) com sinais', '200 ou challenge conforme a politica', function () { return opPost('transferir', 'lab_transferir', true, { signals: true }); });
      const opId = 'lab-' + Math.random().toString(16).slice(2, 14).padEnd(12, '0');
      await event('E08a', 'repetivel, 1a admissao', '200 primeiraAdmissao=true', function () { return opPost('repetivel', 'lab_repetivel', true, { operationId: opId }); });
      await event('E08b', 'repetivel, mesma operacao (replay legitimo)', '200 primeiraAdmissao=false', function () { return opPost('repetivel', 'lab_repetivel', true, { operationId: opId }); });
      await event('E09', 'corpo adulterado apos assinar', '401 assinatura invalida', async function () {
        const url = c.labBase + '/basica';
        const headers = await signRequest(url, textBody({ lab: 'x' }), 'lab_basica', {});
        return postRaw(url, Object.assign(baseHeaders(), headers), textBody({ lab: 'ADULTERADO' }));
      });
      await event('E10', 'mesma requisicao reenviada (replay)', '409 replay', async function () {
        const url = c.labBase + '/basica';
        const body = textBody({ lab: 'r' });
        const headers = await signRequest(url, body, 'lab_basica', {});
        const first = await postRaw(url, Object.assign(baseHeaders(), headers), body);
        const second = await postRaw(url, Object.assign(baseHeaders(), headers), body);
        return '1a HTTP ' + first + ', reenvio HTTP ' + second + lastCode;
      });
      await event('E11', 'rajada de 20 assinadas', 'aceitas; limite do servidor pode recusar', function () { return burst(c.labBase + '/basica', 'lab_basica'); });
      await event('E12', 'assinar para host fora da lista', 'HostNotAllowed (SDK recusa)', function () { return impl.wrongHost(); });
      await event('E13', 'rotacao de chave', 'OK, nova chave', async function () { await sdk.rotate({ challenge: await fetchChallenge() }); return 'OK'; });
      await event('E14', 'reset + novo enroll x3 (rotatividade de instalacao)', '3 instalacoes novas; regra de volume pode agir', async function () {
        for (let i = 0; i < 3; i++) { await sdk.reset(); await sdk.enroll({ challenge: await fetchChallenge() }); }
        return '3 enrolls OK';
      });
      await event('E15', 'reatestacao', 'OK; Unimplemented no iOS', async function () {
        const r = await sdk.reattest();
        return 'resultado ' + ((r && r.outcome) || 'desconhecido') + (r && r.outcome === 'notNow' ? ' (' + r.reason + ')' : r && r.outcome === 'refused' ? ' (' + r.code + ')' : '');
      });
      line('Eventos das politicas', 'OK', 'fim. Dependem do aparelho (root, depurador, emulador, hook): ver o roteiro');
    }

    // ---- Fumaca D22 ------------------------------------------------------------------------------------------------------
    // Linhas `SentomaruSmoke: SMOKE <fw> <metodo> OK|FAIL <codigo>` e `SMOKE <fw> DONE` (protocolo da fumaça D22). So o nome do metodo.
    async function runSmoke() {
      const smokeVerdict = verdict.ok ? verdict : validateConfig(SMOKE_FALLBACK_CONFIG, platform);
      const smokeCfg = smokeVerdict.config;
      async function one(method, fn) {
        try { await fn(); smokeLine('SMOKE ' + framework + ' ' + method + ' OK'); return true; }
        catch (e) { smokeLine('SMOKE ' + framework + ' ' + method + ' FAIL ' + codeOf(e)); return false; }
      }
      await one('initialize', async function () {
        if (!verdict.ok && rawConfig && rawConfig.environment && rawConfig.environment !== LAB_ENVIRONMENT) throw labError('ConfigurationError', 'so hml');
        await sdk.initialize({
          organization: smokeCfg.organization, app: smokeCfg.app, environment: smokeCfg.environment, enrollmentUrl: smokeCfg.enrollmentUrl,
          allowedHosts: [smokeCfg.allowedHost], renewalUrl: smokeCfg.renewalUrl, reattestationChallengeUrl: smokeCfg.reattestationChallengeUrl,
          reattestationSubmitUrl: smokeCfg.reattestationSubmitUrl, reattestationMinIntervalSeconds: 60,
        });
        initialized = true;
      });
      await one('state', function () { return sdk.state(); });
      await one('collectSignals', function () { return sdk.collectSignals(); });
      await one('collectSignalsSnapshot', function () { return sdk.collectSignalsSnapshot(); });
      await one('sessionId', function () { return sdk.sessionId(); });
      smokeLine('SMOKE ' + framework + ' DONE');
      line('Fumaca D22', 'OK', 'concluida (ver as linhas ' + SMOKE_TAG + ')');
    }

    // ---- Entrada publica ---------------------------------------------------------------------------------------------------
    const dispatch = {
      all: runAll, policy: runPolicyEvents, smoke: runSmoke,
    };
    async function press(id) {
      if (busy) { line('Ocupado', 'ERRO Busy', 'aguarde o botao anterior'); return; }
      busy = true;
      try {
        // Só as chaves do próprio objeto: um id como "constructor" não pode chamar um método herdado (#723, unsafe-dynamic-method).
        if (Object.prototype.hasOwnProperty.call(dispatch, id)) await dispatch[id](); else await runStep(id); // nosemgrep: unsafe-dynamic-method -- só chave própria do objeto literal, conferida na mesma linha
      } finally { busy = false; await writes; }
    }
    async function runMode(mode, opts) {
      if (opts && opts.reset) {
        // identidade herdada: inicializa, apaga e deixa o roteiro inscrever do zero
        if (!initialized) { const r = await step('Reset inicial Inicializar', impl.init); if (!r.ok) return; }
        const r = await step('Reset inicial (identidade herdada)', impl.reset); if (!r.ok) return;
      }
      if (mode === 'policy') { await press('all'); await press('policy'); } else if (mode === 'auto') await press('all');
    }

    return {
      groups: GROUPS, press: press, runMode: runMode, isBusy: function () { return busy; },
      configOk: function () { return verdict.ok; }, configReason: function () { return verdict.ok ? '' : verdict.reason; },
      autorun: function () { return cfg ? cfg.autorun : null; }, platform: platform,
      flush: function () { return writes; }, log: function (button, status, detail) { line(button, status, detail); },
    };
  }

  return {
    TAG: TAG, SMOKE_TAG: SMOKE_TAG, LAB_APP_ID: LAB_APP_ID, LAB_ENVIRONMENT: LAB_ENVIRONMENT, SCOPES: SCOPES, GROUPS: GROUPS, ALL_STEPS: ALL_STEPS,
    SMOKE_METHODS: SMOKE_METHODS, createLab: createLab, validateConfig: validateConfig, parseLaunchMode: parseLaunchMode, parseLaunchReset: parseLaunchReset, osVersionOf: osVersionOf, osVersionFromSnapshot: osVersionFromSnapshot,
    redact: redact,
  };
});

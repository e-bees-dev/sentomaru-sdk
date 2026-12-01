// Sonda do RASP no Cordova (so laboratorio, so emulador; D-05d-6): o runner `verification/run_d05d_emulator.py --app cordova` lanca o app com a
// URL `sentomarulab://lab?mode=rasp`. Coleta `Sentomaru.collectSignalsSnapshot({ rasp: true })` 20 vezes e escreve no console do WebView (logcat,
// tag chromium: `[INFO:CONSOLE(n)] "<json>", source: ...`) UMA linha JSON por fase com a contagem de estados e de detalhes
// (`chave=valor`) de cada capacidade D-05, o mesmo formato das outras sondas. A fase `second` roda quando o runner cria o arquivo `go-second` na
// pasta de dados do app (o depurador ja anexado). Sem rede, sem inscricao, sem segredo.
'use strict';
(function (root) {
  var ROUNDS = 20;
  // Aquecimento e pausa maiores que os do Flutter, como no React Native: a ponte do WebView deixa o build depuravel mais lento e a coleta fria
  // estoura o prazo dos detectores (UNKNOWN `timeout=skipped`). Os valores de producao (prazo 100 ms, orcamentos 25/10 ms) nao mudam.
  var WARMUP = 60;
  var PAUSE_MS = 400;
  var IDS = ['debugger_attached', 'app_debuggable', 'dev_settings_enabled', 'root_artifacts', 'emulator_indicated', 'hook_framework_java'];

  function sleep(ms) { return new Promise(function (resolve) { setTimeout(resolve, ms); }); }
  function upperSnake(state) { return String(state).replace(/([a-z])([A-Z])/g, '$1_$2').toUpperCase(); }
  /** A URL de lancamento do modo da sonda: `sentomarulab://lab?mode=rasp`. */
  function isRaspProbeUrl(url) { return /^sentomarulab:\/\/lab\?(?:.*&)?mode=rasp(?:&|$)/.test(String(url || '')); }

  async function phase(sdk, name, warmup, log) {
    var i; var states = {}; var details = {};
    for (i = 0; i < warmup; i++) { await sdk.collectSignalsSnapshot({ rasp: true }); await sleep(PAUSE_MS); }
    IDS.forEach(function (id) { states[id] = {}; details[id] = {}; });
    for (i = 0; i < ROUNDS; i++) {
      var snapshot = await sdk.collectSignalsSnapshot({ rasp: true });
      await sleep(PAUSE_MS);
      snapshot.observations.forEach(function (o) {
        if (!Object.prototype.hasOwnProperty.call(states, o.capabilityId)) return;
        var state = upperSnake(o.state);
        states[o.capabilityId][state] = (states[o.capabilityId][state] || 0) + 1;
        Object.keys(o.data || {}).forEach(function (k) {
          var pair = k + '=' + o.data[k];
          details[o.capabilityId][pair] = (details[o.capabilityId][pair] || 0) + 1;
        });
      });
    }
    log(JSON.stringify({ phase: name, rounds: ROUNDS, states: states, details: details }));
  }

  /** `exists(name)`: o arquivo existe na pasta de dados do app (o runner cria `go-second`). */
  async function run(sdk, exists, log) {
    await phase(sdk, 'first', WARMUP, log);
    for (var i = 0; i < 1200 && !(await exists('go-second')); i++) await sleep(100);
    // the frida scenario (D-05d-11) also creates `go-warm`: the same warm-up before the measured rounds, because the agent's first hooked calls are slow.
    if (await exists('go-second')) await phase(sdk, 'second', (await exists('go-warm')) ? WARMUP : 0, log);
  }

  var api = { run: run, isRaspProbeUrl: isRaspProbeUrl, ROUNDS: ROUNDS, WARMUP: WARMUP, PAUSE_MS: PAUSE_MS, IDS: IDS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.SentomaruRaspProbe = api;
})(typeof window !== 'undefined' ? window : globalThis);

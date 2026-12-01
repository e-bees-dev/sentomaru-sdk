// Adaptadores do laboratorio sobre os plugins do Cordova: HTTP nativo (cordova-plugin-advanced-http), arquivo no armazenamento do app
// (cordova-plugin-file) e a configuracao empacotada no build. Finos de proposito: tudo que e do ambiente vem por parametro, para o
// teste (test/lab.test.js) rodar sem aparelho.
'use strict';
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SentomaruLabAdapters = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  /** POST nativo, sem CORS, corpo enviado cru (serializer 'utf8'). Resposta HTTP de erro (4xx/5xx) e resultado, nao excecao; falha de rede = NetworkError. */
  function makeHttp(plugin) {
    return {
      post: function (url, headers, bodyText) {
        return new Promise(function (resolve, reject) {
          plugin.sendRequest(url, { method: 'post', data: bodyText, serializer: 'utf8', headers: headers, timeout: 30 },
            function (r) { resolve({ status: r.status, text: typeof r.data === 'string' ? r.data : '' }); },
            function (e) {
              if (e && typeof e.status === 'number' && e.status > 0) resolve({ status: e.status, text: typeof e.error === 'string' ? e.error : '' });
              else reject(Object.assign(new Error('NetworkError'), { code: 'NetworkError' }));
            });
        });
      },
    };
  }

  /** `lab.log` no diretorio de dados do app. `fs` = { resolveLocalFileSystemURL, dataDirectory } (cordova-plugin-file). */
  function makeFiles(fs) {
    return {
      append: function (text) {
        return new Promise(function (resolve, reject) {
          fs.resolveLocalFileSystemURL(fs.dataDirectory, function (dir) {
            dir.getFile('lab.log', { create: true }, function (entry) {
              entry.createWriter(function (w) {
                w.onwriteend = function () { resolve(); };
                w.onerror = function (e) { reject(e); };
                w.seek(w.length);
                w.write(new Blob([text], { type: 'text/plain' }));
              }, reject);
            }, reject);
          }, reject);
        });
      },
    };
  }

  /** lab-config.json empacotado com o app (www/, fora do repositorio). Ausente ou invalido = null (o nucleo avisa). */
  async function loadConfig(fetchFn) {
    try {
      const r = await fetchFn('lab-config.json');
      return r.ok ? await r.json() : null;
    } catch (_) {
      return null;
    }
  }

  return { makeHttp: makeHttp, makeFiles: makeFiles, loadConfig: loadConfig };
});

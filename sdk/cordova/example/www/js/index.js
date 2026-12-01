// O laboratorio de eventos no Cordova: splash com o logo, tela de botoes e disparo sem toque.
// Disparo sem toque: URL `sentomarulab://lab?mode=auto|policy` (cordova-plugin-customurlscheme chama handleOpenURL), ou "autorun" no lab-config.json.
// Nucleo, interface e adaptadores: lab-core.js, lab-ui.js, lab-adapters.js (scripts classicos carregados antes deste).
'use strict';
var launchUrl = '';
// O plugin de URL chama isto na partida a frio e em cada abertura; guardamos e o laboratorio decide quando agir.
window.handleOpenURL = function (url) {
  launchUrl = url;
  if (window.__sentomaruLabOnUrl) window.__sentomaruLabOnUrl(url);
};

document.addEventListener('deviceready', async function () {
  // D-05d-6: o runner do emulador lanca `sentomarulab://lab?mode=rasp`; so entao o app roda a sonda do RASP em vez do laboratorio.
  for (var waited = 0; !launchUrl && waited < 30; waited++) await new Promise(function (r) { setTimeout(r, 100); });
  if (window.SentomaruRaspProbe.isRaspProbeUrl(launchUrl)) {
    var exists = function (name) { return new Promise(function (resolve) { window.resolveLocalFileSystemURL(cordova.file.dataDirectory + name, function () { resolve(true); }, function () { resolve(false); }); }); };
    return window.SentomaruRaspProbe.run(window.Sentomaru, exists, function (line) { console.log(line); });
  }
  var ui = window.SentomaruLabUI.mount({ logoUrl: 'img/sentomaru-logo.png' });
  var config = await window.SentomaruLabAdapters.loadConfig(function (u) { return fetch(u); });
  var lab = window.SentomaruLabCore.createLab({
    sdk: window.Sentomaru, // o plugin sobrescreve window.Sentomaru
    http: window.SentomaruLabAdapters.makeHttp(cordova.plugin.http),
    files: window.SentomaruLabAdapters.makeFiles({ resolveLocalFileSystemURL: window.resolveLocalFileSystemURL, dataDirectory: cordova.file.dataDirectory }),
    config: config,
    framework: 'cordova',
    platform: cordova.platformId === 'ios' ? 'ios' : 'android',
    sink: function (line) { console.log(line); ui.addLine(line); },
  });
  ui.attach(lab);
  if (!lab.configOk()) lab.log('Configuracao', 'ERRO ConfigurationError', lab.configReason() + ' (crie www/lab-config.json a partir de lab-config.example.json e refaca o build)');

  function run(mode, reset) { ui.setBusy(true); lab.runMode(mode, { reset: !!reset }).then(function () { ui.setBusy(false); }, function () { ui.setBusy(false); }); }
  window.__sentomaruLabOnUrl = function (url) { var m = window.SentomaruLabCore.parseLaunchMode(url); if (m && !lab.isBusy()) run(m, window.SentomaruLabCore.parseLaunchReset(url)); };

  await ui.splash();
  var mode = window.SentomaruLabCore.parseLaunchMode(launchUrl) || lab.autorun();
  if (mode) run(mode, window.SentomaruLabCore.parseLaunchReset(launchUrl));
}, false);

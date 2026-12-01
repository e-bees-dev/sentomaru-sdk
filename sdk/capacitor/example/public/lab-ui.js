// Interface do laboratorio (Capacitor e Cordova): splash com o logo e a tela de botoes. So DOM; a logica esta em lab-core.js.
// Fonte unica em sdk/capacitor/example/public/lab-ui.js; a copia do Cordova e igual byte a byte (um teste compara).
// Splash (docs/sdk/lab-eventos-especificacao-2026-11-18.md, secao 3): gradiente #060A1C -> #0C1D4A, halo #2A6BFF (opacidade maxima 0,55) que
// pulsa de leve, logo a 72% da largura centrado a 44% da altura (escala 0,94 -> 1,00), entrada 0,9 s, parada 1,6 s, saida 0,6 s,
// legenda "Laboratório de eventos · HML" (#B8CCF2) e barra fina a 88% da altura (34% da largura, #4D9EFF).
'use strict';
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SentomaruLabUI = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  const FADE_IN = 900, HOLD = 1600, FADE_OUT = 600;
  const MAX_LINES = 40;
  const CAPTION = 'Laboratório de eventos · HML';

  const CSS = [
    'html,body{margin:0;height:100%;background:#060A1C;color:#E6EEFF;font-family:-apple-system,Roboto,Helvetica,Arial,sans-serif}',
    '#lab{box-sizing:border-box;min-height:100%;padding:calc(env(safe-area-inset-top,0px) + 14px) 10px 24px}',
    '#lab h2{font-size:13px;margin:14px 2px 6px;color:#B8CCF2;font-weight:600}',
    '.grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}',
    '.grid button{min-height:52px;padding:8px;border:1px solid #1F3A7A;border-radius:10px;background:#10275C;color:#E6EEFF;font-size:15px;line-height:1.15}',
    '.grid button:active{background:#1B3F96}.grid button:disabled{opacity:.45}',
    '#status{font-size:12px;min-height:16px;margin:10px 2px 4px;color:#B8CCF2}',
    '#log{font:11px/1.35 ui-monospace,Menlo,monospace;white-space:pre-wrap;word-break:break-word;margin:0 2px;color:#C9D8FF}',
    '#splash{position:fixed;inset:0;z-index:10;overflow:hidden;background:linear-gradient(180deg,#060A1C 0%,#0C1D4A 100%);opacity:1}',
    '#splash .halo{position:absolute;left:50%;top:44%;width:108vw;height:108vw;margin:-54vw 0 0 -54vw;border-radius:50%;',
    'background:radial-gradient(circle,rgba(42,107,255,.55) 0%,rgba(42,107,255,.14) 45%,rgba(42,107,255,0) 70%);opacity:0;animation:halo 1.9s ease-in-out infinite}',
    '#splash img{position:absolute;left:14%;width:72%;top:44%;transform:translateY(-50%) scale(.94);opacity:0}',
    '#splash .cap{position:absolute;left:0;right:0;top:calc(44% + 14vw + 18px);text-align:center;color:#B8CCF2;font-size:15px;opacity:0}',
    '#splash .bar{position:absolute;left:33%;width:34%;top:88%;height:3px;background:rgba(255,255,255,.12);opacity:0}',
    '#splash .bar i{display:block;height:100%;width:0;background:#4D9EFF}',
    '#splash.in img,#splash.in .cap,#splash.in .bar,#splash.in .halo{transition:opacity ' + FADE_IN + 'ms cubic-bezier(.4,0,.2,1),transform ' + FADE_IN + 'ms cubic-bezier(.4,0,.2,1);opacity:1}',
    '#splash.in img{transform:translateY(-50%) scale(1)}',
    '#splash.in .bar i{width:100%;transition:width ' + (FADE_IN + HOLD) + 'ms cubic-bezier(.4,0,.2,1)}',
    '#splash.out{transition:opacity ' + FADE_OUT + 'ms cubic-bezier(.4,0,.2,1);opacity:0}',
    '@keyframes halo{0%,100%{filter:brightness(.88)}50%{filter:brightness(1)}}',
  ].join('\n');

  function el(tag, props, children) {
    const n = document.createElement(tag);
    Object.assign(n, props || {});
    (children || []).forEach(function (c) { n.appendChild(c); });
    return n;
  }

  function mount(opts) {
    const logoUrl = opts.logoUrl || 'sentomaru-logo.png';
    document.head.appendChild(el('style', { textContent: CSS }));
    const lines = [];
    const logEl = el('pre', { id: 'log' });
    const statusEl = el('div', { id: 'status', textContent: ' ' });
    const labEl = el('div', { id: 'lab' });
    document.body.appendChild(labEl);
    let lab = null;
    const buttons = [];

    function render() { logEl.textContent = lines.slice(-MAX_LINES).join('\n'); }
    function addLine(text) { lines.push(text); if (lines.length > 400) lines.splice(0, lines.length - 400); render(); }
    function setBusy(b) { buttons.forEach(function (x) { x.disabled = b; }); statusEl.textContent = b ? '<executando…>' : ' '; }

    function attach(theLab) {
      lab = theLab;
      theLab.groups.forEach(function (g) {
        labEl.appendChild(el('h2', { textContent: g.title }));
        const grid = el('div', { className: 'grid' });
        g.buttons.forEach(function (b) {
          const btn = el('button', { type: 'button', textContent: b.label });
          btn.dataset.id = b.id;
          btn.addEventListener('click', function () {
            setBusy(true);
            theLab.press(b.id).then(function () { setBusy(false); }, function () { setBusy(false); });
          });
          buttons.push(btn);
          grid.appendChild(btn);
        });
        labEl.appendChild(grid);
      });
      labEl.appendChild(statusEl);
      labEl.appendChild(logEl);
    }

    // Splash: o app abre nela e passa sozinho para a tela de botoes (sem toque obrigatorio).
    function splash() {
      return new Promise(function (resolve) {
        const bar = el('i');
        const s = el('div', { id: 'splash' }, [
          el('div', { className: 'halo' }),
          el('img', { src: logoUrl, alt: 'Sentomaru' }),
          el('div', { className: 'cap', textContent: CAPTION }),
          el('div', { className: 'bar' }, [bar]),
        ]);
        document.body.appendChild(s);
        requestAnimationFrame(function () { requestAnimationFrame(function () { s.classList.add('in'); }); });
        setTimeout(function () { s.classList.add('out'); }, FADE_IN + HOLD);
        setTimeout(function () { s.remove(); resolve(); }, FADE_IN + HOLD + FADE_OUT);
      });
    }

    return { addLine: addLine, attach: attach, splash: splash, setBusy: setBusy };
  }

  return { mount: mount, TIMINGS: { FADE_IN: FADE_IN, HOLD: HOLD, FADE_OUT: FADE_OUT }, CAPTION: CAPTION, MAX_LINES: MAX_LINES };
});

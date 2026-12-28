// w241: the optional worker of `loginChallenge({ worker })`. Serve this file AND sentomaru-web-work.mjs from the same folder of the page's origin, as JavaScript.
// CSP: `worker-src 'self'` (without that directive, browsers use `child-src`, then `script-src`). It gets the public challenge only, never the login request.
import { createWorkSearch, workLimit } from './sentomaru-web-work.mjs';

globalThis.onmessage = ({ data }) => {
  globalThis.postMessage('ready');
  globalThis.postMessage(createWorkSearch(data.id, data.bits)(0, workLimit(data.bits)));
};

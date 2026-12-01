// D-05d-6 (so laboratorio, so emulador): depois de `cordova platform add android`, faz o MainActivity gerado esperar um depurador quando
// o app e lancado com `--ez d05dwait true` (`jdwp_waiting`), como o app nativo e os outros labs. Idempotente.
//   node scripts/patch-main-activity.js <projeto-cordova>
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const MARK = 'd05dwait';

function patchMainActivity(java) {
  if (java.includes(MARK)) return java;
  const anchor = 'super.onCreate(savedInstanceState);';
  if (!java.includes(anchor) || !java.includes('extends CordovaActivity')) throw new Error('MainActivity.java fora do formato do cordova-android');
  return java.replace(anchor, `${anchor}

        // D-05d: uma thread espera o depurador (so o laboratorio do emulador usa o extra)
        if (getIntent() != null && getIntent().getBooleanExtra("d05dwait", false)) {
            Thread waiter = new Thread(() -> android.os.Debug.waitForDebugger(), "d05d-wait");
            waiter.setDaemon(true);
            waiter.start();
        }`);
}

function findMainActivity(dir) {
  const stack = [path.join(dir, 'platforms/android/app/src/main/java')];
  while (stack.length) {
    const d = stack.pop();
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) stack.push(p);
      else if (e.name === 'MainActivity.java') return p;
    }
  }
  throw new Error('MainActivity.java nao encontrado (rode cordova platform add android antes)');
}

if (require.main === module) {
  const file = findMainActivity(path.resolve(process.argv[2] ?? '.'));
  fs.writeFileSync(file, patchMainActivity(fs.readFileSync(file, 'utf8')));
  console.log('MainActivity preparado para a sonda do RASP.');
}

module.exports = { patchMainActivity };

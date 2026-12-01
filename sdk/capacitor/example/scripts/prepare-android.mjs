// Depois de `npx cap add android` e `npx cap sync android`: prepara o projeto Android gerado para o laboratorio. Idempotente.
//   node scripts/prepare-android.mjs [pasta-android]      (padrao: ./android)
// Faz so o que e do LABORATORIO (no projeto GERADO, fora do repositorio; android/ esta no .gitignore):
//  1. manifesto: filtro de intent para sentomarulab://lab?mode=auto|policy (disparo sem toque) e allowBackup=false;
//  2. variables.gradle: compileSdk 36 e minSdk 28 (o piso das AARs do SDK) e `android.suppressUnsupportedCompileSdk=36`.
// O modulo Android do plugin (sdk/capacitor/android/build.gradle) entra sozinho como subprojeto: ate 29/11/2026 este script o tirava do
// build e compilava as fontes dentro do app (C2); isso nao e mais necessario. Quem integra o plugin num app comum faz so os itens de
// 2 e o allowBackup (sdk/capacitor/README.md); o filtro de intent e do laboratorio.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const SDK_VERSION = '1.0.0-rc.1'; // a mesma de sdk/capacitor/android/build.gradle (um teste confere)
const INTENT_FILTER = `
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="sentomarulab" android:host="lab" />
            </intent-filter>
`;

export function patchManifest(xml) {
  // o manifesto do SDK declara allowBackup=false; o do app gerado diz true e o merge falha
  xml = xml.replace('android:allowBackup="true"', 'android:allowBackup="false"');
  if (xml.includes('android:scheme="sentomarulab"')) return xml;
  const i = xml.indexOf('</activity>');
  if (i < 0) throw new Error('AndroidManifest.xml sem <activity>');
  return xml.slice(0, i) + INTENT_FILTER + '        ' + xml.slice(i);
}

// As AARs do SDK compilam contra android-36 e exigem minSdk 28; o app gerado vem com 35 e o AGP 8.7.2 do Capacitor 7 so recomenda ate 35.
export function patchVariables(text) {
  return text.replace(/compileSdkVersion = \d+/, 'compileSdkVersion = 36').replace(/minSdkVersion = \d+/, 'minSdkVersion = 28');
}

export function patchGradleProperties(text) {
  if (text.includes('android.suppressUnsupportedCompileSdk')) return text;
  return text.replace(/\n?$/, '\nandroid.suppressUnsupportedCompileSdk=36\n');
}

// D-05d: `--ez d05dwait true` faz uma thread esperar um depurador (`jdwp_waiting`), como o app nativo e os outros labs. So o laboratorio.
export function patchMainActivity(java) {
  if (java.includes('d05dwait')) return java;
  const m = java.match(/public class MainActivity extends BridgeActivity \{\s*\}/);
  if (!m) throw new Error('MainActivity.java fora do formato do Capacitor (classe vazia que estende BridgeActivity)');
  return java.replace(m[0], `public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(android.os.Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getIntent() != null && getIntent().getBooleanExtra("d05dwait", false)) {
            Thread t = new Thread(() -> android.os.Debug.waitForDebugger(), "d05d-wait");
            t.setDaemon(true);
            t.start();
        }
    }
}`);
}

// D-05d: so no build da sonda do RASP (`--rasp-probe`): o console do WebView so vai ao logcat em build depuravel, a menos que o log seja de producao.
export function patchProbeConfig(json) {
  const config = JSON.parse(json);
  config.loggingBehavior = 'production';
  return JSON.stringify(config, null, 2) + '\n';
}

function edit(file, fn) {
  const before = readFileSync(file, 'utf8');
  const after = fn(before);
  if (after !== before) writeFileSync(file, after);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const android = resolve(process.argv.slice(2).find((a) => !a.startsWith('--')) ?? 'android');
  if (!existsSync(join(android, 'app/build.gradle'))) throw new Error(`${android} nao parece um projeto Android do Capacitor (rode cap add/sync antes)`);
  edit(join(android, 'app/src/main/AndroidManifest.xml'), patchManifest);
  edit(join(android, 'variables.gradle'), patchVariables);
  edit(join(android, 'gradle.properties'), patchGradleProperties);
  const mainActivity = join(android, 'app/src/main/java/br/com/ebees/sentomaru/lab/MainActivity.java');
  if (existsSync(mainActivity)) edit(mainActivity, patchMainActivity);
  if (process.argv.includes('--rasp-probe')) edit(join(android, 'app/src/main/assets/capacitor.config.json'), patchProbeConfig);
  console.log('Projeto Android do laboratorio preparado.');
}

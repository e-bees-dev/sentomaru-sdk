// O laboratorio de eventos no Capacitor: splash com o logo, tela de botoes e disparo sem toque.
// Disparo sem toque: URL `sentomarulab://lab?mode=auto|policy` (adb shell am start -a android.intent.action.VIEW -d ...), ou "autorun" no lab-config.json.
// Nucleo e interface: public/lab-core.js e public/lab-ui.js (scripts classicos carregados antes deste modulo).
import { App } from '@capacitor/app';
import { Capacitor, CapacitorHttp } from '@capacitor/core';
import { Directory, Encoding, Filesystem } from '@capacitor/filesystem';
import { Sentomaru, signalsHeader } from '../src/index.ts';
import { loadConfig, makeFiles, makeHttp } from './lab-adapters.ts';
import { isRaspProbeUrl, runRaspProbe } from './rasp-probe.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
declare const SentomaruLabCore: any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
declare const SentomaruLabUI: any;

async function start(): Promise<void> {
  // D-05d-5: o runner do emulador lanca `sentomarulab://lab?mode=rasp`; so entao o app roda a sonda do RASP em vez do laboratorio.
  try {
    if (isRaspProbeUrl((await App.getLaunchUrl())?.url ?? '')) return await runRaspProbe();
  } catch { /* sem URL de lancamento: segue o laboratorio */ }
  const ui = SentomaruLabUI.mount({ logoUrl: 'sentomaru-logo.png' });
  const config = await loadConfig((u) => fetch(u));
  const lab = SentomaruLabCore.createLab({
    // o facade nao tem o cabecalho como metodo da ponte; o helper de src/signals.ts o monta sobre collectSignalsSnapshot
    sdk: Object.assign({}, Sentomaru, { signalsHeader: (o?: { rasp?: boolean; expectedSignerDigests?: string[] }) => signalsHeader(Sentomaru, o) }),
    http: makeHttp((o: Parameters<typeof CapacitorHttp.request>[0]) => CapacitorHttp.request(o)),
    files: makeFiles((o) => Filesystem.appendFile({ ...o, directory: Directory.Data, encoding: Encoding.UTF8 })),
    config,
    framework: 'capacitor',
    platform: Capacitor.getPlatform() === 'ios' ? 'ios' : 'android',
    sink: (line: string) => { console.log(line); ui.addLine(line); },
  });
  ui.attach(lab);
  if (!lab.configOk()) lab.log('Configuracao', 'ERRO ConfigurationError', lab.configReason() + ' (crie public/lab-config.json a partir de lab-config.example.json e rode o build)');

  let launchMode: string | null = null;
  let launchReset = false;
  try {
    const launchUrl = (await App.getLaunchUrl())?.url ?? '';
    launchMode = SentomaruLabCore.parseLaunchMode(launchUrl);
    launchReset = SentomaruLabCore.parseLaunchReset(launchUrl);
  } catch { /* sem URL de lancamento */ }
  void App.addListener('appUrlOpen', (e) => {
    const mode = SentomaruLabCore.parseLaunchMode(e.url);
    if (mode) { ui.setBusy(true); void lab.runMode(mode, { reset: SentomaruLabCore.parseLaunchReset(e.url) }).finally(() => ui.setBusy(false)); }
  });

  await ui.splash();
  const mode = launchMode ?? lab.autorun();
  if (mode) { ui.setBusy(true); void lab.runMode(mode, { reset: launchReset }).finally(() => ui.setBusy(false)); }
}

void start();

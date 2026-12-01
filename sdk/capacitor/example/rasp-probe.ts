// Sonda do RASP no Capacitor (so laboratorio, so emulador; D-05d-5): o runner `verification/run_d05d_emulator.py --app capacitor` lanca o
// app com a URL `sentomarulab://lab?mode=rasp`. Coleta `collectSignalsSnapshot({ rasp: true })` 20 vezes e escreve no console do WebView
// (logcat, tag Capacitor/Console; o build da sonda liga `loggingBehavior: production`) UMA linha JSON por fase com a contagem de estados e de
// detalhes (`chave=valor`) de cada capacidade D-05, o mesmo formato das sondas do Flutter e do React Native. A fase `second` roda quando o
// runner cria o arquivo `go-second` na pasta de dados do app (o depurador ja anexado). Sem rede, sem inscricao, sem segredo.
import { Directory, Filesystem } from '@capacitor/filesystem';
import { Sentomaru } from '../src/index.ts';

const ROUNDS = 20;
// Aquecimento e pausa da sonda do Flutter: a coleta fria estoura o prazo dos detectores (UNKNOWN `timeout=skipped`); os valores de producao
// (prazo 100 ms, orcamentos 25/10 ms) nao mudam, so o ritmo da sonda.
const WARMUP = 60;
const PAUSE_MS = 400;
const IDS = ['debugger_attached', 'app_debuggable', 'dev_settings_enabled', 'root_artifacts', 'emulator_indicated', 'hook_framework_java'];

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const upperSnake = (state: string) => state.replace(/([a-z])([A-Z])/g, '$1_$2').toUpperCase();

/** O modo de lancamento da URL `sentomarulab://lab?mode=rasp`. */
export const isRaspProbeUrl = (url: string): boolean => /^sentomarulab:\/\/lab\?(?:.*&)?mode=rasp(?:&|$)/.test(url);

async function phase(name: string, warmup: number): Promise<void> {
  for (let i = 0; i < warmup; i++) {
    await Sentomaru.collectSignalsSnapshot({ rasp: true });
    await sleep(PAUSE_MS);
  }
  const states: Record<string, Record<string, number>> = {};
  const details: Record<string, Record<string, number>> = {};
  for (const id of IDS) {
    states[id] = {};
    details[id] = {};
  }
  for (let i = 0; i < ROUNDS; i++) {
    const snapshot = await Sentomaru.collectSignalsSnapshot({ rasp: true });
    await sleep(PAUSE_MS);
    for (const o of snapshot.observations) {
      if (!(o.capabilityId in states)) continue;
      const state = upperSnake(o.state);
      states[o.capabilityId][state] = (states[o.capabilityId][state] ?? 0) + 1;
      for (const [k, v] of Object.entries(o.data ?? {})) {
        const pair = `${k}=${v}`;
        details[o.capabilityId][pair] = (details[o.capabilityId][pair] ?? 0) + 1;
      }
    }
  }
  console.log(JSON.stringify({ phase: name, rounds: ROUNDS, states, details }));
}

const fileExists = async (path: string): Promise<boolean> => {
  try {
    await Filesystem.stat({ path, directory: Directory.Data });
    return true;
  } catch {
    return false;
  }
};

export async function runRaspProbe(): Promise<void> {
  await phase('first', WARMUP);
  for (let i = 0; i < 1200 && !(await fileExists('go-second')); i++) await sleep(100);
  // the frida scenario (D-05d-11) also creates `go-warm`: the same warm-up before the measured rounds, because the agent's first hooked calls are slow.
  if (await fileExists('go-second')) await phase('second', (await fileExists('go-warm')) ? WARMUP : 0);
}

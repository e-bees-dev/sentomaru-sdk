// Sonda do RASP no React Native (só laboratório, só emulador; D-05d-5): o runner `verification/run_d05d_emulator.py --app react-native`
// lança o app com `--ez raspprobe true`. Coleta `collectSignalsSnapshot({ rasp: true })` 20 vezes e escreve no logcat (tag SentomaruRaspProbe)
// UMA linha JSON por fase com a contagem de estados e de detalhes (`chave=valor`) de cada capacidade D-05, o mesmo formato da sonda do
// Flutter. A fase `second` roda quando o runner cria o arquivo `go-second` na pasta de arquivos do app (o depurador já anexado).
// Sem rede, sem inscrição, sem segredo.
import React, { useEffect } from 'react';
import { Text } from 'react-native';
import { Sentomaru } from '../../src';
import { labPlatform, raspProbeFileExists } from './labNative.ts';

const TAG = 'SentomaruRaspProbe';
const ROUNDS = 20;
// Coletas descartadas antes da primeira fase e pausa entre coletas: o mesmo aquecimento da sonda do Flutter (a coleta fria estoura o prazo dos
// detectores e vira UNKNOWN `timeout=skipped`); os valores de produção (prazo 100 ms, orçamentos 25/10 ms) não mudam, só o ritmo da sonda.
// A ponte do React Native (Hermes e JS) deixa o build depurável mais lento que o do Flutter: pausa maior (400 ms) e aquecimento maior (60).
const WARMUP = 60;
const PAUSE_MS = 400;
const IDS = ['debugger_attached', 'app_debuggable', 'dev_settings_enabled', 'root_artifacts', 'emulator_indicated', 'hook_framework_java'];

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const upperSnake = (state: string) => state.replace(/([a-z])([A-Z])/g, '$1_$2').toUpperCase();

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
  labPlatform.log(TAG, JSON.stringify({ phase: name, rounds: ROUNDS, states, details }));
}

async function run(): Promise<void> {
  await phase('first', WARMUP);
  for (let i = 0; i < 1200 && !(await raspProbeFileExists('go-second')); i++) await sleep(100);
  // the frida scenario (D-05d-11) also creates `go-warm`: the same warm-up before the measured rounds, because the agent's first hooked calls are slow.
  if (await raspProbeFileExists('go-second')) await phase('second', (await raspProbeFileExists('go-warm')) ? WARMUP : 0);
}

export function RaspProbe() {
  useEffect(() => {
    void run();
  }, []);
  return <Text>RASP probe</Text>;
}

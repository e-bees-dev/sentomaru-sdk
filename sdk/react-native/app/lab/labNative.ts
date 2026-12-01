// Ponte do laboratório com o aparelho: tag no log do aparelho, arquivo `lab.log`, disparo sem toque e leitura do
// `lab-config.json`. Android: módulo `SentomaruLab` (SentomaruLabModule.kt). iOS: o mesmo módulo, em `ios/Lab/SentomaruLab.swift`
// (argumentos de lançamento `-labauto` / `-labpolicy`, log em `Documents/lab.log`); o link `sentomaru-lab://auto` / `://policy` vale nas duas.
import { Linking, NativeModules, Platform } from 'react-native';
import type { LabHttp, LabPlatform } from './labCore.ts';

interface SentomaruLabNative {
  log(tag: string, line: string): void;
  launchFlags(): Promise<{ auto?: boolean; policy?: boolean; raspProbe?: boolean; filesDir?: string }>;
  fileExists(name: string): Promise<boolean>;
  readConfig(): Promise<string | null>;
}

const native = NativeModules.SentomaruLab as SentomaruLabNative | undefined;

export const labPlatform: LabPlatform = {
  os: Platform.OS === 'ios' ? 'ios' : 'android',
  log: (tag, line) => {
    if (native) native.log(tag, line);
    else console.log(`${tag} ${line}`);
  },
};

export interface LaunchFlags {
  auto: boolean;
  policy: boolean;
}

/** Android: extras do Intent `labauto` / `labpolicy`. Em qualquer plataforma: o link `sentomaru-lab://auto` ou `://policy`. */
export async function readLaunchFlags(): Promise<LaunchFlags> {
  let auto = false;
  let policy = false;
  try {
    const flags = await native?.launchFlags();
    auto = flags?.auto === true;
    policy = flags?.policy === true;
  } catch {
    // Sem módulo nativo: só o link.
  }
  try {
    const url = await Linking.getInitialURL();
    if (url?.startsWith('sentomaru-lab://')) {
      const what = url.slice('sentomaru-lab://'.length).replace(/[/?#].*$/, '');
      if (what === 'auto') auto = true;
      if (what === 'policy') policy = true;
    }
  } catch {
    // Sem link inicial.
  }
  return { auto, policy };
}

/** O texto do `lab-config.json` (asset do build ou arquivo no aparelho), ou `null` quando não há. */
export async function readConfigText(): Promise<string | null> {
  try {
    return (await native?.readConfig()) ?? null;
  } catch {
    return null;
  }
}

/** POST pelo `fetch` do React Native. Rejeita (sem status) quando a rede falha. */
export const labHttp: LabHttp = async (request) => {
  const response = await fetch(request.url, { method: 'POST', headers: request.headers, body: request.body });
  return { status: response.status, body: await response.text() };
};

/** D-05d: o runner do emulador lança o app com `--ez raspprobe true`; só então o app roda a sonda do RASP em vez do laboratório. */
export async function readRaspProbeFlag(): Promise<boolean> {
  try {
    return (await native?.launchFlags())?.raspProbe === true;
  } catch {
    return false;
  }
}

/** D-05d: o arquivo `name` (`go-second`) existe na pasta de arquivos do app. */
export async function raspProbeFileExists(name: string): Promise<boolean> {
  try {
    return (await native?.fileExists(name)) === true;
  } catch {
    return false;
  }
}

// O app de exemplo do React Native é o laboratório de eventos (docs/sdk/lab-eventos-especificacao-2026-11-18.md): ele monta a
// abertura e a tela de botões e chama o SDK pela camada tipada (../src), que vai ao módulo nativo `Sentomaru` e dali ao
// SDK Android. Rodar exige aparelho ou emulador e o HML; a configuração fica fora do repositório (lab-config.json).
// Lançado com `--ez raspprobe true` (runner do emulador, D-05d-5), mostra a sonda do RASP em vez do laboratório.
import React, { useEffect, useState } from 'react';
import { LabApp } from './lab/LabApp';
import { RaspProbe } from './lab/RaspProbe';
import { readRaspProbeFlag } from './lab/labNative.ts';

export default function App() {
  const [probe, setProbe] = useState<boolean | null>(null);
  useEffect(() => {
    void readRaspProbeFlag().then(setProbe);
  }, []);
  if (probe === null) return null;
  return probe ? <RaspProbe /> : <LabApp />;
}

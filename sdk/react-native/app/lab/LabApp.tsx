// O app do laboratório de eventos (React Native): abertura com o logo e depois a tela de botões. Só HML; a configuração
// vem de `lab-config.json` (fora do repositório). Sem configuração válida mostra a recusa na tela e no log.
import React, { useEffect, useState } from 'react';
import { Pressable, SafeAreaView, ScrollView, StatusBar, StyleSheet, Text, View } from 'react-native';
import { Sentomaru } from '../../src';
import { LabRefusal, parseLabConfig } from './labConfig.ts';
import { GROUP_TITLES, LabLog, createLab, type Lab, type LabButton, type LabGroup } from './labCore.ts';
import { LabSplash } from './LabSplash';
import { labHttp, labPlatform, readConfigText, readLaunchFlags, type LaunchFlags } from './labNative.ts';

const GROUPS: LabGroup[] = ['lifecycle', 'signals', 'signed'];

function useLabState(lab: Lab | null, log: LabLog) {
  const [, force] = useState(0);
  useEffect(() => {
    const off = [log.subscribe(() => force((n) => n + 1)), lab ? lab.onBusyChange(() => force((n) => n + 1)) : () => {}];
    return () => off.forEach((f) => f());
  }, [lab, log]);
}

export function LabApp() {
  const [log] = useState(() => new LabLog(labPlatform));
  const [lab, setLab] = useState<Lab | null>(null);
  const [refusal, setRefusal] = useState<string | null>(null);
  const [flags, setFlags] = useState<LaunchFlags>({ auto: false, policy: false });
  const [splash, setSplash] = useState(true);
  useLabState(lab, log);

  useEffect(() => {
    let alive = true;
    (async () => {
      setFlags(await readLaunchFlags());
      try {
        const text = await readConfigText();
        if (text === null) throw new LabRefusal('lab-config.json ausente (veja o README do laboratório)');
        const config = parseLabConfig(text);
        const created = createLab({ sdk: Sentomaru, config, http: labHttp, platform: labPlatform, log });
        if (alive) {
          setLab(created);
          log.line('Laboratório pronto. Comece por Inicializar (configuração carregada, valores não exibidos).');
        }
      } catch (e) {
        const message = e instanceof LabRefusal ? e.message : 'configuração inválida';
        if (alive) setRefusal(message);
        log.line(`Configuração RECUSADO ${message}`);
      }
    })();
    return () => {
      alive = false;
    };
  }, [log]);

  // Sem toque: roteiro completo (labauto) ou roteiro e eventos das políticas (labpolicy), depois da abertura.
  useEffect(() => {
    if (!splash && lab && (flags.auto || flags.policy)) void lab.runLaunch(flags);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [splash, lab]);

  if (splash) return <LabSplash onDone={() => setSplash(false)} />;
  if (!lab) {
    return (
      <SafeAreaView style={styles.root}>
        <Text style={styles.text} testID="lab-refusal">{refusal ?? 'Carregando…'}</Text>
        <ScrollView><Text style={styles.log}>{log.visible.join('\n')}</Text></ScrollView>
      </SafeAreaView>
    );
  }
  const busy = lab.isBusy();
  return (
    <SafeAreaView style={styles.root}>
      <StatusBar barStyle="light-content" backgroundColor="#0C1D4A" />
      <Text style={styles.title}>Laboratório de eventos · HML</Text>
      <ScrollView contentContainerStyle={{ padding: 8 }}>
        {GROUPS.map((group) => (
          <View key={group}>
            <Text style={styles.group}>{GROUP_TITLES[group]}</Text>
            <View style={styles.grid}>
              {lab.buttons.filter((b) => b.group === group).map((b: LabButton) => (
                <Pressable
                  key={b.id}
                  testID={`lab-btn-${b.id}`}
                  disabled={busy}
                  onPress={() => void lab.press(b.id)}
                  style={({ pressed }) => [styles.button, busy && styles.buttonBusy, pressed && styles.buttonPressed]}
                >
                  <Text style={styles.buttonText}>{b.label}</Text>
                </Pressable>
              ))}
            </View>
          </View>
        ))}
        <Text style={styles.busy}>{busy ? '<executando…>' : ' '}</Text>
        <Text selectable style={styles.log} testID="lab-log">{log.visible.join('\n')}</Text>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#060A1C', padding: 8 },
  title: { color: '#fff', fontSize: 16, fontWeight: '600', padding: 8, backgroundColor: '#0C1D4A' },
  text: { color: '#fff', fontSize: 16, padding: 16 },
  group: { color: '#B8CCF2', fontWeight: 'bold', marginTop: 10, marginBottom: 4, marginHorizontal: 4 },
  grid: { flexDirection: 'row', flexWrap: 'wrap' },
  // Duas colunas, altura mínima de toque de 52.
  button: { width: '50%', padding: 3 },
  buttonBusy: { opacity: 0.5 },
  buttonPressed: { opacity: 0.8 },
  buttonText: { minHeight: 52, backgroundColor: '#1E4FB8', color: '#fff', fontSize: 14, textAlign: 'center', textAlignVertical: 'center', paddingHorizontal: 8, paddingVertical: 8, borderRadius: 6, overflow: 'hidden' },
  busy: { color: '#B8CCF2', marginTop: 8 },
  log: { color: '#fff', fontSize: 12, fontFamily: 'monospace' },
});

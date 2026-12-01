# Laboratório de eventos (Android nativo)

App de teste único (`br.com.ebees.sentomaru.lab`) que roda o roteiro de `docs/sdk/lab-eventos-especificacao-2026-11-18.md` e os eventos de `docs/sdk/lab-eventos-politicas-2026-11-18.md` (E01 a E15) contra o **HML**. Qualquer outro `environment` é recusado antes de o SDK ser criado. Não é produto.

1. **Configurar:** copie `lab-config.example.json` para `lab-config.json` com os valores do HML (escopo `poc-eval/lab-android/hml`, backend `.../android`). O arquivo é ignorado pelo Git. Entrega ao aparelho: `adb push lab-config.json /sdcard/Android/data/br.com.ebees.sentomaru.lab/files/` (ou `src/main/assets/lab-config.json` antes de compilar).
2. **Compilar:** `ANDROID_HOME=~/Library/Android/sdk ./gradlew :lab:assembleDebug` (a partir de `sdk/android`); testes sem aparelho: `./gradlew :lab:testDebugUnitTest`.
3. **Instalar e abrir:** `adb install -r lab/build/outputs/apk/debug/lab-debug.apk`. Instalar um SDK substitui o anterior no aparelho (mesmo pacote).
4. **Botões:** ciclo de vida, sinais, requisições assinadas, "Executar roteiro completo", "Executar TODOS os eventos das políticas" (inicializa e inscreve sozinho se preciso) e "Executar fumaça D22" (`SentomaruSmoke: SMOKE android <método> OK|FAIL`).
5. **Lançamento automático:** `adb shell am start -n br.com.ebees.sentomaru.lab/br.com.ebees.sentomaru.eventlab.LabActivity --ez labauto true` (roteiro) ou `--ez labpolicy true` (roteiro e eventos) ou `--ez labteto true` (ensaio do teto da 0242: 1 avaliação de `teto_ensaio`, ver `docs/sdk/lab-ensaio-teto-0242.md`).
6. **Log:** tag `SentomaruLab` (`adb logcat -s SentomaruLab`), uma linha por botão, só nomes e resultados (nunca sinal, sessionId, chave, assinatura, desafio ou token). A cópia fica em `lab.log`: `adb pull /sdcard/Android/data/br.com.ebees.sentomaru.lab/files/lab.log`.

Não provado em aparelho por esta entrega: tudo que usa o Keystore, o servidor e o HML (o coordenador roda).

Prova offline e lacunas dos SDKs: `docs/sdk/lab-eventos-nativos-prova-2026-11-23.md` (SDK 1.0.0-rc.1, pacotes locais).

## D-19 (instrumentação nativa, sem rede e sem `lab-config.json`)

Grupo de botões "D-19" com uma linha por linha da matriz (matriz adversarial D-19 do projeto): `adv-clean`, `adv-frida-server`,
`adv-frida-gadget`, `adv-frida-renamed`, `adv-objection`, `adv-lsposed`, `adv-ptrace`. A sonda é a mesma em todas (20 coletas do SDK com
`root_indicated` e `native_instrumentation`); o botão só rotula o log com a linha em medição. Registra uma linha por resultado,
`D-19 <linha> OK <n>x <sinal> <estado> {chaves do detail}`, e o custo em ms (`ms min= median= max= runs=`). Só códigos fixos do SDK
(nenhum caminho, nome de thread, pid ou endereço). Sem a configuração o app sobe e só estas ações funcionam. A ferramenta (Frida,
LSPosed, gdbserver) é colocada no aparelho por fora, pelo roteiro de aparelhos da D-19; nada disso foi medido em aparelho.

Lançamento direto de uma linha, sem tocar na tela (para o roteiro de aparelhos): `adb shell am start -n br.com.ebees.sentomaru.lab/br.com.ebees.sentomaru.eventlab.LabActivity --es labd19 adv-frida-gadget`; uma linha que não existe na matriz registra `D-19 ERRO linha-desconhecida`.

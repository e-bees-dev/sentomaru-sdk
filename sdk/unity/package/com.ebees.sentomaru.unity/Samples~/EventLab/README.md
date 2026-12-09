# Laboratório de eventos (Unity)

Um botão por evento que o Sentomaru monitora ou que o app pode provocar; o log mostra só nomes e resultados (nunca valor de sinal, `sessionId`, chave, assinatura ou token). Só HML: qualquer outro `environment` é recusado antes de criar o SDK.

1. Cena vazia, um GameObject com `SentomaruLabBootstrap` (monta a abertura com o logo e depois a tela de eventos).
2. Configuração: crie `lab-config.json` em `Application.persistentDataPath` do aparelho, com os campos de `lab-config.example.json` preenchidos para o seu app de HML. **Esse arquivo não entra no repositório.** Sem ele, valem os campos do Inspector.
3. Android: Minimum API Level 28 (ver a documentação do pacote). iOS: aparelho real para App Attest.
4. Botões: ciclo de vida (inicializar, enroll, rotação, renovação, reatestação no Android, reset), sinais do aparelho, requisições assinadas (válida, corpo adulterado, replay, rajada, host fora da lista) e "Executar TODOS os eventos das políticas" (E01 a E15). "Executar fumaça D22" imprime as linhas `SentomaruSmoke: SMOKE unity <método> OK|FAIL` que o script de aparelho lê.
5. Lançamento automático: argumento `-labauto` (roteiro completo) ou `-labpolicy` (roteiro e eventos das políticas).
6. Os sinais vão em `x-sentomaru-signals`, montado pelo próprio exemplo a partir de `CollectSignalsSnapshotAsync` (aceita o digest esperado do app) e assinado junto da requisição. O lugar declarado vai em `x-sentomaru-location`, passado em `optional` e coberto pela assinatura (integridade em trânsito, não prova de lugar). Em um app, prefira `SentomaruUnityWebRequest.SignAsync(..., includeSignals: true)`.

O logo (`Resources/sentomaru-logo.png`) é a versão PNG do logo do produto; sem ele a abertura mostra só o gradiente e a legenda.

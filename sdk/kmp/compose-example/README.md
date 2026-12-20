# Exemplo Compose Multiplatform sobre o módulo KMP (K5)

App mínimo (Android + iOS) que mostra o `state()` do Sentomaru pela tela Compose. **Não é produto nem artefato.** O módulo KMP não depende de Compose nem de UI:
o exemplo prova a convivência, não oferece componentes.

- O cliente é criado **fora da composição** (na `Activity` e no `MainViewController`), não num `remember`: a composição pode ser descartada e não é dona de estado de segurança.
- As chamadas são `suspend` e rodam fora da thread principal dentro do módulo (Android: `Dispatchers.IO` serial; iOS: *callbacks* do Swift).
- Escopo `example` e host `consumer.example` são **marcadores**.

## Compilar (Android; iOS em macOS com Xcode)

Pré-requisito: o módulo KMP e o SDK nativo publicados no Maven local (`sdk/kmp/README.md`).

```bash
export ANDROID_HOME=$HOME/Library/Android/sdk
sdk/android/gradlew -p sdk/kmp/compose-example :shared:testAndroidHostTest :androidApp:assembleDebug
sdk/android/gradlew -p sdk/kmp/compose-example :shared:linkDebugFrameworkIosSimulatorArm64
cd sdk/kmp/compose-example/iosApp && xcodebuild -scheme ComposeExample -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath build/dd CODE_SIGNING_ALLOWED=NO FRAMEWORK_SEARCH_PATHS="$PWD/../shared/build/bin/iosSimulatorArm64/debugFramework" build
```

## Combinação testada (única)

| Peça | Versão |
|---|---|
| Módulo KMP / SDK nativo | `1.0.0-rc.1` (a mesma) |
| Kotlin | 2.2.10 |
| Android Gradle Plugin | 9.4.1 |
| Gradle | 9.8.1 |
| Compose Multiplatform | 1.10.3 (`runtime`, `foundation`); `material3` 1.9.0 |
| Xcode / simulador | 27.1 / iPhoneSimulator 27.1 |

**Não prometemos faixas não testadas.** Observado: o Compose Multiplatform **1.8.2 falha** com o plugin Android KMP do AGP 9.4.1
(`KotlinMultiplatformAndroidComponentsExtension.onVariant` inexistente); o 1.10.3 funciona. O que foi executado: `testAndroidHostTest` (2 testes) e `assembleDebug`;
`linkDebugFramework` para simulador e dispositivo; compilação dos fontes Swift do host para simulador sem assinatura. **Não executado:** o app no simulador ou em aparelho
(sem projeto Xcode no repositório), nenhuma atestação, nenhuma rede.

## Fluxo mínimo: `enroll` e `bind_session` em `commonMain`

[`BindSessionFlow.kt`](shared/src/commonMain/kotlin/example/BindSessionFlow.kt) é o código comum às duas plataformas: se `state()` diz que a instalação não está inscrita,
chama `enroll(challenge)`; depois assina com `sign("POST", bindUri, "bind_session", body)`. Só usa métodos do [`kmp-api-v1`](../../../contracts/sdk/kmp-api-v1.md).
O SDK renova a sessão vencida antes de assinar. Uma instalação `KeyInvalidated` não é reinscrita pelo exemplo: o `sign` devolve o código estável do SDK nativo, sem reescrita.

**O `evaluate` não é chamada do cliente.** É o que o backend do consumidor faz, com o adaptador de servidor ([`server-adapter-v1`](../../../contracts/sdk/server-adapter-v1.md)),
ao receber a requisição assinada. O `challenge` de inscrição também vem do backend. O exemplo não traz nenhum dos dois.

**Versão configurada na árvore:** módulo KMP e SDK nativo `1.0.0-rc.4`.

**Versões suportadas (as testadas, nenhuma faixa):** módulo KMP e SDK nativo `1.0.0-rc.2`; Kotlin 2.2.10; AGP 9.4.1; Gradle 9.8.1; Compose Multiplatform 1.10.3 (tabela acima);
Android `minSdk` 28; iOS 15 ou mais novo ([`platform-matrix.json`](../platform-matrix.json)).

**Como foi verificado (sem aparelho, sem rede):**

```bash
sdk/android/gradlew -p sdk/kmp/compose-example :shared:testAndroidHostTest   # BindSessionFlowTest: 3 casos com cliente falso
python3 -m unittest verification/devsecops/test_kmp_example_contract.py      # o fonte do exemplo contra os contratos
```

**Não provado:** `enroll` e `sign` com o SDK real (só um cliente falso); atestação, Keychain e Secure Enclave; qualquer chamada de rede ou de servidor, incluindo o `evaluate`;
o código no iOS (o teste Gradle roda só no host Android; a compilação para iOS do exemplo não foi refeita com este arquivo); build iOS num Mac sem o toolchain Kotlin/Native
(ver `sdk/kmp/toolchain-pins.json`); a política de `bind_session` em tráfego real ([`api-coverage-v1`](../../../contracts/api/api-coverage-v1.md): «não provada»).

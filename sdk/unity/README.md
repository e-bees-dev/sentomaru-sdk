# sdk/unity: SDK Unity do Sentomaru (D-22d)

Escopo da 1ª versão: Unity 2022.3 LTS+, distribuição privada, sem Unity no CI, sem escudo; `sealed*`/`reattest*` só no Android (`SentomaruCapabilities`).

| Pasta | Conteúdo |
|---|---|
| `package/com.ebees.sentomaru.unity` | pacote UPM (fontes versionados; AAR, xcframework e a cópia da fachada entram só no tarball) |
| `android/` | módulo Gradle que compila `sdk/hybrid-core` num AAR (não construído em CI; ver cabeçalho do `build.gradle.kts`) |
| `tools/package_unity.py` | monta o tarball reproduzível (`.meta` determinísticos, `#nullable enable` na cópia da fachada), grava `SHA256SUMS`, `--check-inputs` |
| `tools/run_editor_tests.sh` | roda EditMode e PlayMode num Editor instalado (projeto descartável com o tarball em `testables`) |
| `tools/build_android_example.sh`, `example/` | exemplo mínimo copiável e o build de um APK de debug em modo batch |

Prova em aparelho (tarball `1.0.0-rc.1`, nada publicado): **aparelho Android real** com Unity 6000.3.28f1 e 2022.3.62f3 (IL2CPP, arm64, JDK 17 ou o do Editor): `initialize`, sinais, enroll, renovação, rotação, requisição assinada aceita e o roteiro de eventos E01 a E15 contra o HML de laboratório (`docs/sdk/provas/unity-aparelho-2026-11-28.md`); **iPhone 13** (iOS 27.2.1, Xcode 27.1) só no smoke de 18/11; simulador iOS: exportação, `xcodebuild` sem perfil e `state=NotEnrolled` (`docs/sdk/provas/unity-ios-simulador-2026-11-30.md`, `sdk/unity/tools/build_ios_simulator_example.sh`). Unity 2022.3 não roda em iOS 27 (UIScene; um app de controle sem Sentomaru também morre). **Não provados:** enroll no iOS (App Attest), release com minificação do Java, os jogos de clientes. O caminho de um projeto novo até o primeiro pedido assinado aceito está em "Do projeto novo à primeira requisição assinada", mais abaixo.

Android: o módulo `android/` compila com **Gradle 8.14** (o wrapper de `sdk/android`, 9.8.1, quebra o AGP 8.11.1 com `InternalProblems`). Com `ANDROID_HOME` definido e JDK 17, depois de publicar o SDK no repositório Maven local (`cd sdk/android && ./gradlew publishAllPublicationsToLocalRepoRepository`):

```bash
cd sdk/unity/android && gradle-8.14 -q assembleRelease collectUnityLibs   # saída: build/unity-plugins
```

`gradle-8.14` é o executável de uma instalação do Gradle 8.14 que **você** baixa (o repositório não traz um wrapper dessa versão; o de `sdk/android` é o 9.8.1 e não serve aqui). O app Unity precisa de minSdk 28 e NDK r27c (ver `Documentation~/index.md`).

Camadas e onde são provadas:

| Camada | Onde | Prova hoje |
|---|---|---|
| Fachada `sdk/dotnet/Sentomaru.Hybrid` (`net10.0;netstandard2.1`, C# 9) | `dotnet test` da solution do .NET | xUnit nos dois alvos de compilação; `Sentomaru.Hybrid.Unity.Tests` executa a fachada compilada em `netstandard2.1` |
| `TextChannelNativeSentomaru`, `TextJson`, `UnsupportedPlatformNativeSentomaru`, `SignedRequestHeaders` | `Sentomaru.Hybrid.Unity.Tests` | xUnit dirigido pelo contrato e pelos vetores |
| Camada de texto iOS (`sentomaru_call`/`sentomaru_free`) | `sdk/ios-hybrid-core`, `swift test` (Mac) | conversões e recusas; sem App Attest |
| Estrutura do pacote e do tarball | `python3 verification/sdk/test_package_unity.py` | asmdef, `link.xml`, `.meta`, versões, reprodutibilidade |
| `Tests/Editor` (28 testes de EditMode: canal de texto, `sealed*`, reatestação, códigos de erro, sinais, `UnityWebRequest` real, etapa do Gradle) e `Tests/Runtime` (4 de PlayMode) | `bash sdk/unity/tools/run_editor_tests.sh --unity <versão> --out <dir>` | **32/32 (28 + 4) no Unity 2022.3.62f3 e no 6000.3.28f1** (Editor arm64, batch) |
| Módulo `android/`: compila o AAR e confere por reflexão os nomes que o C# chama por JNI | `UnityJniContractTest` (JVM, 3 testes), job de PR `unity-android-tests` quando `sdk/unity/` muda | compila e testa em Gradle 8.14 com dependências verificadas (`android/gradle/verification-metadata.xml`); nunca rodou na CI ainda |
| `AndroidTextTransport` (JNI), `IosTextTransport`, post-processor, módulo Gradle | aparelho | aparelho Android: provado (ver acima, `docs/sdk/provas/unity-aparelho-2026-11-28.md`); iOS: só o smoke de 18/11 |

XCFramework iOS (só macOS com Xcode; não publica nada). É uma biblioteca **estática** (`sentomaru_call`/`sentomaru_free` entram no player via `DllImport("__Internal")`): as três targets do SwiftPM (`SentomaruCore`, `Sentomaru`, `SentomaruHybridCore`) são fundidas num `.a` por slice.

```bash
bash sdk/unity/tools/build_xcframework.sh --out build/unity-xcframework            # só aparelho (arm64, iOS 15+)
bash sdk/unity/tools/build_xcframework.sh --out build/unity-xcframework --with-simulator   # acrescenta o simulador arm64 (sem App Attest)
```

Saída: `build/unity-xcframework/SentomaruHybridCore.xcframework`, o argumento de `--ios-xcframework` abaixo. Requer Xcode com o SDK iOS instalado; leva cerca de 20 s.

Montar o tarball (sem binários nativos, só para conferir a estrutura):

```bash
python3 sdk/unity/tools/package_unity.py --out build/unity
```

`package_unity.py` grava `SHA256SUMS` ao lado do tarball. Com `--check-inputs`, recusa (código 3) diretórios de binários errados: AAR `sentomaru-unity.aar` sem dependências, xcframework sem `Info.plist` ou sem fatia `ios-*`.

Com os binários: `--android-libs <dir com sentomaru-unity.aar e dependências> --ios-xcframework <SentomaruHybridCore.xcframework>`.

## Do projeto novo à primeira requisição assinada

Caminho medido em 30/11/2026 (`docs/sdk/provas/esforco-integracao-unity-2026-11-30.md`): projeto novo no Unity 2022.3.62f3, só este pacote, contra um backend de terceiro local, até o primeiro pedido assinado aceito (Android, emulador). Nada é publicado nem enviado.

1. **Bibliotecas Android e tarball** (JDK 17, `ANDROID_HOME` definido, Gradle 8.14 instalado por você; os três primeiros comandos da seção "Android" acima e depois):

   ```bash
   python3 sdk/unity/tools/package_unity.py --out build/unity --android-libs sdk/unity/android/build/unity-plugins --check-inputs
   ```

2. **Projeto novo e pacote.** Crie o projeto (Unity 2022.3 ou 6000.x) e instale o `.tgz` por *Package Manager > Add package from tarball…* ou, sem abrir o Editor, acrescentando `"com.ebees.sentomaru.unity": "file:/caminho/com.ebees.sentomaru.unity-<versão>.tgz"` a `Packages/manifest.json` (o Editor resolve o `file:` na abertura). O `manifest.json` de um projeto novo já traz `com.unity.modules.androidjni` e `unitywebrequest`. Player: IL2CPP, Minimum API Level 28, `applicationId` igual ao do escopo no Sentomaru.
3. **TLS do seu backend de laboratório (certificado autoassinado).** São duas pilhas, e as duas precisam confiar no certificado: (a) a **inscrição** é feita pelo lado nativo (o AAR), que lê o `network-security-config` do app: ponha um `Assets/Plugins/Android/<nome>.androidlib/` com `AndroidManifest.xml` (`<application android:networkSecurityConfig="@xml/...">`), `project.properties` (`android.library=true`) e `res/xml/...` + `res/raw/<cert>.pem` com `<certificates src="@raw/<cert>"/>`; (b) o **pedido do desafio e os pedidos assinados** passam pelo `UnityWebRequest`, que usa o TLS do Unity: dê um `CertificateHandler` que compara o SHA-256 dos bytes DER recebidos com o do seu certificado (`SHA256.Create().ComputeHash(certificateData)`). **Não use `cert.GetCertHash(HashAlgorithmName.SHA256)`**: no Unity 2022.3 (IL2CPP, Android) ele lança `PlatformNotSupportedException` e o handler, ao falhar, recusa o certificado (o pedido volta com `SSL CA certificate error`). O construtor `new X509Certificate2(bytes)` e `GetCertHash()` (SHA-1) funcionam; o seguro é o SHA-256 dos bytes DER. Um certificado de autoridade confiável dispensa os dois passos.
4. **Código do app**, na ordem: `SentomaruUnity.Create()`; `InitializeAsync(org, app, env, enrollmentUrl, hosts)` (a `enrollmentUrl` é `<seu backend>/integrity/v1/<org>/<app>/<env>/installations`; `hosts` é só o nome do host, sem porta); o desafio vem do seu backend (`POST /integrity/challenges`, que exige o **seu** login) e vira `EnrollmentChallenge.FromBackendResponse`; `EnrollAsync`; e cada pedido protegido sai por `SentomaruUnityWebRequest.SignAsync(sdk, request, "<operação>")` antes de `SendWebRequest` (veja `Documentation~/index.md`). O backend é o do `integrations/samples/aspnetcore-third-party` mais um login e HTTPS seus (`docs/devsecops/GUIA_TERCEIRO.md`, seção 3).
5. **Build Android.** Em batch: `Unity -batchmode -nographics -projectPath <projeto> -buildTarget Android -executeMethod <seu método de build>`. No **2022.3** o Editor usa o JDK e o NDK embutidos (JDK 11, NDK r23b) quando *Preferences > External Tools* os aponta; se a máquina aponta para as ferramentas do 6.x (JDK 17, NDK r27c), o build do 2022.3 falha por JDK ou NDK. O APK **só arm64** instalou e rodou num emulador x86_64 com Android 14 (a imagem `google_apis` traz a tradução ARM; `primaryCpuAbi=arm64-v8a`); numa imagem sem a tradução, inclua `X86_64` em `Target Architectures`.
6. **Resultado esperado** no `logcat` (tag `Unity`), com o seu backend: enroll aceito, o pedido assinado em 200 e o mesmo pedido sem assinatura em 401 (o servidor decide a política; num ambiente sem política publicada vale a política padrão embutida).

## Ensaio sem envio do pacote rc.1

Nada é publicado, enviado nem assinado; tudo roda na máquina e termina em um diretório temporário.

```bash
OUT=$(mktemp -d)
python3 sdk/unity/tools/package_unity.py --out "$OUT/a"
python3 sdk/unity/tools/package_unity.py --out "$OUT/b"
shasum -a 256 "$OUT"/a/*.tgz "$OUT"/b/*.tgz            # os dois SHA-256 têm de ser iguais (tarball reproduzível)
tar tzf "$OUT"/a/*.tgz | grep -c '\.meta$'              # .meta presentes; Documentation~ e Samples~ sem .meta
tar xzOf "$OUT"/a/*.tgz package/package.json | grep '"version"'   # 1.0.0-rc.1
python3 verification/sdk/test_package_unity.py
dotnet test sdk/dotnet/Sentomaru.Hybrid.Unity.Tests
```

Sem `--android-libs` e `--ios-xcframework` o tarball não leva binários nativos: serve para conferir estrutura, versões e reprodutibilidade. Para um tarball com binários (ainda local): `bash sdk/unity/tools/build_xcframework.sh --out "$OUT/xcf"`, o Gradle do módulo `android/` (ver acima) e `package_unity.py ... --android-libs <dir> --ios-xcframework "$OUT/xcf/SentomaruHybridCore.xcframework"`. Instalar num projeto de teste é *Package Manager > Add package from tarball* no Editor; não há registro nem upload nesse roteiro. O que sobra para um Editor está em `Documentation~/index.md`.

## Publicação no CodeArtifact (desenhada, nada publicado)

Decisão de release (26/11/2026): canal do tarball = AWS CodeArtifact (o feed que o ASP.NET já usa; domínio `sentomaru`, repositório `nuget`, formato *generic*, `namespace` `ebees`, pacote `com.ebees.sentomaru.unity`); o rc.1 é só arm64 (armv7 fica como adendo). O fluxo é `tools/devsecops/unity_release.py`, no estilo do SDK e da CLI:

```bash
python3 sdk/unity/tools/package_unity.py --out build/unity --android-libs <dir> --ios-xcframework <xcframework> --check-inputs
python3 tools/devsecops/unity_release.py package --tarball build/unity/com.ebees.sentomaru.unity-<v>.tgz --out dist --repository <org/repo> --ref <ref> --workflow-path <workflow> --commit <sha>
python3 tools/devsecops/unity_release.py check   --dist dist
python3 tools/devsecops/unity_release.py sign    --dist dist --cosign <cosign> --cosign-sha256 <pin>   # só no workflow de release (OIDC, OpenBao)
python3 tools/devsecops/unity_release.py publish --dist dist                                           # simulação: imprime os comandos
python3 tools/devsecops/unity_release.py publish --dist dist --execute                                 # só no workflow de release, com a credencial dele
```

O conjunto é o tarball, o SBOM CycloneDX (`sentomaru-unity-sbom-<v>.cdx.json`, dependências Android do `sdk/unity/android/gradle.lockfile` que o tarball leva, sem as que o Unity já fornece), `statement.json` (in-toto/SLSA, sujeitos: tarball, SBOM e `SHA256SUMS`), `signature.sigstore.json` (cosign `sign-blob` com a chave de release do OpenBao, a mesma da CLI e do SDK) e `SHA256SUMS`, publicado por último: uma versão com `SHA256SUMS` está completa. A versão publicada nunca é sobrescrita. `verification/devsecops/test_unity_release.py` cobre tudo offline com `aws`, cosign e o assinador falsos; **nada foi assinado nem publicado**, e nenhuma credencial nova existe. O workflow é `.github/workflows/unity-release.yml` (manual, só `main`; `ios`, `package`, `sign`, `publish`, com simulação por padrão e `execute` explícito); ele **nunca rodou**, só passou no `actionlint` e em testes de texto das travas. O roteiro de quem dispara, o que falta liberar (papel do OpenBao, permissão `codeartifact:PublishPackageVersion`, Environments, runner do xcframework) e o ensaio feito estão no roteiro de release interno, que não faz parte desta árvore.

## Preparo de release (nada ligado)

O tarball é artefato de release, não versionado (gate `check_no_binaries.py`). O `unity-release.yml` já faz os três passos que antes estavam por fazer (xcframework e Gradle do módulo `android/`, `package_unity.py --check-inputs`, tarball no `SHA256SUMS` e na declaração assinada, com a conferência das versões de `package.json`, `build.gradle.kts` e `gradle.properties`); o `sdk-release.yml` não foi alterado.

## Limite do RASP no emulador

Depurador conectado (`jdwp_connected`) não provado no emulador; ver L57 para os itens de aparelho real.

Desde a w202 (14/12/2026) a fachada C# expõe o sinal nativo do Android tipado: `SignalsReader.ReadDebuggerAttached(snapshot.Find("debugger_attached"))` devolve `JdwpConnected` e `JdwpWaiting` (`true`, `false` ou `null` quando a chamada não rodou, com o código em `NotMeasured`). A prova é só a cadeia de vetores Kotlin para C# (`contracts/sdk/hybrid-bridge-v1-vectors.json`, seção `debuggerAttached`), sem emulador nem aparelho; o sinal segue `client_observed` e evadível, e não vê depurador nativo.

# Guia de ponta a ponta para terceiros

Do zero até a primeira requisição aceita: o app Android (Kotlin, Java ou Flutter) assina as chamadas com o SDK, o
seu backend confere a prova com o adaptador .NET, e o CI do app passa pelos portões de política e pela proteção
pós-build `sentomaru protect`. Este guia **não repete** os guias canônicos: ele dá a ordem e diz em que seção de cada
um está o detalhe. Onde os dois divergirem, vale o guia canônico.

Quem quer só a proteção pós-build, sem SDK no app, começa pela seção
[Só pós-build (sem SDK)](#só-pós-build-sem-sdk): ela diz o que pular.

O SDK nos três transportes, o backend, os portões e a execução real com keystore foram exercitados no HML pelo
repositório externo de exemplos, com
três apps que consomem só o que o Sentomaru publica. Os passos abaixo apontam para os arquivos dele como exemplo
pronto. A assinatura com OpenBao, o GitLab CI e o Play App Signing seguem a documentação canônica, sem exemplo
executado nesse repositório.

## Estado e limites (29/11/2026)

- **Sem SLA.** A distribuição da CLI é a de HML, assinada pela chave `shield-cli-release-hml-g1`. O operador diz em
  que ambiente fica o seu escopo.
- **Repositório público de distribuição.** O SDK Android, o plugin Flutter e as Actions vêm de
  `e-bees-dev/sentomaru-sdk`, que é público: não há token de leitura a pedir ao operador. Hoje a CLI publicada vem do
  **bucket S3 público**, com `curl`, e é sempre verificada antes de rodar. As Actions `protect` e `policy-gate` e o
  release espelho `cli-v*` **ainda não estão publicados** nesse repositório; até o operador anunciar a publicação, os
  exemplos de CI usam o bucket.
- **Pós-build só Android.** A CLI protege APK e AAB; não protege `.ipa`. O plugin Flutter tem lado iOS (App Attest,
  [README do plugin](../../sdk/flutter/sentomaru_flutter/README.md)), que é só SDK, sem etapa pós-build.
- **Cobertura do transporte.** São assinados o OkHttp com `addSentomaru`, as chamadas feitas por
  `SentomaruUrlConnection.send` e o Dio com `addSentomaru`. Um `url.openConnection()` direto, outro cliente HTTP,
  WebView e Cronet não são. A CLI confere só que o SDK ou o plugin está linkado no app, não que a linha foi chamada
  com as rotas certas (aviso `network-signing-install-line`). Quem recusa uma chamada sem assinatura é o backend.
- **A execução real da CLI publicada (`cli-v0.6.5`, de 09/12/2026) aceita AAB e APK.** Com APK: `runtime-injection`, `ui-shield` e
  `asset-encryption`; `network-pinning` dá `control-failed`; o relatório de proteção só cobre AAB. Um APK de
  laboratório protegido com `asset-encryption` foi instalado e lido em aparelho Android em 21/11/2026 (prova aprovada
  com a CLI 0.6.3, evidência por tamanho lido, não por hash). A 0.6.5 não foi provada em aparelho: o dono dispensou
  essa prova em 08/12/2026. Versões anteriores: [histórico do estado da CLI](CLI_PIPELINE_HISTORICO.md).
- **O registro da build é declaração.** O Sentomaru não vê o binário: os digests e o `signed` da corrida são o que a
  CLI declarou com a credencial `shield-builder`.

## Só pós-build (sem SDK)

A oferta de entrada é o **pós-build do Shield com SBOM**. São duas etapas, e cada uma pede uma coisa diferente ao
cliente.

**1. Pós-build: só o binário.** Pede o APK ou o AAB de release do app e um passo no CI (ou numa shell). Não pede SDK no
app nem backend: pule as seções 2, 3, 4 e 7, que valem só para quem usa o SDK. Do operador, peça o escopo, o pino da
chave de release, a credencial `shield-builder` e o endereço da API (seção 1); a credencial `consumer` não é usada.

- **Perfil.** Só a `runtime-injection` (e, se quiser, os controles opcionais do
  [CLI_PIPELINE §2](CLI_PIPELINE.md#2-perfil-de-proteção-no-repositório-do-app)). Não ponha `network-signing`: sem o
  SDK, a CLI sai 5 (`app-incompatible`). O campo `enrollmentUrl` é obrigatório, um endereço `https://` com host; o
  runtime injetado desta versão só o guarda e não faz nenhuma chamada a ele. Sem backend de inscrição, use um endereço
  `https://` do seu domínio, por exemplo o host da API que o app já chama.
- **O que o pós-build muda no app, medido (emulador local, 30/11/2026).** `runtime-injection`: o app ganha o
  `classes2.dex` do runtime e o `InitProvider` no manifesto, e `SentomaruRuntime.isInitialized()` passa a ser `true`
  antes da primeira tela; **não** inscreve o aparelho, não assina requisições e não faz chamada de rede (a API não viu
  nenhuma). `ui-shield`: nas telas listadas a janela sai com `FLAG_SECURE` e a captura de tela devolve vazio; as
  outras telas ficam como eram. `asset-encryption`: o arquivo marcado some de `assets/` e entra selado em
  `assets/sentomaru/sealed/`; o app só o lê pelo SDK ou pelo plugin. O leitor recusa um selado adulterado ou ausente
  (`integrity`, `format-unsupported`, `not-sealed`), e a opção `allowPlainFallback = true` só vale em build depurável: em
  release o Android a ignora, e a CLI avisa (`asset-encryption-plain-fallback`) quando a entrada não é depurável. O pós-build **não** inscreve, não assina rota
  e não faz chamada de rede; `ui-shield` não cobre diálogos, câmera, root nem hook; `asset-encryption` é ofuscação, não
  segredo.
- **Permissão `INTERNET`** no manifesto principal do app. Sem ela, a CLI sai 5 (`permission-missing`). Um app Flutter
  do template padrão só a declara nos manifestos de debug e profile: acrescente-a em
  `android/app/src/main/AndroidManifest.xml`.
- **Entrada assinada.** O APK de entrada precisa estar assinado. O `assembleRelease` sem `signingConfig` sai sem
  assinatura e a CLI recusa com saída 3 (`input-signature`, `JAR_SIG_NO_MANIFEST`), já no `--dry-run`. Assine com a
  chave de release do app (ou, só para o `--dry-run`, com uma chave de teste descartável). Visto nos labs Capacitor e
  KMP em 29/11/2026. Exemplo, com `apksigner` das build-tools do Android SDK e uma keystore `app.p12` (senha pelo
  ambiente, nunca na linha de comando): `apksigner sign --ks app.p12 --ks-key-alias <alias> --ks-pass env:KS_PASS
  --min-sdk-version 28 --v1-signing-enabled false --out app-signed.apk app-release-unsigned.apk`. Medido em 29/11/2026
  no `protect-gate-app`, sem SDK: com o APK assinado assim, o `--dry-run` saiu 0.
- **CLI**: do bucket, verificada antes de rodar ([CLI_PIPELINE §1a](CLI_PIPELINE.md#1a-distribuição-verificada-g-03f));
  o bloco é de Linux, e a mesma seção diz o que muda no macOS.
- **Por framework**: o comando que gera o APK de release, onde ele sai e a armadilha de cada um (React Native, Capacitor,
  Cordova, KMP, .NET MAUI e Unity; a mais comum é o APK sem assinatura, que a CLI recusa com saída 3) estão na tabela do
  [CLI_PIPELINE §3f](CLI_PIPELINE.md#3f-pós-build-por-framework-apk-de-release).
- **Compatível**: o `--dry-run` sai 0 e grava o relatório, sem registrar nada. Um APK exige `--sign none` já no
  `--dry-run` ([CLI_PIPELINE §3e](CLI_PIPELINE.md#3e-apk-e---sign-keystore)).
- **Evidência**: a execução real com a credencial `shield-builder`, com `registration.status = registered` no
  relatório (seção 6). Com APK, a assinatura é `--sign keystore` ([CLI_PIPELINE §3e](CLI_PIPELINE.md#3e-apk-e---sign-keystore)).

**2. SBOM: o plugin CycloneDX no build Gradle do app.** Pede o plugin `org.cyclonedx.bom` no Gradle do app; não pede
SDK. O portão de política confere o perfil, o SBOM e as dependências vulneráveis conhecidas
([CLI_PIPELINE §3c](CLI_PIPELINE.md#3c-portões-de-política-g-02)). **Não há extração de SBOM a partir de um APK pronto:**
quem entrega só o binário, sem o projeto Gradle, tem a primeira etapa e não tem esta.

**Dois jeitos de gerar o SBOM, com o mesmo resultado.** (a) O plugin no `build.gradle.kts`, como abaixo: fica versionado no seu
repositório. (b) `sentomaru sbom --project . --out bom.json`, a partir da `cli-v0.6.4`: não pede edição do Gradle; a CLI aplica o mesmo
plugin `2.3.1` por um init script. **Nos dois, o Gradle baixa o plugin na primeira vez** (portal de plugins do Gradle). O `sentomaru
sbom` não tem modo offline: num runner sem saída de rede ele falha nesse passo (saída 3, `gradle cyclonedxBom exited ...`), a menos que
o cache do Gradle já tenha o `org.cyclonedx:cyclonedx-gradle-plugin:2.3.1` e as dependências dele, ou que você passe um SBOM já gerado
com `--gradle-bom`. A partir da versão seguinte à 0.6.5 a CLI imprime o aviso `sbom-notice: network-required` no stderr antes de chamar o Gradle.

**App novo, sem dependências, reprova o portão.** Um app que só usa classes da plataforma gera um SBOM com 0 componentes, e o portão
sai 4 (`sbom-no-components`), mesmo com perfil e SBOM válidos: SBOM vazio nunca é aprovado, porque nada foi conferido, e não há opção
para aprová-lo. Não é erro de configuração. Confira se o SBOM cobre
`releaseRuntimeClasspath`; se o app não tem mesmo dependência, o portão passa quando a primeira entrar (o modelo do Android Studio já
traz `androidx`).

Configuração medida em 29/11/2026 (plugin `2.3.1`, Gradle 8.14, AGP 8.9.1), no `build.gradle.kts` do módulo do app:

```kotlin
plugins { id("com.android.application"); id("org.cyclonedx.bom") version "2.3.1" }
tasks.cyclonedxBom {
    includeConfigs.set(listOf("releaseRuntimeClasspath"))   // só o que vai no app
    includeLicenseText.set(false)                           // sem o texto das licenças
}
```

- **Sem `includeConfigs`, o SBOM leva as ferramentas do build** (lint, R8, testes: netty, guava, protobuf). Num app de
  duas dependências foram 127 componentes em vez de 28, e o portão **reprovou com saída 5** (21 achados) por bibliotecas
  que não entram no APK. Com `releaseRuntimeClasspath` o mesmo app passou (saída 0). Use a configuração que o seu APK de
  release realmente empacota. Em apps novos com o plugin do Sentomaru, a configuração padrão (sem `includeConfigs` nem `includeLicenseText`) deu
  3,59 MiB e 278 componentes (Flutter) e 2,40 MiB e 191 (React Native), **os dois acima do teto de 2 MiB**; com
  `releaseRuntimeClasspath` e sem o texto das licenças, 0,20 MiB e 111, e 0,21 MiB e 93. Use as duas opções, não só uma.
- **O SBOM do Gradle não cobre Dart nem npm, e pode listar mais do que o APK leva.** Medido em 30/11/2026 em apps novos de Flutter e
  React Native: o arquivo só tem `pkg:maven`. Os 74 pacotes de `pubspec.lock` (Flutter) e os pacotes npm do `package-lock.json`
  (React Native) **não entram**; o servidor aceita `pkg:pub` e `pkg:npm`, mas **ainda não há caminho recomendado** para gerá-los: nenhum gerador de Dart ou de npm foi testado ou liberado, e a reavaliação diária não vê vulnerabilidade nesses pacotes até que haja. Com o
  R8 ligado (o padrão do Flutter em release), 34 dos 111 componentes do SBOM tinham todas as classes removidas do APK: o
  SBOM superestima o que vai no app. Um aviso numa dessas bibliotecas não é, por si só, código vulnerável no APK.
  Medido de novo com o app chamando o Sentomaru e o R8 ligado nos dois: as cinco AARs/JAR do SDK **continuam no APK**, encolhidas
  (58% das classes no Flutter, 74% no React Native); o SBOM listava 34 componentes a mais que o APK no Flutter e 16 no React Native
  (que sem R8 tinha 0). Nenhuma biblioteca de terceiros do APK ficou sem componente. Não rodei esses apps em aparelho.
- **Sem `includeLicenseText.set(false)`, o arquivo tem o texto das licenças:** 1,89 MB contra 63 KB. A rota que recebe o
  SBOM aceita até **2 MiB**; um app maior estoura (413: `sbom-too-large` direto na API; atrás de um proxy, o código pode ser outro, por exemplo `body-limit`).
- **O arquivo sai no módulo do app** (`app/build/reports/bom.json`), não na raiz. Rode `./gradlew :app:cyclonedxBom`.
- **Depois de mudar uma dependência, force a regeração.** A tarefa `cyclonedxBom` do plugin declara como entrada só as
  próprias opções (nome, versão, `includeConfigs` e semelhantes), **não as dependências resolvidas**: com o SBOM já
  gerado e as opções iguais, o Gradle responde `UP-TO-DATE` e mantém o arquivo velho, tanto ao acrescentar quanto ao
  tirar uma dependência (medido com a configuração padrão e com a sua). Num CI de checkout limpo isso não aparece; numa
  máquina de desenvolvimento ou com cache de build, sim, e o portão aprova o SBOM antigo sem aviso. Rode com `--rerun`
  ou acrescente `outputs.upToDateWhen { false }` à tarefa (`tasks.cyclonedxBom { outputs.upToDateWhen { false } }`).
- **Projeto com verificação de dependências do Gradle** (`gradle/verification-metadata.xml`). Acrescentar o plugin falha com
  `Dependency verification failed ... org.cyclonedx.bom.gradle.plugin-2.3.1.pom`: o plugin precisa entrar nos checksums
  do seu projeto (o fluxo de `--write-verification-metadata` do Gradle, que não testei aqui). Não desligue a verificação para gerar o SBOM.
- **Projeto Groovy com `buildscript` (Capacitor, Cordova, React Native).** O plugin vem do portal de plugins do Gradle,
  não do Maven Central nem do Google: sem `gradlePluginPortal()` nos `repositories` do `buildscript`, o
  `classpath 'org.cyclonedx:cyclonedx-gradle-plugin:2.3.1'` não resolve. No `app/build.gradle`: `apply plugin:
  'org.cyclonedx.bom'` e `cyclonedxBom { includeConfigs = ['releaseRuntimeClasspath']; includeLicenseText = false }`.
  Num app Capacitor com o plugin do Sentomaru, o SBOM com a configuração padrão tinha 3,05 MB (acima do teto de 2 MiB) e
  com a configuração acima, 163 KB.
  **Cordova:** `cordova platform rm android` e `platform add android` regeneram `platforms/android` e apagam os três ajustes
  (`repositories.gradle`, `build.gradle`, `app/build.gradle`); `cordova prepare` não os apaga. O plugin `sdk/cordova` traz um
  gancho (`scripts/sbom-gradle-hook.js`) que os refaz de forma idempotente, **desligado por padrão**: para ligar, ponha
  `<preference name="SENTOMARU_SBOM_GRADLE" value="true" />` no `config.xml` do app. Desligado, ele não toca em arquivo
  nenhum e escreve uma linha dizendo como ligar. Ligado, muda o `build.gradle` do projeto Android gerado (classpath do plugin
  CycloneDX 2.3.1, do portal de plugins do Gradle). Medido com cordova-android 13.0.0 e 15.1.0. `cordova platform update
  android` não serve de caminho de atualização: o cordova-android responde `updatePlatform is not callable ... do this
  manually`; use `platform rm` e `platform add android@<versão>`. Num app **sem** o plugin do Sentomaru, salve o código
  abaixo (o mesmo arquivo) como `hooks/sbom-gradle-hook.js` e registre no `config.xml`, no nível de `<widget>`, com a mesma
  preferência: `<hook type="after_platform_add" src="hooks/sbom-gradle-hook.js" />` e o mesmo com `after_prepare`. Se o
  modelo gerado pelo Cordova mudar, o gancho ligado falha em voz alta em vez de ficar calado.

```js
// Cordova hook (plugin.xml, Android): puts the CycloneDX Gradle plugin back into platforms/android after `platform add`,
// `plugin add` and `prepare`, so `gradle :app:cyclonedxBom` works without hand edits that `platform rm/add` would erase.
// Opt-in: does nothing unless config.xml has <preference name="SENTOMARU_SBOM_GRADLE" value="true" />.
// Idempotent: each edit is made only when its marker is absent. Throws when the generated file has a shape it does not know.
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const PLUGIN_VERSION = '2.3.1';

function edit(file, marker, pattern, replacement) {
  const text = fs.readFileSync(file, 'utf8');
  if (text.includes(marker)) return false;
  if (!pattern.test(text)) throw new Error(`sbom-gradle-hook: pattern not found in ${file}`);
  fs.writeFileSync(file, text.replace(pattern, replacement));
  return true;
}

/** Applies the three edits under <projectRoot>/platforms/android. Returns the files changed ([] when already applied
 * or when there is no Android platform). */
function apply(projectRoot) {
  const root = path.join(projectRoot, 'platforms', 'android');
  if (!fs.existsSync(root)) return [];
  const done = [];
  if (edit(path.join(root, 'repositories.gradle'), 'gradlePluginPortal()',
      /(ext\.repos\s*=\s*\{[ \t]*\n)/, '$1    gradlePluginPortal()\n')) done.push('repositories.gradle');
  if (edit(path.join(root, 'build.gradle'), 'cyclonedx-gradle-plugin',
      /(buildscript\s*\{[\s\S]*?dependencies\s*\{[ \t]*\n)/,
      `$1        classpath "org.cyclonedx:cyclonedx-gradle-plugin:${PLUGIN_VERSION}"\n`)) done.push('build.gradle');
  if (edit(path.join(root, 'app', 'build.gradle'), 'org.cyclonedx.bom',
      /(apply plugin: 'com\.android\.application'[ \t]*\n)/,
      "$1apply plugin: 'org.cyclonedx.bom'\ncyclonedxBom {\n    includeConfigs = ['releaseRuntimeClasspath']\n    includeLicenseText = false\n}\n")) done.push('app/build.gradle');
  return done;
}

const PREFERENCE = 'SENTOMARU_SBOM_GRADLE';

/** True only when config.xml carries <preference name="SENTOMARU_SBOM_GRADLE" value="true" /> (any attribute order, also
 * inside <platform name="android">). Absent, empty or any other value is off. */
function enabled(projectRoot) {
  const file = path.join(projectRoot, 'config.xml');
  if (!fs.existsSync(file)) return false;
  const tags = fs.readFileSync(file, 'utf8').match(/<preference\b[^>]*>/g) || [];
  return tags.some((tag) => new RegExp(`\\bname\\s*=\\s*["']${PREFERENCE}["']`).test(tag) &&
    /\bvalue\s*=\s*["']true["']/i.test(tag));
}

// One function for after_plugin_install, after_platform_add and after_prepare: the switch is read the same way in all three.
module.exports = function hook(context) {
  const root = context.opts.projectRoot;
  if (!enabled(root)) {
    console.log(`sbom-gradle-hook: off; to add the CycloneDX Gradle plugin to platforms/android, set <preference name="${PREFERENCE}" value="true" /> in config.xml`);
    return;
  }
  const done = apply(root);
  console.log(done.length ? `sbom-gradle-hook: applied to ${done.join(', ')}` : 'sbom-gradle-hook: nothing to do');
};
module.exports.apply = apply;
module.exports.enabled = enabled;
```

- **Componentes `type=pom` não são avaliados.** Cada BOM ou raiz de módulo (`kotlin-bom`, `kotlinx-coroutines-bom`,
  `okio`, `annotation`) aparece com o tipo `pom`, referência de código-fonte e sem hash; o Sentomaru conta isso como
  `gitSource` e **não consulta o OSV para ele** (`notEvaluated` no status). O irmão `-jvm` da mesma biblioteca é avaliado,
  mas um aviso registrado só na coordenada da raiz não é encontrado.
- **Registro no Sentomaru** (com a credencial `shield-builder` do escopo, `Authorization: Bearer`): `POST
  /v1/{org}/{app}/{env}/shield/builds` com `sbomDigest` igual ao SHA-256 do arquivo, e depois `POST .../shield/sboms`
  com o arquivo, `Content-Type: application/vnd.cyclonedx+json` (201; o mesmo arquivo de novo, 200). O perfil que o
  `POST /builds` cita (`profileId`) é criado pelo operador, no Console: a credencial `shield-builder` não cria perfil.
  O servidor guarda a lista de componentes declarada e a reavalia contra vulnerabilidades todo dia; **não confere o
  arquivo contra o APK**.

**O que ligar, por plataforma.** Nenhum SDK do Sentomaru muda o Gradle ou o Podfile do app por conta própria para o SBOM,
**exceto o gancho do Cordova, que é opt-in**. Conferido no código em 30/11/2026: os módulos `sdk/capacitor`, `sdk/react-native`
e `sdk/flutter` não citam CycloneDX nem SBOM, e seus `build.gradle` só cuidam do próprio módulo.

| Plataforma | O passo de ligar |
|---|---|
| Android nativo, KMP | colar o bloco acima no `build.gradle(.kts)` do módulo do app (nada é automático) |
| Capacitor, React Native | colar o bloco no `app/build.gradle` (Groovy, com `gradlePluginPortal()` no `buildscript`); o plugin do Sentomaru não edita o Gradle do app (React Native medido em app novo: 93 componentes, as AARs do SDK presentes) |
| Flutter | o mesmo bloco em `android/app/build.gradle.kts`; medido em app novo (111 componentes, as AARs do SDK presentes, `flutter pub get` não mexeu nos arquivos de Gradle); o plugin não edita o Gradle do app |
| Cordova | `<preference name="SENTOMARU_SBOM_GRADLE" value="true" />` no `config.xml`; sem ela, nada é editado |
| .NET MAUI, Unity | ferramentas e passos manuais, descritos abaixo |

**Apps sem projeto Gradle do Android, ou com outro construtor.** O plugin acima serve onde há um projeto Gradle: nos
laboratórios medidos em 30/11/2026 ele gerou o SBOM de um app Cordova, de um React Native (`app/android`) e de um KMP
(`:androidApp`), com a mesma configuração (`includeConfigs`, `includeLicenseText`; no Cordova e no React Native, em Groovy
e com `gradlePluginPortal()` no `buildscript`; o Cordova pede Gradle 8.9 ou mais novo). O servidor aceitou os três (201).
Duas observações: o KMP lista a raiz de cada módulo como `type=pom`, e **56 dos 148 componentes** de um app de exemplo
ficaram sem consulta ao OSV (veja "Componentes `type=pom`" acima; no app de exemplo são entradas da raiz de módulo de bibliotecas que o app realmente usa, não ferramentas do build, e o OSV não tinha aviso para nenhuma das 56 coordenadas); no React Native, as travas de dependência
(`lockAllConfigurations`) não impediram o plugin. Fora disso:

- **.NET MAUI.** Dois arquivos, juntados num só. (1) Os pacotes NuGet: ferramenta `dotnet-cyclonedx` (pacote `CycloneDX`,
  medido na 6.3.2), com o projeto restaurado: `dotnet-cyclonedx App.csproj -rs -F Json -spv 1.6 -fn bom.json -o <pasta>`. O
  padrão da ferramenta grava `bom.xml`, que a rota **não** aceita (só JSON); usei `-spv 1.6`, a versão que a rota aceita;
  o padrão não foi testado. (2) As bibliotecas Java que o app Android embute por `AndroidLibrary Bind="false"` (o SDK
  Android do Sentomaru e o que ele traz, como `okhttp`) **não aparecem no arquivo da ferramenta**: elas vêm de um projeto
  Gradle (o que gera a pasta de AARs/JARs) e se obtêm com o plugin CycloneDX **nesse** projeto, ficando só com os
  componentes cujo arquivo está na pasta que o app referencia. Junte as listas `components` dos dois arquivos, sem repetir
  purl (em Python são 5 linhas; não há ferramenta oficial medida aqui para isso). Medido: 113 NuGet mais 11 Maven, 124
  componentes, aceito (201) e avaliado. Se o app só tem NuGet, o primeiro arquivo basta. O módulo do próprio Sentomaru que
  empacota a ponte (`sentomaru-unity`) não consta do arquivo do Gradle, porque é o módulo de origem.
- **Unity.** Não há ferramenta que leia o projeto Unity. O caminho medido é exportar o projeto Gradle
  (`EditorUserBuildSettings.exportAsGoogleAndroidProject = true`, ou "Export Project" na janela de build) e aplicar o
  plugin CycloneDX ao módulo `launcher` do projeto exportado (Gradle 9.3 ou mais novo, por causa do AGP 9.1.1 que o
  Unity 6000.3 gera): 59 componentes, aceito (201). **Os pacotes do Package Manager do Unity (UPM) e o código C# não
  entram:** só as dependências Android do Gradle. Em 30/11/2026 não achei ferramenta que gere CycloneDX a partir de
  `Packages/manifest.json` ou `packages-lock.json` (a busca não achou nenhuma; nenhuma foi escrita), e a reavaliação só
  consulta os tipos de purl de `maven`, `npm`, `nuget` e semelhantes: um pacote UPM não tem tipo próprio lá. Um build Unity que não exporta o projeto não tem SBOM.
- **Só o binário (APK, AAB, `.ipa`).** Sem projeto não há SBOM: a primeira etapa vale, esta não.

## 1. O que pedir ao operador do Sentomaru

Nenhum destes itens o terceiro obtém sozinho: o operador cria e entrega cada um. O tempo de resposta depende do
operador e não há prazo garantido.

| Item | Para quê | Como chega |
|---|---|---|
| Escopo `organização/app/ambiente` e o pacote Android | tudo é por escopo; a prova de um escopo não vale em outro ([INTEGRATION_GUIDE §2](../api/INTEGRATION_GUIDE.md#2-pré-requisitos)) | o operador informa; o Console mostra o seu |
| Credencial `consumer` do escopo | o backend chama a API do Sentomaru (não se usa no só pós-build) | exibida uma vez no Console; vai para o seu cofre |
| Credencial `shield-builder` do escopo | a execução real da CLI e o registro da build e do SBOM (`POST /builds`, `POST /sboms`) | criada pelo operador no Console, exibida uma vez, entregue pelo canal que vocês combinarem; vai direto para o secret `SENTOMARU_BUILDER_TOKEN` do CI, nunca para um arquivo do repositório |
| Pino da chave de release da CLI | conferir a CLI antes de rodar | o SHA-256 do arquivo da chave, 64 caracteres hexadecimais, por um canal diferente do bucket e do repositório público ([contrato da distribuição](../../contracts/devsecops/cli-distribution-v1.md)) |
| Endereço da API (`SENTOMARU_API`) | backend e execução real | https, informado pelo operador |
| **iOS nativo:** App ID (`TEAMID.bundleid`) e ambiente do App Attest (`development` ou `production`) do escopo | a inscrição iOS confere o `rpIdHash` com o App ID e o `aaguid` com o ambiente; sem eles a inscrição não é aceita (`rpid_mismatch`, `aaguid_env_mismatch`) | o operador grava no escopo (Console); você informa o App ID e o ambiente do seu build |

A chave pública de release não é pedida: ela está no repositório público, em
`contracts/devsecops/keys/shield-cli-release-hml-g1.pub`, e fica no seu repositório como `.sentomaru/release-key.pub`
([CLI_PIPELINE §1a](CLI_PIPELINE.md#1a-distribuição-verificada-g-03f), "A chave e o pino"). Num Mac, peça também o pino
do `cosign` de darwin (mesma seção).

**Quando a chave de release muda.** A chave de release (`shield-cli-release-hml-g1`) deve ser trocada por uma nova (`-g2`) a cada 12 meses (previsto desde 29/11/2026; nenhuma troca foi feita até hoje). **A troca muda o pino que você confere:** o `verify_cli.py` e a Action `protect` conferem uma chave e um pino por vez, e um release assinado pela chave nova **não passa** com o pino antigo (`cli-invalid`, nada é extraído). O operador entrega o pino novo, por outro canal, **antes** do primeiro release da chave nova, dizendo a partir de qual versão ele vale. Troque `SENTOMARU_RELEASE_KEY_SHA256` e o `.sentomaru/release-key.pub` **junto com a versão da CLI que você passa a instalar**; quem fica numa versão antiga mantém o par antigo, que continua verificando para sempre. Com versões diferentes em esteiras diferentes, guarde um par por geração. Um pino que chegue junto dos arquivos do release nunca vale.

## 2. App: SDK e a linha de assinatura

**iOS nativo (Swift).** O passo a passo do pacote, do desafio e do que o Simulator permite está em [sdk/ios/README.md, "Primeiro app"](../../sdk/ios/README.md#primeiro-app-do-pacote-à-inscrição-e-onde-o-simulator-para). Resumo: o app Swift com o SDK compila e chega até o desafio no Simulator, mas **a primeira requisição assinada aceita só acontece num iPhone** (App Attest). O restante desta seção descreve o Android.

O SDK vem do código-fonte num commit fixo (não há binário versionado nem registro público). Gere o repositório Maven
local a partir do repositório público, na revisão que o operador indicar:
`cd sdk/android && ./gradlew publishAllPublicationsToLocalRepoRepository` (saída em `sdk/android/build/repo`). Para o
Flutter, o host consome o mesmo repositório local, indicado por `-Psentomaru.sdkRepo` ou `SENTOMARU_SDK_REPO` (caminho
absoluto); sem ele, o build do plugin para com uma mensagem que traz esse mesmo comando. O plugin entra por `git:` numa
tag. Quando houver um release do SDK publicado, o zip `sentomaru-sdk-maven-<versão>.zip`, conferido pelo `verify_sdk.py`,
substitui esse passo.

No `settings.gradle.kts` do app, o repositório local entra ao lado de `google()` e `mavenCentral()`
(`maven { url = uri("file:///caminho/absoluto/sdk/android/build/repo") }`), e no `build.gradle.kts` do módulo do app:
`implementation("br.com.ebees.sentomaru:sdk:1.0.0-rc.1")` (a versão é a de `sentomaru.sdkVersion` em
`sdk/android/gradle.properties`) e `implementation("com.squareup.okhttp3:okhttp:4.12.0")`. O cliente nasce numa linha, com
o escopo, os hosts permitidos e a rota de inscrição do **seu backend**:
`SentomaruClient.initialize(context, SentomaruConfig("minha-org", "meu-app", "dev", setOf("api.example.com"), "https://api.example.com/integrity/v1/minha-org/meu-app/dev/installations"))`.
Medido em 29/11/2026 num app novo: com isso o app compilou de primeira.

**Dois clientes HTTP, não um.** O cliente com `addSentomaru` (ou `SentomaruUrlConnection`) assina todo pedido a um host de
`allowedHosts` com a chave da instalação. Sem concessão, o pedido nem sai: `SentomaruException` com `NotEnrolled` (nenhum
registro) ou `EnrollmentRequired` (registro sem concessão, como no meio de uma inscrição). Por isso as três chamadas que
**criam** a concessão (desafio, inscrição e renovação, as rotas do seu backend da seção 3) usam um segundo
`OkHttpClient`, **sem** o interceptor. Todo o resto usa o cliente com `addSentomaru`. Quem usa um cliente só falha na
inscrição com `EnrollmentRequired`, logo depois do 201 do desafio. Origem: README do SDK e teste de aparelho do laboratório.

**Capacitor (Android).** O caminho é outro, e medido em 29/11/2026 num app novo (emulador, pilha local): o plugin
`sdk/capacitor` (`npm i <caminho>`) traz a fachada `Sentomaru` (`initialize`, `enroll`, `sign`), e **não há `addSentomaru`**:
o app chama `Sentomaru.sign({method, targetUri, operation, body})` a cada pedido e põe os cabeçalhos devolvidos no seu
pedido, com o **mesmo corpo em bytes** (`CapacitorHttp.post` com `data` em texto e `Content-Type` JSON manda o corpo cru). Os
três pedidos que criam a concessão (desafio, inscrição, renovação) não passam pelo `sign`, então aqui não há o problema dos
dois clientes. O desafio do backend (`challengeId`, `challenge`, `attestationChallenge`, `expiresAt`) entra em `enroll` como
`{id, token, attestationChallengeB64, expiresAtEpochMs}` (`expiresAt` em milissegundos de época, não o texto ISO).
**Módulo Android (corrigido em 29/11/2026).** Depois de `npx cap sync android`, o módulo do plugin entra no app como
subprojeto e compila com ele, sem script de laboratório (antes, o `assembleDebug` parava com "plugin is already on the
classpath with an unknown version"). O repositório Maven do SDK (primeiro parágrafo desta seção) precisa existir; o módulo o
acha em `sdk/android/build/repo` ou em `SENTOMARU_SDK_REPO`. O JDK é o 21 (Capacitor 7). **Duas edições ficam no app**, porque o
plugin não muda as configurações dele: `android/variables.gradle` com `minSdkVersion = 28` e `compileSdkVersion = 36` (o piso das
AARs do SDK), e `android:allowBackup="false"` no `<application>` do manifesto (o
manifesto do SDK diz `false`, e o mesclador recusa um `true`). Se faltar qualquer uma, o módulo do plugin recusa o build já na
configuração, com uma linha por campo errado e o valor esperado (por exemplo `minSdk is 23, Sentomaru needs 28: set minSdkVersion = 28 in
android/variables.gradle`). Com um certificado autoassinado no laboratório, ponha-o em
`res/raw` e confie nele num `network_security_config` (o `CapacitorHttp` e o SDK usam a confiança do sistema).
**Capacitor, release com R8 e a versão do Gradle (30/11/2026).** No app novo, `assembleRelease` com `minifyEnabled true` compila e
roda **sem regra de keep do app** (o plugin e o `CapacitorHttp` sobrevivem ao R8). O Gradle que compila é o do **wrapper** do
app (`android/gradle/wrapper/gradle-wrapper.properties`), não o do PATH: o modelo do Capacitor 7.6.11 traz o **8.11.1** (AGP 8.7.2) e
**compilou**; trocando só o `distributionUrl` para `gradle-9.8.1-bin.zip`, o **9.8.1 também compilou** (mesmo AGP, mesmo
código do Capacitor e do plugin), com o aviso de recursos obsoletos. Nas duas versões o fluxo no emulador deu `enroll=ok`,
`protected_unsigned=401`, `protected_signed=200` e o servidor `allow`. Armadilha do app de exemplo: o `CapacitorHttp` devolve o
corpo JSON já como objeto em `data`, mesmo com `responseType: 'text'`; para ler o desafio, use `JSON.stringify(r.data)` quando
`data` não for texto. A prova (30/11/2026) fica no repositório do Sentomaru, fora desta distribuição.
**Capacitor 6, 7 e 8 com o Gradle 9 (30/11/2026, só build; debug e release com R8).** Com o Gradle do próprio modelo compilam o
Capacitor **6.2.4** (Gradle 8.2.1, AGP 8.2.1), o **7.6.11** (8.11.1, AGP 8.7.2) e o **8.6.3** (8.14.3, AGP 8.13.0); o 6 pede
`npm i --legacy-peer-deps` para instalar o plugin. Com o **Gradle 9.8.1** só o 7 compila como veio. O 6 falha com
`org/gradle/api/artifacts/SelfResolvingDependency` (AGP 8.2.1): suba o AGP do app para 8.7.2 em `android/build.gradle` e compila.
O 8 falha com "Plugin 'com.android.internal.application' relies on ... InternalProblems, a Gradle internal API that was removed in
Gradle 9.6.0" (AGP 8.13.0): use o Gradle **9.5.0** no `distributionUrl` e compila. O plugin do Sentomaru não é a origem de nenhum
erro nem do aviso "incompatible with Gradle 10", que vem do AGP e dos scripts do modelo e da biblioteca do Capacitor. O Capacitor 6 e o 8
foram só compilados, não rodados no emulador; o Gradle 9.6 e 9.7 e o AGP 9 não foram vistos.

**React Native (Android), do app novo à primeira requisição assinada.** Medido em 29/11/2026 num app novo (React Native 0.76.9,
nova arquitetura), num emulador, contra a pilha local. O módulo Android do plugin entra no app como subprojeto, sem ajustes no
Gradle do app além dos pisos da plataforma (abaixo).

1. Pacote: gere antes o repositório Maven local do SDK (seção acima, com `ANDROID_HOME`) e instale **por link**:
   `npm i <caminho>/sdk/react-native` (o npm cria um link simbólico para o pacote dentro do checkout). Aí o autolink acha o módulo
   e ele encontra sozinho o repositório Maven (`sdk/android/build/repo`) e o `sdk/hybrid-core`, sem variável de ambiente. Para
   outro repositório Maven, use `-Psentomaru.sdkRepo=<pasta>` ou `SENTOMARU_SDK_REPO`. Se o pacote for **copiado** para fora do
   checkout (sem `sdk/hybrid-core` ao lado), o build para logo no início com a mensagem do que copiar e para onde.
   Como o pacote linkado fica fora da pasta do app, o Metro precisa olhá-lo (sem isso o `Sentomaru` chega `undefined` no JavaScript,
   sem erro de build): no `metro.config.js` do app, `watchFolders: [fs.realpathSync(path.resolve(__dirname,
   'node_modules/@ebees/sentomaru-react-native'))]` e `resolver: { nodeModulesPaths: [path.resolve(__dirname, 'node_modules')] }`.
2. O módulo cuida do resto: plugins do Android e do Kotlin sem versão própria, o repositório Maven do SDK em todos os projetos do
   build, o `-Xskip-metadata-version-check` no Kotlin 1.9 que o React Native 0.76 fixa (as AARs trazem metadados 2.2) e o
   `buildToolsVersion` 35.0.0. No `android/build.gradle` do app só entram os pisos das AARs: `minSdkVersion = 28` e
   `compileSdkVersion = 36`; o módulo confere isso (e o `android:allowBackup`, que deve ficar `"false"`) e para com a correção exata
   se faltar. Com a nova arquitetura ligada (`newArchEnabled=true`, o padrão do 0.76) o codegen já vem do app.
3. Cliente: `await Sentomaru.initialize({ organization, app, environment, enrollmentUrl: '<PublicBaseUrl>/integrity/v1/<org>/<app>/<env>/installations',
   allowedHosts: ['api.example.com'] })` (host sem porta; a rota é a do **seu** backend, seção 3).
4. Inscrição: `POST <PublicBaseUrl>/integrity/challenges` com `{"publicKeyPem": null}` e a sessão do usuário; da resposta,
   `Sentomaru.enroll({ challenge: { id: challengeId, token: challenge, expiresAtEpochMs: Date.parse(expiresAt),
   attestationChallengeB64: attestationChallenge } })`: o `attestationChallenge` segue em base64 padrão, como veio, e o `expiresAt`
   vira milissegundos de época. O módulo nativo faz o `POST` ao `enrollmentUrl`; o app não envia nada. Chamar `enroll` de novo
   com a instalação já inscrita dá `EnrollmentRequired`: para um app com login e várias aberturas, use `EnrollmentAssurance`,
   que decide entre reaproveitar e reinscrever (medido em 30/11/2026 com `react-native-keychain` 9.2.2 como `secureStore` e
   `@react-native-async-storage/async-storage` 1.24.0 como `mirrorStore`, num emulador). O pacote não traz os dois
   armazenamentos; estes dois adaptadores curtos bastaram:

   ```ts
   import * as Keychain from 'react-native-keychain';
   import AsyncStorage from '@react-native-async-storage/async-storage';
   import { Sentomaru } from '@ebees/sentomaru-react-native';
   import { EnrollmentAssurance, type PrincipalStore } from '@ebees/sentomaru-react-native/src/enrollmentAssurance.ts';

   const secureStore: PrincipalStore = {   // um item do Keystore por chave (service = chave)
     async read(key) {
       const c = await Keychain.getGenericPassword({ service: key });
       return c ? c.password : null;
     },
     async write(key, value) {
       await Keychain.setGenericPassword(key, value, { service: key });
     },
     async delete(key) {
       await Keychain.resetGenericPassword({ service: key });
     },
   };
   const mirrorStore: PrincipalStore = {   // a cópia de reserva
     read: key => AsyncStorage.getItem(key),
     write: (key, value) => AsyncStorage.setItem(key, value),
     delete: key => AsyncStorage.removeItem(key),
   };

   // depois do Sentomaru.initialize(...), a cada abertura e a cada troca de usuário:
   const assurance = new EnrollmentAssurance(Sentomaru, secureStore, mirrorStore);
   const r = await assurance.ensureEnrolled(subject, tenant, fetchChallenge); // fetchChallenge devolve o objeto do `enroll`
   if (!r.current) return; // uma chamada mais nova venceu
   ```

   Visto no emulador: 1ª abertura inscreve (`stateNotEnrolled`); 2ª, mesmo usuário, reaproveita (sem desafio novo, `sessionId`
   nulo); com o item do Keystore apagado, a cópia do `mirrorStore` basta para reaproveitar e o item volta; outro usuário
   reinscreve (`principalChanged`). `onReenrollReason` diz por que inscreveu, sem dado pessoal. O `fetchChallenge` é o mesmo
   `POST /integrity/challenges` do `enroll` simples, com os campos já convertidos como acima.
5. Assinatura: não há interceptor. A cada pedido, `const headers = await Sentomaru.sign({ method: 'POST', targetUri: url, operation:
   'concluir_pedido', body })` (o `body` em `Uint8Array`, **os mesmos bytes** que o `fetch` enviar) e `fetch(url, { method: 'POST',
   headers })`. O desafio e a inscrição não passam pelo `sign`, então não há o problema dos dois clientes.
6. Em laboratório, o `fetch` do React Native usa o OkHttp do sistema: **um** `network_security_config` com o certificado em
   `res/raw` cobre o `fetch` e o SDK (ao contrário do Flutter). Num emulador remoto não há Metro: gere o APK de **release**
   (`./gradlew assembleRelease`) ou, no de debug, ponha `react { debuggableVariants = [] }` no `android/app/build.gradle` para
   embutir o JavaScript (`./gradlew assembleDebug`). Os dois saem assinados com a chave de debug **do template do React
   Native**, não a pública do Android, e é o digest dessa chave que o escopo deve listar.
7. R8 e pós-build: com `def enableProguardInReleaseBuilds = true` no `android/app/build.gradle` (R8 ligado) o `assembleRelease` passa
   **sem regra nenhuma** para o Sentomaru, as classes do SDK saem renomeadas no APK, e o fluxo do `EnrollmentAssurance` acima
   roda igual nesse APK. Esse mesmo APK, assinado pela chave do template, passa no `sentomaru protect --dry-run` (saída 0;
   `runtime-injection planned`), como diz a seção "Só pós-build". A **execução real** (credencial `shield-builder`,
   `--sign keystore`) sobre esse APK também foi medida, em 30/11/2026, contra a pilha local: `registration.status = registered`,
   o APK protegido (+106 KB, `InitProvider` no manifesto, assinado pela **sua** keystore) instala no emulador, o app com o
   módulo do plugin se inscreve e o pedido assinado volta 200. Duas armadilhas: (a) o certificado da keystore tem de estar
   cadastrado no escopo antes (o APK protegido sai assinado por ela, não pela chave do template); (b) o aviso
   `input-signature-removed` é esperado. As linhas `e:` de metadados Kotlin no log do `assembleRelease` vêm da análise do lint
   (`lintVitalAnalyzeRelease`) e não impedem o build.

**Cordova (Android).** Medido em 29/11/2026 num app novo (cordova 13.0.0, cordova-android 13, emulador, pilha local). O plugin
`sdk/cordova` (`cordova plugin add <caminho>`) traz a mesma fachada `Sentomaru` (`initialize`, `enroll`, `sign`), sem
`addSentomaru`: o app chama `Sentomaru.sign({method, targetUri, operation, body})` a cada pedido, põe os cabeçalhos devolvidos no
pedido e envia o **mesmo corpo em bytes** (`cordova-plugin-advanced-http` com `serializer: 'utf8'` manda o corpo cru). Desafio,
inscrição e renovação não passam pelo `sign`. O desafio do backend entra em `enroll` como `{id, token, attestationChallengeB64,
expiresAtEpochMs}` (`expiresAt` em milissegundos de época). Use `cordova.plugin` e `Sentomaru` só depois do `deviceready`.
O build pede, no `config.xml` do app, estas quatro preferências do `<platform name="android">`:
`android-minSdkVersion` 28, `android-targetSdkVersion` 36 (as AARs do SDK exigem compileSdk 36; sem isso o build para com
"Dependency 'br.com.ebees.sentomaru:sdk:1.0.0-rc.1' requires libraries and applications that ... compileSdk of at least 36"), `GradlePluginKotlinEnabled` true e `GradlePluginKotlinVersion`
2.2.10 (sem elas o Cordova copia os `.kt` e não os compila). O repositório Maven do SDK (primeiro parágrafo desta seção) precisa
ser indicado por `SENTOMARU_SDK_REPO` (caminho absoluto) **ao rodar o `cordova build`** (ou `-Psentomaru.sdkRepo`): o
`cordova plugin add` copia o plugin, que não tem como saber onde está o checkout, então não há caminho padrão. Sem a variável, ou
com uma pasta sem o SDK, o build para já na configuração com "the repository is not set" ou "not found in <pasta>" e o comando que
gera o repositório. O
JDK é o 21 e há um `gradle` no PATH (o Cordova o usa **só para gerar o wrapper**; quem compila é o do wrapper: 8.7 no cordova-android 13, 8.14.2 no 15.1.0, ou o de `CORDOVA_ANDROID_GRADLE_DISTRIBUTION_URL`). **Gradle 9:** o cordova-android 13 não compila com ele (`unable to resolve class XmlParser` em `CordovaLib/cordova.gradle`, do próprio Cordova); o cordova-android 15.1.0 compila com o 9.8.1, em release com R8, e o fluxo inteiro passou no emulador. Diferente do Capacitor, o
`allowBackup` não precisa de edição: o manifesto do Cordova não o define e o do SDK (`false`) vale.
**TLS de laboratório, dois lugares.** O SDK (OkHttp, usado na inscrição) confia no `network_security_config`; o
`cordova-plugin-advanced-http` **não**: com certificado autoassinado o pedido do app falha com status -2 ("TLS connection").
Ponha o certificado em `res/raw` e o `network_security_config` no `config.xml` (`<resource-file>` para os dois e um
`<edit-config>` de `android:networkSecurityConfig` no `<application>`; o `<widget>` precisa de
`xmlns:android="http://schemas.android.com/apk/res/android"`, senão o build falha com "AttributePrefixUnbound"), e, para o HTTP do
app, o mesmo certificado em DER em `www/certificates/` com `cordova.plugin.http.setServerTrustMode('pinned', ok, erro)` antes do
primeiro pedido. Em produção, com certificado de uma CA pública, nada disso é necessário.
**Release com R8 (medido em 30/11/2026).** O Cordova só minifica se o app pedir (`minifyEnabled true` num `build-extras.gradle` do
`platforms/android/app`) e o `cordova build android --release` gera **AAB**; para APK, `cordova build android --release
--buildConfig=build.json -- --packageType=apk` (o `--packageType` vai depois do `--`). O CordovaLib e as fontes do plugin não trazem
regra de consumidor: o fragmento do plugin entrega ao R8 `-keep class org.apache.cordova.** { *; }` e a chave do `CordovaPlugin`.
Sem a primeira linha, o app minificado morre na abertura com "Failed to create webview" (`NoSuchMethodException` no motor do
Cordova); sem a segunda, o R8 remove `SentomaruPlugin` como não usado (`usage.txt`). Plugins de terceiros (`advanced-http`, `file`)
seguem sem regra própria aqui: funcionaram só com estas duas. Com o APK de release (2,4 MB) o fluxo inteiro passou.

**.NET MAUI (Android).** Medido em 30/11/2026 num app `dotnet new maui` (net10.0-android, workload `maui-android`, emulador, pilha
local). Não há pacote NuGet do lado do app: o app referencia por projeto `sdk/dotnet/Sentomaru.Hybrid` e
`sdk/dotnet/Sentomaru.Hybrid.Maui`, e leva o SDK nativo como AARs sem binding (`Bind="false"`), gerados em `sdk/unity/android`
(`gradle assembleRelease collectUnityLibs`, saída em `build/unity-plugins/`, depois de gerar o repositório Maven do SDK acima).
O SDK nativo é chamado por reflexão Java: copie `AndroidTextTransport.cs` do `sdk/dotnet/Sentomaru.Hybrid.Maui.Lab/Platforms/Android/`
(é `internal` ao laboratório; ajuste o namespace) e crie `new SentomaruSdk(new AndroidNativeSentomaru(new
AndroidTextTransport().Call))`. **Três edições no app:** (1) `SupportedOSPlatformVersion` 28 para android; (2) tirar de `AndroidLibrary`
`security-crypto-*.aar`, `gson-*.jar` e `tink-android-*.jar`, que o MAUI já traz: sem isso o D8 para com "Type
androidx.security.crypto.EncryptedFile$Builder is defined multiple times" (use `Exclude=` com o caminho absoluto; um `Remove=` com
`**/` não casou); (3) `android:allowBackup="false"` no manifesto (o modelo do MAUI traz `true` e o manifesto do SDK diz `false`).
A assinatura do APK importa: o digest do certificado precisa estar ativo no escopo, e a chave de debug padrão do .NET não é a do
Gradle (`-p:AndroidKeyStore=true -p:AndroidSigningKeyStore=$HOME/.android/debug.keystore -p:AndroidSigningKeyAlias=androiddebugkey
-p:AndroidSigningKeyPass=pass:android -p:AndroidSigningStorePass=pass:android`). A inscrição vem pronta do backend:
`EnrollmentChallenge.FromBackendResponse(challengeId, challenge, attestationChallenge, expiresAt)` aceita os campos como o backend
os devolve (`expiresAt` como `DateTimeOffset`), sem conversão para milissegundos. Depois, `await sdk.SignAsync("POST", url,
operation, corpoEmBytes)` devolve os cabeçalhos, que vão no pedido com o **mesmo corpo em bytes** (`ByteArrayContent`). Com
certificado autoassinado no laboratório, o `network_security_config` (certificado em `Resources/raw`, atributo no
`<application>`) valeu para o `HttpClient` padrão e para o SDK: aqui **um** lugar de confiança, diferente do Cordova.
**Release (medido em 30/11/2026, emulador x86_64):** `PublishTrimmed`, `RunAOTCompilation` e `AndroidLinkTool` r8, com
`RuntimeIdentifier` android-x64, num `PropertyGroup` condicionado a `Release` do `.csproj` e `dotnet publish -f net10.0-android -c
Release` (as mesmas propriedades passadas por `-p:` chegam também aos projetos `net10.0` referenciados e o publish para com
NETSDK1124). O APK de 16,5 MB (assembléias em AOT, `libaot-Sentomaru.Hybrid.dll.so`) rodou o fluxo inteiro, sem regra extra de R8 nem de
trimming: o transporte por reflexão Java sobreviveu. A chave de debug padrão do .NET (que o MSBuild cria sozinho no primeiro build
sem `AndroidKeyStore`) tem outro digest que a do Gradle; no escopo local, com `hardware=unknown`, os dois foram aceitos, porque o
digest só é conferido pela política (sinal `app_signing_digest`) e pela atestação de hardware, que o emulador não tem.

**Flutter (Android), do app novo à primeira requisição assinada.** Medido em 29/11/2026 num app novo, num emulador, contra a
pilha local; compilou de primeira.

1. `pubspec.yaml`: `sentomaru_flutter` (por `path:` ou `git:`) e `dio`. `android/app/build.gradle.kts`: `minSdk = 28` (o
   template usa `flutter.minSdkVersion`). Manifesto principal: `android.permission.INTERNET`. Gere antes o repositório Maven
   local do SDK (seção acima; `ANDROID_HOME` precisa estar definido, senão o Gradle para com "SDK location not found").
2. Cliente: `SentomaruClient().initialize(SentomaruConfig(organization: ..., app: ..., environment: ..., enrollmentUrl:
   '<PublicBaseUrl>/integrity/v1/<org>/<app>/<env>/installations', allowedHosts: {'api.example.com'}))`. O host vai sem
   porta; a rota de inscrição é a do **seu** backend (seção 3), não a da API do Sentomaru.
3. Inscrição: `POST <PublicBaseUrl>/integrity/challenges` com `{"publicKeyPem": null}` e a sessão do usuário; da resposta
   monte `EnrollmentChallenge(id: challengeId, token: challenge, expiresAt: DateTime.parse(expiresAt), attestationChallenge:
   base64.decode(attestationChallenge))` (base64 **padrão**, não url) e chame `client.enroll(challenge)`. O plugin gera a
   chave, assina e faz o `POST` ao `enrollmentUrl` pelo lado nativo: o app não envia nada.
   Para um app com login, use `SentomaruEnrollmentAssurance(client: client).ensureEnrolled(subject:, tenant:, challengeProvider:)`
   no lugar do `enroll` solto: inscreve na primeira vez e reaproveita a instalação nas seguintes, sem pedir desafio (medido: 1 desafio
   na primeira abertura, 0 na segunda), e reinscreve só quando o usuário ou o tenant muda. O `challengeProvider` é o passo 3 acima.
4. Assinatura: `dio.addSentomaru(client, routes: SentomaruRoutes(hosts: ['api.example.com'], routes: [SentomaruRoute('/pedidos/*/concluir',
   'concluir_pedido')]))`. Diferente do Android, **um `Dio` só serve**: o pedido de desafio não casa com nenhuma rota nem declara
   operação, e passa sem assinatura (medido; basta que as rotas listem só as operações protegidas).
5. TLS de laboratório: são duas pilhas. O lado nativo (a inscrição) lê o `network_security_config` (certificado em
   `res/raw`); o `Dio` usa o TLS do Dart, que **não** lê esse arquivo, e precisa de `IOHttpClientAdapter(createHttpClient: () =>
   HttpClient()..badCertificateCallback = ...)` limitado ao host de laboratório. Em produção o certificado é de uma autoridade
   confiável e nenhum dos dois ajustes existe.

- Flutter: declare `android.permission.INTERNET` no manifesto principal antes do `protect` (o template do Flutter só a
  põe nos manifestos de debug e profile, e a CLI recusa o APK de release com saída 5, `permission-missing`).

- Build do SDK e versões fixadas: [sdk/android/README.md](../../sdk/android/README.md) ("Build e testes", "Versões
  fixadas"); plugin: [sdk/flutter/README.md](../../sdk/flutter/README.md) ("Build do plugin").
- A linha que assina, com os `hosts` e `routes` do perfil: [CLI_PIPELINE §2b](CLI_PIPELINE.md#2b-assinatura-de-rede-uma-linha-no-app-g-03c).
  - Kotlin com OkHttp: `OkHttpClient.Builder().addSentomaru(sentomaru, routes)`
    (exemplo: `apps/kotlin-okhttp`).
  - Java com `HttpURLConnection`: `SentomaruUrlConnection.send(...)`. Regras do transporte (corpo `byte[]`, URL
    canônica, `Opener`, R8): [sdk/android/README.md, "HttpURLConnection (S2)"](../../sdk/android/README.md#httpurlconnection-s2)
    (exemplo: `apps/java-urlconnection`).
  - Flutter com Dio: `dio.addSentomaru(sentomaru, routes: ...)` (exemplo aberto: o sample do plugin,
    `sdk/flutter/sentomaru_flutter/sample/lib/main.dart`, no repositório público; há também `apps/flutter-dio`).
- Os exemplos `apps/...` estão no repositório de exemplos, que é privado e só por convite. Sem acesso a ele, os blocos
  deste guia e do [CLI_PIPELINE](CLI_PIPELINE.md) e o sample do plugin Flutter bastam.
- O que o app envia e como reagir ao risco: [INTEGRATION_GUIDE §7](../api/INTEGRATION_GUIDE.md#7-o-que-o-app-envia).
- Build de release com R8 e `--obfuscate` sem quebrar o SDK, guarda do mapeamento e simbolização de crash:
  [BUILD_OBFUSCATION.md](../shield/BUILD_OBFUSCATION.md) (D-08a; o app não precisa de regra R8 para o Sentomaru).

Os três exemplos leem escopo, `enrollmentUrl`, hosts e rotas do mesmo `.sentomaru/protect-profile.json` que o CI usa,
empacotado como asset. Assim o app e a CLI não divergem.

## 3. Backend: adaptador e rotas de inscrição

1. Configurar o adaptador, a credencial no deploy e **quem é o chamador** (sujeito e tenant vêm da sua sessão, nunca
   do corpo do app): [INTEGRATION_GUIDE §3](../api/INTEGRATION_GUIDE.md#3-configurar-o-adaptador).
2. Rotas de inscrição: `POST /integrity/challenges` devolve `challengeId`, `challenge`, `attestationChallenge` e
   `expiresAt` como o Sentomaru mandou: [INTEGRATION_GUIDE §4](../api/INTEGRATION_GUIDE.md#4-rotas-de-inscrição-no-seu-backend).
   O app lê esses nomes de campo, e `expiresAt` vem com fuso.
3. Proteger a ação: [INTEGRATION_GUIDE §5](../api/INTEGRATION_GUIDE.md#5-proteger-uma-ação). Sem prova, a ação
   responde 401 `proof-required`.
4. Aceite antes de publicar o app: [INTEGRATION_GUIDE §8](../api/INTEGRATION_GUIDE.md#8-aceite-da-integração).

O sample `integrations/samples/aspnetcore-third-party` é **só para laboratório**: não registra autenticação nem TLS, e
guarda os pedidos em memória. Para rodá-lo, o medido em 29/11 usou uma autenticação de **demonstração** (cabeçalho
`X-Demo-User`, sem senha) e um certificado autoassinado, que o app de teste fixou. Nada disso é modelo. Um backend real
precisa, no mínimo: (1) o seu esquema de autenticação, de onde `ISentomaruContextResolver` tira sujeito e tenant, nunca do
corpo; (2) TLS com certificado de uma autoridade confiável (o app Android só fala HTTPS); (3) a credencial de workload
vinda do cofre de segredos, não de arquivo versionado; (4) persistência no lugar de `OrderStore`; (5) autorização por
tenant nas suas rotas. O README do sample lista o mesmo.

## 4. Identidade do app no escopo

A inscrição confere o pacote e o **SHA-256 do certificado** que assina o APK instalado. Cadastre esse certificado no
Console, em *Ativação de clientes → Identidade do app → Cadastrar certificado*. Sem certificado ativo, toda inscrição
nova do escopo é recusada. Com o certificado errado, a identidade do app no atestado não confere, e a inscrição também
é recusada (`app_id_mismatch`, o mesmo motivo de um pacote errado).

O certificado é o da chave que assina o binário que chega ao aparelho:

| Como o app é assinado | Certificado a cadastrar |
|---|---|
| `--sign keystore` na execução real (seção 6) | o da keystore |
| `--sign openbao` | o `upload.pem` do cofre ([CLI_PIPELINE §3d](CLI_PIPELINE.md#3d-execução-real-com-a-chave-no-seu-openbao-g-03e2)) |
| Distribuição pelo Play com Play App Signing | o certificado do App Signing no Play Console, não o de upload |

## 5. CI: obter a CLI e passar pelos portões

1. **CLI verificada.** Baixar do bucket S3 público, com `curl`, o release `cli-v<versão>` e conferir o statement, a
   assinatura e o pino antes de extrair: [CLI_PIPELINE §1a](CLI_PIPELINE.md#1a-distribuição-verificada-g-03f); o
   exemplo de CI é a [CLI_PIPELINE §3](CLI_PIPELINE.md#3-github-actions) (app Flutter: §3a). Quando a Action `protect`
   estiver publicada no repositório público, a conferência pode acontecer dentro dela
   ([CLI_PIPELINE §3b](CLI_PIPELINE.md#3b-com-a-action-g-01)); fixe-a pelo SHA de commit que o operador indicar, nunca
   por branch.
2. **Perfil versionado** com o mesmo escopo do Console: [CLI_PIPELINE §2](CLI_PIPELINE.md#2-perfil-de-proteção-no-repositório-do-app).
3. **Portões de política** (`policy-gate`, pelo script enquanto a Action não está publicada), antes do `protect`, sem
   CLI nem credencial: [CLI_PIPELINE §3c](CLI_PIPELINE.md#3c-portões-de-política-g-02). Eles reprovam sem perfil válido, sem SBOM CycloneDX
   válido ou com dependência vulnerável conhecida (OSV). Com `osv-api: "true"`, as package URLs de todos os
   componentes vão para a API do OSV. Fixe o perfil com `profile-sha256` numa variável do repositório, fora do PR
   ([CLI_PIPELINE §3c](CLI_PIPELINE.md#3c-portões-de-política-g-02)).
4. **Portão de compatibilidade** (`--dry-run`): não altera o binário e não usa rede. Saída 0 quer dizer **compatível**,
   não evidência: nada é registrado. Saídas e relatório:
   [CLI_PIPELINE §5](CLI_PIPELINE.md#5-ler-o-relatório-e-as-saídas).

### Provocar cada portão

Um portão só serve se reprova de verdade. O workflow `portoes-provocados.yml` do repositório de exemplos roda o
`policy-gate` com entradas ruins de propósito e confere a saída do [contrato](../../contracts/devsecops/policy-gate-v1.md):

| Caso | Entrada | Saída esperada |
|---|---|---|
| Perfil inválido ou ausente | perfil corrompido ou caminho inexistente | 3 |
| SBOM inválido | JSON que não é CycloneDX | 4 |
| Dependência vulnerável | SBOM com `log4j-core 2.14.1` (só no arquivo de prova, nenhum app compila) | 5 |
| Caso positivo | perfil e SBOM da build | 0 |

Copie a ideia para o seu repositório: uma entrada ruim por portão, e o job falha se a saída não for a esperada.

## 6. Execução real

Injeta o runtime no AAB ou no APK, assina e registra a corrida no Sentomaru. É a **evidência** da integração (o
`--dry-run` só diz que o app é compatível). Precisa de `SENTOMARU_BUILDER_TOKEN` e `SENTOMARU_API`.

- **Com a chave no seu OpenBao** (recomendado: a chave nunca sai do cofre, e a identidade do job é o OIDC do GitHub):
  [CLI_PIPELINE §3d](CLI_PIPELINE.md#3d-execução-real-com-a-chave-no-seu-openbao-g-03e2) e
  [preparação da chave e do papel](g03e2-openbao-sign.md).
- **Com keystore** (`--sign keystore --keystore <arquivo> --key-alias <alias>`, senhas só em `SENTOMARU_KEYSTORE_PASSWORD`
  e `SENTOMARU_KEY_PASSWORD` no `env:` do passo que assina, nunca no `GITHUB_ENV`;
  [CLI_PIPELINE §3e](CLI_PIPELINE.md#3e-apk-e---sign-keystore), também para APK, que não aceita `--sign openbao`): é o que o
  repositório de exemplos faz, com uma keystore **de teste** guardada nos secrets e o certificado dela cadastrado no escopo (seção 4). Para instalar no
  aparelho, o exemplo tira um APK universal do AAB protegido com o `bundletool` oficial (SHA-256 fixado), assinado
  com a mesma chave. Uma keystore gerada no job e descartada registra a corrida, mas o app não se inscreve, porque o
  escopo não conhece o certificado.

Pronto quando o relatório `build/sentomaru/report.json` traz `registration.status = registered` (o `buildId` é o
`runId` da corrida). Essa é a confirmação que o seu lado tem. O Console ainda não lista as corridas uma a uma: uma
corrida fechada como protegida é contada em Módulos e consumo › Consumo medido (módulo `devsecops`, métrica
`pipelines`), em até uns 7 minutos (a medição roda a cada 5 minutos e espera 2 minutos de carência). Essa aba é do
operador da plataforma (SuperAdmin); peça a ele a conferência, se precisar. Corrida que falhou não entra na conta.

## 7. Primeira requisição aceita

No aparelho, com o APK assinado pelo certificado cadastrado:

1. O app pede o desafio ao seu backend e se inscreve pelo SDK. Esperado, num aparelho com Keystore em hardware: o
   vínculo volta com `hardwareStatus` `hardware` e `attestationStatus` `verified`
   ([INTEGRATION_GUIDE §4](../api/INTEGRATION_GUIDE.md#4-rotas-de-inscrição-no-seu-backend)).
2. O app chama a ação protegida pela linha de assinatura. Esperado: HTTP 200. A mesma chamada sem prova responde 401
   `proof-required`. Este 200 é a prova de que a linha de assinatura roda: o `network-signing` verde no relatório da
   CLI só diz que o SDK ou o plugin está linkado (aviso `network-signing-install-line`).

Se algo recusar, o código de erro está nas respostas do adaptador:
[INTEGRATION_GUIDE §6](../api/INTEGRATION_GUIDE.md#6-respostas-do-adaptador).

## 8. Configurar com um agente de IA

Para entregar estes passos a um agente de código, use os blocos prontos de [AGENTE_IA.md](AGENTE_IA.md) (o Console
mostra os mesmos, já com o seu escopo). Nenhum segredo entra na conversa com o agente.

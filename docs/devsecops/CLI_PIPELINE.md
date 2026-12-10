# `sentomaru protect` no pipeline de CI do cliente

Como rodar a CLI de proteção pós-build do Sentomaru DevSecOps (G-03) no CI do app, com o relatório guardado como
artefato e o job reprovado pelo código de saída. Contrato: [`contracts/devsecops/cli-v1.md`](../../contracts/devsecops/cli-v1.md);
arquitetura: [ADR 0001](adr-0001-post-build.md). Integração do backend e do app: [guia de integração da API](../api/INTEGRATION_GUIDE.md).

> **Caminho curto (plano 37, 01/12/2026):** a Action `actions/shield` faz num passo só o protect, o SBOM, a declaração do build e a atestação. Ela precisa de três entradas (`scope`, `app-file`, `signing`) e, com a troca OIDC do GitHub, nenhum segredo do Sentomaru. Guia: [Action única](ACAO_UNICA.md). Este documento continua valendo para quem roda a CLI direto ou fora do GitHub.

## Estado hoje (29/11/2026)

O que o terceiro precisa para decidir. Datas, fatias e versões anteriores de cada entrega ficam no
[histórico do estado](CLI_PIPELINE_HISTORICO.md).

| O quê | Estado |
|---|---|
| `--dry-run` (valida o artefato, o perfil e a compatibilidade e grava o relatório; **não altera o binário**, não usa rede) | **contratual**. Saída 0 quer dizer **compatível**, não evidência (§5) |
| Execução real com **AAB** | **disponível**: confere o direito do módulo e abre a corrida na API (`SENTOMARU_BUILDER_TOKEN`, `SENTOMARU_API`), injeta o runtime (`runtime-injection`), assina com `--sign openbao` (chave no seu OpenBao, §3d), `--sign keystore` (senhas só pelo ambiente, §3e) ou sai sem assinatura (`--sign none`) e registra o resultado; `sentomaru protect register --report …` refaz um registro que falhou |
| Execução real com **APK** | **disponível** com a injeção do runtime, a proteção de telas e a cifragem de assets; `--sign` é obrigatório (§3e); o pinning em APK dá `control-failed`; o relatório de proteção só cobre AAB |
| Assinatura de rede (`network-signing`) | **disponível**: **uma linha no app** com os `hosts` e `routes` do perfil (§2b). A CLI não muda o binário para a rede; confere que o app embute o transporte do SDK (sem ele, `app-incompatible`) e o registra no relatório. Exige o SDK ou o plugin no app |
| Conferência da ofuscação do build (`build-obfuscation`, D-08) | **disponível**: a CLI só **lê** o artefato e relata se o R8 renomeou o SDK, se o Dart saiu com `--obfuscate` e se o app é `debuggable`; nunca reprova por falta de ofuscação, só avisa (§2c). R8 e `--obfuscate` são do seu build ([guia](../shield/BUILD_OBFUSCATION.md)) |
| Pinning da chave do servidor (`network-pinning`, D-07) | **disponível** em AAB: a CLI gera o `network_security_config` com os pinos SHA-256 do SPKI, o backup e a expiração do perfil; no Flutter, a parte Dart é uma linha no app (§2d). Antes de fixar, leia [onde pode fixar e como rodar a chave](../shield/NETWORK_PINNING.md) |
| Cifragem de assets (`asset-encryption`, D-14) | **disponível**: a CLI troca os arquivos de `assets/` marcados no perfil por arquivos selados que o app lê por chamada explícita do SDK ou do plugin; até **1 MiB por arquivo** (maior sai 5, `asset-too-large`). É ofuscação de dados, **não sigilo**: a chave vai no próprio app ([segredo não vai no app](../shield/NO_SECRETS_IN_APP.md); limites no [contrato](../../contracts/devsecops/cli-v1.md#asset-encryption-d-14)) |
| Proteção de telas (`ui-shield`, G-10) | **disponível**: a CLI só edita o manifesto; quem age nas telas é o runtime injetado, e o controle exige `runtime-injection` |
| Lista de sinais do SDK (`device-signals`) | **disponível** desde a `cli-v0.6.4` (publicada em 01/12/2026). Grava só a lista dos sinais opcionais que o SDK Android lê; a CLI e o runtime não coletam nem enviam sinal |
| O que ainda falta | pinning com APK de entrada (`control-failed`); prova em aparelho do APK de saída só com a cifragem de assets (21/11/2026, evidência por tamanho lido, não por hash; na `cli-v0.6.5` a prova em aparelho foi dispensada pelo dono em 08/12/2026, então nada novo foi provado em aparelho); plugin Gradle (G-03h) |
| Injeção do runtime em laboratório (`--lab-unregistered` com `SENTOMARU_LAB=1`) | **fora do contrato**, só laboratório: saída `*.lab.aab`, sem registro, nunca para distribuição. Não use no pipeline do app; a execução real registrada recusa `SENTOMARU_LAB=1` (saída 2, `usage`) |
| Distribuição da CLI (pacote verificado) | **publicada**: release **`cli-v0.6.5`** no bucket S3 público, com o zip reproduzível, `SHA256SUMS`, o statement in-toto e a assinatura pela chave de HML `shield-cli-release-hml-g1` pinada no [contrato da distribuição](../../contracts/devsecops/cli-distribution-v1.md). O download é com `curl`, sem token, e o verificador do cliente confere tudo antes de extrair (§1a). Uma futura chave de produção exigirá novo pino e nova chave pública |
| Action e espelho no GitHub | **espelho publicado**: o repositório público `e-bees-dev/sentomaru-sdk` tem os releases `cli-v0.6.4` (01/12/2026) e `cli-v0.6.5` (09/12/2026, main `c9555ac15`), com os mesmos quatro arquivos do bucket. **Action**: os diretórios `actions/protect`, `actions/policy-gate` e `actions/shield` estão no main público, mas os exemplos (§3b, §3c) seguem com `<SHA-DO-RELEASE>` até o operador indicar o SHA a fixar; o caminho principal continua o da §1a e da §3 (`curl` e `verify_cli.py`) |
| Portões de política (G-02) | **disponível** pelo script `policy_gate.py` e, quando publicada, pela Action (§3c): sem perfil válido, sem SBOM CycloneDX válido ou com dependência vulnerável conhecida (OSV), a build falha; não usa a CLI nem a credencial. O SBOM vem do build Gradle do app, não do APK |
| `SENTOMARU_BUILDER_TOKEN` e `SENTOMARU_API` | **só na execução real**. O `--dry-run` não lê nenhum dos dois; os exemplos de CI deste guia são o portão de compatibilidade (`--dry-run`) e não levam a credencial |

Os exemplos de CI são o **portão de compatibilidade** (`--dry-run`): o job falha se o artefato, o perfil ou o app não
comportam a proteção pedida, sem alterar o binário. A execução real de um AAB assinada no seu OpenBao está na §3d; a de
um APK ou AAB com keystore, na §3e. A assinatura de rede é uma linha no app (§2b), não uma mudança no binário.

## 1. Obter a CLI

### 1a. Distribuição verificada (G-03f)

Cada release `cli-v<versão>` traz o zip da CLI, `SHA256SUMS`, `statement.json` (in-toto, assinado com a chave de
release do cofre) e `signature.sigstore.json`. Desde a `cli-v0.5.0` o canal principal é o bucket S3 público
`https://sentomaru-cli-releases-hml.s3.sa-east-1.amazonaws.com/cli/v<versão>/` (leitura sem conta nem token, sem
listagem), com os quatro arquivos e os dois verificadores do commit da release. O espelho no GitHub (release
`cli-v<versão>` do repositório público, baixado pelo `download_cli.py` com o `GITHUB_TOKEN` do workflow) existe desde a
`cli-v0.6.4`; o bucket continua o canal principal. O verificador do cliente confere tudo **antes**
de extrair: cosign e chave iguais aos pinos, repositório/ref/workflow/versão assinados, tipo de build da CLI,
`SHA256SUMS` — e só então extrai ([contrato](../../contracts/devsecops/cli-distribution-v1.md)). O **pino da chave**
(`SENTOMARU_RELEASE_KEY_SHA256`) vem por um canal diferente do que serve os arquivos (contrato com o Sentomaru, Console).
A versão atual é `cli-v0.6.5` (publicada em 09/12/2026); a §1b fica para quem prefere construir do repositório.

**Quais tags existem onde.** As versões citadas neste guia (`cli-v0.6.5` e anteriores) são as do repositório de origem, onde o release
é construído e assinado, e são as que o bucket serve. No repositório público `e-bees-dev/sentomaru-sdk` só existem as tags que alguém
criou lá: em 09/12/2026 eram `cli-v0.6.4` e `cli-v0.6.5` (as anteriores não foram espelhadas); confira com
`git ls-remote --tags https://github.com/e-bees-dev/sentomaru-sdk.git`. O caminho do bucket (o bloco abaixo) não depende de tag nenhuma.
O download pelo GitHub (`download_cli.py`, `GET /releases/tags/cli-v<versão>`) exige um **release publicado** com os quatro
arquivos; uma tag sem release dá `cli-download-failed:http-404`.

**Por que o verificador espera `e-bees-dev/Sentomaru`.** O statement assinado de cada release registra o repositório onde o
workflow rodou e assinou, e o verificador compara esse campo com `--expect-repository` (`expect-repository` na Action). Esse é o repositório
de origem, `e-bees-dev/Sentomaru`, e não o `sentomaru-sdk` que você clona: os dois nomes são certos, cada um no seu papel.

<!-- pipeline: install-release -->
```bash
# Linux x86-64 (cosign-linux-amd64, sha256sum); no macOS, veja o texto abaixo do bloco.
# Bucket S3 público do release (sem conta nem token). A chave pública de release vem do repositório público
# (contracts/devsecops/keys/) e fica no seu repositório em .sentomaru/release-key.pub; o pino vem do operador.
: "${SENTOMARU_CLI_VERSION:?defina SENTOMARU_CLI_VERSION}"
: "${SENTOMARU_RELEASE_KEY_SHA256:?defina o pino da chave de release (canal independente)}"
base="https://sentomaru-cli-releases-hml.s3.sa-east-1.amazonaws.com/cli/v${SENTOMARU_CLI_VERSION}"
mkdir -p sentomaru-dist sentomaru-verify
for f in "sentomaru-protect-${SENTOMARU_CLI_VERSION}.zip" SHA256SUMS statement.json signature.sigstore.json; do
  curl -fsSL --proto '=https' "$base/$f" -o "sentomaru-dist/$f"
done
for f in verify_cli.py verify_release.py; do
  curl -fsSL --proto '=https' "$base/$f" -o "sentomaru-verify/$f"
done
cp .sentomaru/release-key.pub sentomaru-verify/release-key.pub
# The verifiers come from the same channel as the zip: their digests are pinned per version (contract table).
# Pins of 0.6.1 to 0.6.5 (same files). A version with other verifiers fails here: use its row of the contract table.
printf '%s  %s\n' 443b68e437f42400a43e0881797ee7dff1b7e56f2351eb62e51720086f4c237b sentomaru-verify/verify_cli.py 66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2 sentomaru-verify/verify_release.py | sha256sum -c - \
  || { echo "verifier pins differ for ${SENTOMARU_CLI_VERSION}: use its row (contract table)"; exit 1; }
curl -fsSL https://github.com/sigstore/cosign/releases/download/v3.1.3/cosign-linux-amd64 -o sentomaru-verify/cosign
chmod +x sentomaru-verify/cosign
python3 sentomaru-verify/verify_cli.py --dist sentomaru-dist --version "$SENTOMARU_CLI_VERSION" \
  --key sentomaru-verify/release-key.pub --key-sha256 "$SENTOMARU_RELEASE_KEY_SHA256" \
  --cosign sentomaru-verify/cosign --cosign-sha256 4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71 \
  --dest sentomaru-cli
export PATH="$PWD/sentomaru-cli/sentomaru-protect-${SENTOMARU_CLI_VERSION}/bin:$PATH"
sentomaru protect --version --json
```

O `verify_cli.py` e o `verify_release.py` vêm do mesmo canal do zip (o bucket, ou uma tag do espelho, que é mutável):
por isso o pino deles **vale para a versão** — cada release lista os SHA-256 nas notas e o [contrato](../../contracts/devsecops/cli-distribution-v1.md)
mantém uma tabela por versão, append-only. O bloco acima traz os pinos da 0.6.1 à 0.6.5 e não recusa versão pelo
número; com outros verificadores a conferência falha, fechada. O CI do
Sentomaru confere que eles são os do contrato. A conferência é feita numa cópia privada dos quatro arquivos (diretório
0700): trocar um arquivo no meio não muda o que é extraído.

**A chave e o pino.** O bucket não serve a chave pública de release. Ela está no repositório público, em
`contracts/devsecops/keys/shield-cli-release-hml-g1.pub`; copie-a para o seu repositório como
`.sentomaru/release-key.pub` (nome neutro). O que vem por outro canal é o **pino** (`SENTOMARU_RELEASE_KEY_SHA256`):
o SHA-256 do arquivo PEM, 64 caracteres hexadecimais minúsculos, que o operador do Sentomaru entrega por um canal
diferente do bucket e do repositório público. Guarde-o numa variável do repositório. O `verify_cli.py` confere o arquivo
da chave contra o pino e recusa se não bater; nunca tire o pino do mesmo lugar de onde tirou a chave ou os arquivos.

**No macOS** (runner `macos-*` ou estação do desenvolvedor), o bloco muda em dois pontos: `shasum -a 256 -c -` no lugar
de `sha256sum -c -`, e o binário `cosign-darwin-arm64` (ou `cosign-darwin-amd64`, em Intel) da mesma versão v3.1.3 no
lugar do `cosign-linux-amd64`. O pino de `--cosign-sha256` do bloco é o do binário Linux; para darwin use, com a v3.1.3:

| Binário | `--cosign-sha256` |
|---|---|
| `cosign-darwin-arm64` | `5cf948c2f4dfe59687bdd0b8523709067383e03982cc543475c8a7dc70e92a76` |
| `cosign-darwin-amd64` | `2347488e5d5b25336644024dfeca5601b190e91197a71a917bda44744aff106c` |

**Assinatura da lista não verificada nesta máquina (29/11/2026):** esses valores vêm da lista `cosign_checksums.txt` da
release oficial do cosign e batem com o digest que o GitHub mostra para cada arquivo, mas ninguém verificou ainda a
assinatura da própria lista; o procedimento e quem o faz estão no
[contrato](../../contracts/devsecops/cli-distribution-v1.md) (seção "Pinos do cosign"). Um hash calculado do arquivo que
você acabou de baixar não confere nada: compare com a tabela acima.

#### Rotação da chave de release

Quando o Sentomaru trocar a chave (nova versão `-g2`, ou a futura chave de produção): (1) o aviso chega pelo canal do
contrato, com o **novo pino**; (2) troque `SENTOMARU_RELEASE_KEY_SHA256` (e, se mudar, o caminho da chave pública
salva como `release-key.pub`); (3) releases antigos continuam verificáveis com o pino antigo, releases novos só com o
novo. Uma chave retirada por comprometimento é anunciada e o pino dela deve sair de todos os jobs. Nunca aceite um
pino novo que chegue junto com os arquivos do release.

### 1b. Construir a CLI a partir do repositório

Requisitos: JDK 17 e um Android SDK com `build-tools` e `platforms;android-36` (o mesmo ambiente que já compila o app;
a CLI em si roda só na JVM). A CLI roda **só no ambiente do cliente** (D-C1): o binário do app nunca sai da máquina.

O repositório de distribuição `e-bees-dev/sentomaru-sdk` é **público**: o `git clone` abaixo não pede credencial.
`SENTOMARU_REF` é um commit que **existe nesse repositório**, indicado pelo operador; um SHA do repositório de origem não
serve. Os exemplos de CI das seções 3 e 4 usam a CLI publicada (§1a), não este caminho.

<!-- pipeline: install -->
```bash
# O repositório de distribuição é público: o clone não pede credencial.
# Revisão fixa do repositório público (um commit que exista nele; o operador indica qual)
: "${SENTOMARU_REF:?defina SENTOMARU_REF}"
git clone https://github.com/e-bees-dev/sentomaru-sdk.git sentomaru-src
git -C sentomaru-src checkout "$SENTOMARU_REF"
(cd sentomaru-src/sdk/android && ./gradlew --no-daemon -q :protect:installDist)
export PATH="$PWD/sentomaru-src/sdk/android/protect/build/install/sentomaru/bin:$PATH"
sentomaru protect --version --json
```

`sentomaru protect controls --json` lista os controles desta versão (id, versão, etapa, ordem e o vocabulário de
mudanças).

## 2. Perfil de proteção no repositório do app

Um arquivo versionado junto do app, por exemplo `.sentomaru/protect-profile.json`, segundo o esquema
[`protect-profile-v1.schema.json`](../../contracts/devsecops/protect-profile-v1.schema.json). O `scope` é o escopo
do app no Sentomaru (o Console mostra o seu); `enrollmentUrl` é a rota de inscrição do **seu** backend.

<!-- pipeline: profile -->
```json
{
  "schemaVersion": "1",
  "kind": "protect",
  "profileId": "meu-app-prod-protect",
  "scope": { "organization": "minha-org", "app": "meu-app", "environment": "prod" },
  "controls": {
    "runtime-injection": { "version": "1", "enrollmentUrl": "https://api.example.invalid/integrity/v1/minha-org/meu-app/prod/installations" },
    "network-signing": { "version": "1", "hosts": ["api.example.invalid"],
                         "routes": [{ "path": "/v1/pedidos/*", "operation": "concluir_pedido" }] }
  }
}
```

JSON estrito (sem comentários, sem chaves repetidas, até 1 MiB). Um campo desconhecido numa seção de controle é
recusado (`profile-format`).

**App sem SDK (só o pós-build).** Tire a seção `network-signing`: sem o SDK ou o plugin no app, ela sai 5
(`app-incompatible`). A `runtime-injection` continua exigindo `enrollmentUrl`, um endereço `https://` com host. O
runtime injetado desta versão só guarda esse valor e não faz nenhuma chamada a ele; sem backend de inscrição, use um
endereço `https://` do seu próprio domínio (por exemplo o host da API que o app já chama) e troque pela rota de
inscrição do seu backend quando o app passar a usar o SDK.

**Permissão `INTERNET`.** A `runtime-injection` exige `android.permission.INTERNET` no manifesto principal do app; sem
ela, a CLI sai 5 (`permission-missing`). Um app Flutter criado pelo template padrão só declara a permissão nos
manifestos de debug e profile: declare-a em `android/app/src/main/AndroidManifest.xml` antes do build de release.

### 2b. Assinatura de rede: uma linha no app (G-03c)

A seção `network-signing` do perfil é a mesma tabela que o app passa ao transporte do SDK, **numa linha**, onde o
cliente HTTP é montado. Requisição sem operação declarada cujo host e caminho casam com uma rota é assinada (RFC 9421)
como essa operação; uma operação declarada no código continua valendo e prevalece. Em `routes`, um segmento `*` casa
exatamente um segmento não vazio; o resto compara sem diferenciar maiúsculas e já decodificado; uma barra final é
ignorada; a porta é ignorada; **a primeira rota que casa vence** (ponha a rota literal antes da rota com `*`). A
instalação recusa `hosts` que não estejam nos hosts permitidos do cliente.

Android (OkHttp, SDK `br.com.ebees.sentomaru:sdk`):

```kotlin
val http = OkHttpClient.Builder().addSentomaru(sentomaru, SentomaruRoutes.of(listOf("api.example.invalid"),
    listOf(SentomaruRoutes.Route("/v1/pedidos/*", "concluir_pedido")))).build()
```

Android com `HttpURLConnection` (SDK desde a S2, usável de Java): a tabela montada uma vez e cada chamada protegida por
`SentomaruUrlConnection.send`, que devolve a conexão já respondida (corpo `byte[]` até 64 KiB, sem streaming):

```java
HttpURLConnection conn = SentomaruUrlConnection.send(sentomaru, routes, "POST", url, bodyBytes, headers);
```

Flutter (Dio, plugin `sentomaru_flutter`), com a seção lida do mesmo perfil:

```dart
dio.addSentomaru(sentomaru, routes: SentomaruRoutes.fromProfileSection(profile['controls']['network-signing']));
```

Uma rota cujo host não está nos hosts permitidos do cliente, ou com o cliente ainda não inicializado, **não é enviada**
(erro tipado), nunca sai sem assinatura. São cobertos os clientes OkHttp e Dio em que a linha foi instalada e, no
`HttpURLConnection`, as chamadas feitas por `SentomaruUrlConnection.send` (uma chamada direta por `url.openConnection()`
não é assinada); WebView, Cronet e afins continuam fora. Na corrida, a CLI confere só que o SDK ou o plugin está
**linkado** (uma classe definida no DEX do app; `status: checked`, `evidence.transport`: `android-sdk`,
`android-sdk-urlconnection` e/ou `flutter-plugin`; o segundo a partir da CLI 0.4.0; versões anteriores informam
só `android-sdk` para um app com o SDK) e avisa
`network-signing-install-line`: que a linha foi chamada com estas rotas não aparece no binário. `SentomaruUrlConnection`
só aparece num app minificado (R8) se o app a chama; sem R8 aparece em todo app com o SDK. Quem recusa uma chamada
protegida sem assinatura é o servidor (modo `Enforce` da operação). A evidência em aparelho é só Android/OkHttp; o Dio tem só testes unitários e de transporte real em loopback, sem aparelho; o `HttpURLConnection` tem só testes JVM contra servidor TLS em loopback, com a implementação do JDK e não a do Android (`UrlConnectionTransportTest`, `UrlConnectionJavaTest`) e a conferência do nome num build R8 do app de laboratório, ainda sem aparelho.
iOS: o SDK iOS é a via do v1 (decisão de 22/11/2026). A CLI não protege `.ipa`: lê o arquivo só com `--dry-run`, sem avaliar controles, e não há pinning de rede no iOS.
Mudança de comportamento: um perfil com `network-signing` em `--dry-run` num app sem o SDK ou o plugin passou a sair 5
(`app-incompatible`); antes saía 0.
Mudança de comportamento (G-06): o `--dry-run` num app que já traz o provider do Sentomaru (protegido duas vezes)
passou a sair 5 (`app-incompatible`), como a execução real; antes saía 0.

### 2c. Conferência da ofuscação do build (D-08f)

A partir da `cli-v0.5.0` (publicada em 30/10/2026); com a `cli-v0.4.0` o perfil sai 4 (`control-not-available`). O perfil
de exemplo da §2 não traz a seção, que é opcional. Para o relatório dizer se o build passou pelo R8 e pelo `--obfuscate`, acrescente ao perfil a seção fechada
`"build-obfuscation": { "version": "1" }` (sem outros campos). A CLI não ofusca nada: R8 e `--obfuscate` são do seu
build (como ligar sem quebrar o SDK e como guardar o mapeamento: [BUILD_OBFUSCATION.md](../shield/BUILD_OBFUSCATION.md)).
No relatório, `status: checked`, `changes: []` e as evidências `sdkProbeRenamed`, `sdkNamesKept`, `dartObfuscated` e
`debuggable` ([contrato](../../contracts/devsecops/cli-v1.md#build-obfuscation-d-08)). Falta de ofuscação **não** muda
o código de saída: vira aviso (`build-obfuscation-sdk-not-renamed`, `build-obfuscation-dart-not-obfuscated`,
`build-obfuscation-debuggable`). Uma execução real só com essa seção (ou só com ela e a `network-signing`) **não aplica nada**: a partir da CLI **0.6.6**
(preparada em 10/12/2026, ainda não publicada) isso é uma **verificação** que sai 0, com `outcome: verified` no relatório, cada controle
`checked` e nenhum artefato de saída; o app de entrada é o build registrado ([contrato](../../contracts/devsecops/cli-v1.md#perfil-só-com-controles-que-conferem-066)).
Até a 0.6.5 ela saía 6 (`nothing to apply`): nessa versão, junte a `runtime-injection`. Medido nos apps de exemplo (D-08e): tamanho,
arranque e fração renomeada, não de resistência.

### 2d. Pinning da chave do servidor (D-07f)

A partir da `cli-v0.5.0` (publicada em 30/10/2026); com a `cli-v0.4.0` o perfil sai 4 (`control-not-available`). O perfil
de exemplo da §2 não traz a seção, que é opcional. A seção `network-pinning` v1
([contrato](../../contracts/devsecops/cli-v1.md#network-pinning-d-07),
[exemplo](../../contracts/devsecops/examples/protect-profile-network-pinning-v1.example.json)) lista os hosts, os pinos
**aceitos hoje** (`pins`), pelo menos um pino de **backup** ainda não servido (`backupPins`) e a `expiration` (no máximo
180 dias depois da data UTC da execução; a CLI avisa abaixo de 30). Num AAB, a execução real aplica a seção (`applied`)
com ou sem a `runtime-injection`; o `--dry-run` a planeja (`planned`) e dá as mesmas saídas 4 e 5. Avisos que o job deve
ler no `report.json`: `network-pinning-expiration-near`, `network-pinning-host-unsigned`,
`network-pinning-dart-line` (app Flutter: a parte Dart depende da linha `addSentomaruPinning` no app, que a CLI não vê)
e `network-pinning-cleartext-blocked` (o app permite http, e os hosts fixados passam a recusá-lo). App que já declara
`android:networkSecurityConfig` sai 5 (`network-security-config-present`): a v1 não mescla.

Antes de pôr a seção num pipeline, confira no [guia](../shield/NETWORK_PINNING.md) se o host pode ser fixado (a chave do
certificado é sua, não da CDN), como guardar o backup e como rodar a chave sem deixar o app em campo sem acesso. Um
build fixado errado só se corrige com outro build (não há desligamento remoto).

## 3. GitHub Actions

O caminho principal: a CLI publicada, baixada do bucket com `curl` e conferida pelo `verify_cli.py` antes de rodar. O
passo de instalação roda o bloco `install-release` da §1a, salvo no seu repositório como `.sentomaru/install-cli.sh`.

<!-- pipeline: github-actions -->
```yaml
name: sentomaru-protect
on:
  push:
    branches: [main]
  pull_request:

jobs:
  protect-dry-run:
    runs-on: ubuntu-24.04
    env:
      SENTOMARU_CLI_VERSION: ${{ vars.SENTOMARU_CLI_VERSION }}
      SENTOMARU_RELEASE_KEY_SHA256: ${{ vars.SENTOMARU_RELEASE_KEY_SHA256 }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3 # v4
        with:
          distribution: temurin
          java-version: "17"
      - name: Build the app bundle
        run: ./gradlew --no-daemon bundleRelease
      - name: Install the verified CLI (public S3 bucket, no token)
        run: |
          # the install-release block of section 1a, saved in the repository; it refuses before extracting if a check fails
          bash .sentomaru/install-cli.sh
          echo "$PWD/sentomaru-cli/sentomaru-protect-${SENTOMARU_CLI_VERSION}/bin" >> "$GITHUB_PATH"
      - name: sentomaru protect (dry run, compatibility gate)
        run: |
          sentomaru protect --input app/build/outputs/bundle/release/app-release.aab \
            --profile .sentomaru/protect-profile.json --out build/sentomaru --dry-run
      - name: Keep the report
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        with:
          name: sentomaru-protect-report
          path: build/sentomaru/report.json
          if-no-files-found: warn
```

O passo da CLI reprova o job por qualquer saída diferente de 0 (o shell do Actions usa `-e`); o relatório sobe mesmo
assim (`if: always()`). As duas variáveis do repositório são a versão da CLI (`0.6.5`) e o pino da chave de release
(§1a, "A chave e o pino"); nenhuma é segredo, e o download não usa token. O runner é Linux x86-64; num runner macOS,
ajuste o `.sentomaru/install-cli.sh` como diz a §1a. Para um APK em vez do AAB, acrescente `--sign none` (no
`--dry-run` nada é assinado; a escolha é obrigatória para APK pelo contrato; §3e).

### 3a. App Flutter

O mesmo job, com o build do Flutter no lugar do Gradle. A action do Flutter é a que o CI do Sentomaru usa, fixada pelo
mesmo SHA. Antes do primeiro build, confira a permissão `INTERNET` no manifesto principal (§2): sem ela, o `protect` sai 5.

```yaml
      - uses: subosito/flutter-action@1a449444c387b1966244ae4d4f8c696479add0b2 # v2
        with:
          channel: stable
      # Play Store: flutter build appbundle --release (input build/app/outputs/bundle/release/app-release.aab, no --sign)
      - name: Build the release APK
        run: flutter build apk --release
      - name: sentomaru protect (dry run, compatibility gate)
        run: |
          sentomaru protect --input build/app/outputs/flutter-apk/app-release.apk \
            --profile .sentomaru/protect-profile.json --out build/sentomaru --dry-run --sign none
```

O `flutter build apk` entrega APK, e APK exige `--sign`; para a loja, o AAB do `flutter build appbundle` dispensa a
escolha no `--dry-run`. Com o plugin `sentomaru_flutter` no app, o build também precisa do repositório Maven local do SDK
Android ([guia para terceiros, seção 2](GUIA_TERCEIRO.md#2-app-sdk-e-a-linha-de-assinatura)); sem o plugin, não.

### 3b. Com a Action (G-01)

**Quando publicada.** A Action ainda não está no repositório público `e-bees-dev/sentomaru-sdk` (§"Estado hoje"): até
o operador anunciar a publicação, use a §3. Os exemplos abaixo trazem `<SHA-DO-RELEASE>` no lugar do SHA de commit, de
propósito: o marcador não é uma referência válida e o GitHub recusa o workflow até você trocá-lo pelo SHA que o operador
indicar, de um commit que exista no repositório público. Não use um SHA copiado de outro lugar.

A Action `e-bees-dev/sentomaru-sdk/actions/protect` é uma casca sobre a CLI: verifica a distribuição (a mesma conferência da
§1a), roda `sentomaru protect`, guarda o relatório como artefato e falha com o código de saída da CLI. Fixe-a por SHA
de commit completo, nunca por branch ou tag. Ela precisa do pino da chave e da distribuição: já baixada pelo chamador
(`distribution`, o exemplo abaixo) ou baixada pela própria Action (veja "Download pela Action", depois do exemplo).

<!-- pipeline: github-action -->
```yaml
name: sentomaru-protect
on:
  push:
    branches: [main]
  pull_request:

jobs:
  protect-dry-run:
    runs-on: ubuntu-24.04
    env:
      SENTOMARU_CLI_VERSION: ${{ vars.SENTOMARU_CLI_VERSION }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3 # v4
        with:
          distribution: temurin
          java-version: "17"
      - name: Build the app bundle
        run: ./gradlew --no-daemon bundleRelease
      - name: Download the CLI release (public S3 bucket, no token)
        run: |
          : "${SENTOMARU_CLI_VERSION:?defina a variável SENTOMARU_CLI_VERSION}"
          base="https://sentomaru-cli-releases-hml.s3.sa-east-1.amazonaws.com/cli/v${SENTOMARU_CLI_VERSION}"
          mkdir -p "$RUNNER_TEMP/sentomaru-dist"
          for f in "sentomaru-protect-${SENTOMARU_CLI_VERSION}.zip" SHA256SUMS statement.json signature.sigstore.json; do
            curl -fsSL --proto '=https' "$base/$f" -o "$RUNNER_TEMP/sentomaru-dist/$f"
          done
          # neutral name; the key came with its pin through another channel and lives in the repository
          cp .sentomaru/release-key.pub "$RUNNER_TEMP/release-key.pub"
      - name: sentomaru protect (dry run, compatibility gate)
        uses: e-bees-dev/sentomaru-sdk/actions/protect@<SHA-DO-RELEASE>
        with:
          distribution: ${{ runner.temp }}/sentomaru-dist
          version: ${{ vars.SENTOMARU_CLI_VERSION }}
          key: ${{ runner.temp }}/release-key.pub
          key-sha256: ${{ vars.SENTOMARU_RELEASE_KEY_SHA256 }}
          expect-repository: e-bees-dev/Sentomaru  # the private builder that signs the releases (not the public distribution repo); explicit, whatever the Action's default
          input: app/build/outputs/bundle/release/app-release.aab
          profile: .sentomaru/protect-profile.json
          out: build/sentomaru
          dry-run: "true"
```

**Download pela Action (G-05).** Depende de um release `cli-v<versão>` publicado no repositório público, que ainda não
existe (§1a, "Quais tags existem onde"); até lá, passe `distribution` como no exemplo acima. O repositório de distribuição é público, então o `GITHUB_TOKEN` padrão do seu workflow basta (o script de download exige um token, mesmo para release público). O chamador pode omitir `distribution` e o passo "Download the CLI release" acima: a Action baixa o release
`cli-v<version>` num diretório novo e o verifica **do mesmo jeito** (cosign e chave pinados, repositório/ref/workflow/versão
assinados, `SHA256SUMS`); o baixado é não confiável até passar. O pino da chave continua vindo por outro canal, e a
chave pública continua no repositório do chamador:

```yaml
      - name: sentomaru protect (dry run, compatibility gate)
        uses: e-bees-dev/sentomaru-sdk/actions/protect@<SHA-DO-RELEASE>  # the SHA the operator gives, once published
        with:
          token: ${{ github.token }}   # the default workflow token is enough: the distribution repository is public
          version: ${{ vars.SENTOMARU_CLI_VERSION }}
          key: .sentomaru/release-key.pub
          key-sha256: ${{ vars.SENTOMARU_RELEASE_KEY_SHA256 }}
          input: app/build/outputs/bundle/release/app-release.aab
          profile: .sentomaru/protect-profile.json
```

Limites, sem rodeio: o repositório de distribuição é público, então o token padrão do workflow basta; o bucket S3 público e
`distribution`, como no exemplo acima, seguem sendo o canal principal. Falha de
download aparece na saída `verify-error` como `cli-download-failed:<motivo>`, antes de a CLI rodar. O caminho real do
release do GitHub ainda **não foi exercitado** (o CI do Sentomaru usa um servidor local que imita a API); o contrato
traz os motivos de erro e os limites ([contrato](../../contracts/devsecops/cli-distribution-v1.md)).

`dry-run` fica `"true"` neste exemplo (portão de compatibilidade); a execução real de um AAB (`dry-run: "false"`, `sign:
keystore|openbao` com `extra-args`) segue a §3d. A credencial vai só no `env:` do passo que assina. Nunca a ponha no
`env:` do job nem no `GITHUB_ENV`: eles a entregariam a todos os passos, inclusive a Actions de terceiros. A Action guarda
`build/sentomaru/report.json` como artefato `sentomaru-protect-report` mesmo quando o passo falha. O Sentomaru roda esta
Action de verdade no próprio CI (job `devsecops-cli-dist`): dry run num AAB real, distribuição adulterada recusada
antes da CLI, controle indisponível com saída 4. Desde 30/10/2026 esse job roda no PR que muda a CLI protect ou as
ferramentas dela (grupo `cli_dist`), em toda execução completa e na noturna.

### 3c. Portões de política (G-02)

**Antes do primeiro pipe:** app sem dependências reprova (`sbom-no-components`) e o `sentomaru sbom` usa a rede: [guia para terceiros, "Só pós-build"](GUIA_TERCEIRO.md#só-pós-build-sem-sdk).

A Action `e-bees-dev/sentomaru-sdk/actions/policy-gate` **reprova a build** sem perfil de proteção válido, sem SBOM
CycloneDX válido ou com dependência vulnerável conhecida acima da severidade escolhida
([contrato](../../contracts/devsecops/policy-gate-v1.md)). Roda antes da `actions/protect`, como passo próprio, e não
precisa da CLI nem da credencial. O SBOM é o da build do app (por exemplo o plugin `org.cyclonedx.bom` do Gradle, que
gera `build/reports/bom.json`); o portão confere o que a build declara, não o binário. Não há extração de SBOM a
partir de um APK ou AAB pronto: o SBOM exige o plugin no build Gradle do app (sem o SDK do Sentomaru). Com `osv-api: "true"` só as
package URLs dos componentes vão para a API do OSV, **inclusive as de bibliotecas internas** (nomes e versões); o
app, o perfil e o SBOM não saem. Para que nada saia, prepare uma base OSV no job e use `osv-api: "false"` (abaixo). Fixe
a Action por SHA de commit. Como a `actions/protect`, ela **ainda não está publicada** no repositório público: o exemplo
traz `<SHA-DO-RELEASE>`, que você troca pelo SHA que o operador indicar (§3b). Até lá, rode o script, como no
parágrafo do GitLab abaixo.

<!-- pipeline: policy-gate -->
```yaml
name: sentomaru-policy-gate
on:
  push:
    branches: [main]
  pull_request:

jobs:
  policy-gate:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3 # v4
        with:
          distribution: temurin
          java-version: "17"
      - name: SBOM of the build (CycloneDX Gradle plugin, configured in the app)
        run: ./gradlew --no-daemon cyclonedxBom
      - name: sentomaru policy gate
        uses: e-bees-dev/sentomaru-sdk/actions/policy-gate@<SHA-DO-RELEASE>
        with:
          profile: .sentomaru/protect-profile.json
          profile-sha256: ${{ vars.SENTOMARU_PROFILE_SHA256 }}
          sbom: build/reports/bom.json
          min-severity: high
          exceptions: .sentomaru/policy-exceptions.json
          out: build/sentomaru-policy
```

**Fixe o perfil** (`profile-sha256`): o SHA-256 do arquivo de perfil aprovado, numa variável do repositório que só
quem aprova perfis altera (fora do PR). Um PR que muda o perfil reprova o portão (`profile-digest-mismatch`, saída 3)
até o pino ser atualizado; sem o pino, o portão não confere o perfil e só avisa `profile-not-pinned`. Confira antes
que a variável não está vazia (uma variável ausente vira entrada vazia e desliga a conferência). O pino é o SHA-256,
em hex minúsculo, do arquivo **como o portão o lê**: se o pipeline reescreve o perfil antes (escopo ou host vindos de
variáveis), é o do arquivo reescrito. Ao aprovar um perfil novo, quem aprova atualiza a variável. O pino só protege se
o mesmo PR não puder tirar o `profile-sha256` do workflow: exija revisão em `.github/workflows/` (CODEOWNERS e proteção
de branch). O repositório de exemplos faz assim, com um JSON app → SHA-256 em `SENTOMARU_PROFILE_PINS`, um passo que
falha sem pino e um caso provocado fora do pino.

O passo reprova o job pelo código de saída do portão (0 passa; 3 perfil; 4 SBOM; 5 dependência vulnerável ou
exceção vencida; 6 base de vulnerabilidades inacessível, **falha fechada**) e guarda `build/sentomaru-policy/policy-report.json`
como artefato `sentomaru-policy-report` mesmo quando falha (com mais de um passo no mesmo job, dê um `report-name`
distinto a cada um: no `upload-artifact` v4 dois artefatos com o mesmo nome colidem). O arquivo de exceções é
opcional; cada exceção tem `id` (ou um alias, como o CVE), `reason` e `expires` (`AAAA-MM-DD`, válida até o fim do dia
em UTC, no máximo 180 dias à frente), e uma vencida volta a reprovar. Componente sem package URL reprova (saída 4); o
portão nunca aprova o que não conferiu. Sem rede, prepare uma
base OSV no job e use `osv-api: "false"` com `osv-db` e `osv-db-sha256` (o digest sai de `policy_gate.py --hash-db
<dir>`). Sem a Action (no GitLab, em outro CI ou enquanto ela não está publicada), rode `tools/devsecops/policy_gate.py` da
revisão do repositório público que o operador indicar, com as dependências de
`tools/devsecops/policy-gate.requirements.lock`. O Sentomaru roda esta Action de verdade no próprio CI (job
`devsecops-policy-gate`): SBOM limpo aprovado, dependência vulnerável reprovada com saída 5.

### 3d. Execução real com a chave no seu OpenBao (G-03e2)

Protege o AAB de verdade: confere o direito do módulo, injeta o runtime, **assina o AAB com a chave de upload no seu
OpenBao** (Transit RSA não exportável, a chave nunca sai do cofre) e registra a corrida. A identidade do job é o
OIDC do GitHub (`id-token: write`), trocada por um token do OpenBao num papel `auth/jwt` preso ao seu repositório e
workflow; nenhum segredo de assinatura no GitHub. Preparação da chave, do papel e do certificado de upload
(`sentomaru protect openbao-certificate`): [doc da G-03e2](g03e2-openbao-sign.md). A credencial do Sentomaru
(`shield-builder` do escopo) entra como segredo do Environment do job; o endereço da API, como variável.

<!-- pipeline: github-actions-signed -->
```yaml
name: sentomaru-protect-release
on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write

jobs:
  protect:
    runs-on: ubuntu-24.04
    environment: release
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3 # v4
        with:
          distribution: temurin
          java-version: "17"
      - name: Build the app bundle
        run: ./gradlew --no-daemon bundleRelease
      # The CLI installed and verified as in §1a (or built as in §1b), on PATH.
      - name: sentomaru protect (real run, signed in your OpenBao)
        env:
          SENTOMARU_BUILDER_TOKEN: ${{ secrets.SENTOMARU_BUILDER_TOKEN }}
          SENTOMARU_API: ${{ vars.SENTOMARU_API }}
        run: |
          sentomaru protect --input app/build/outputs/bundle/release/app-release.aab \
            --profile .sentomaru/protect-profile.json --out build/sentomaru \
            --sign openbao --openbao-addr https://bao.example.com --openbao-role app-release \
            --openbao-transit transit/app-upload --openbao-key .sentomaru/upload.pem \
            --openbao-audience https://bao.example.com
      - name: Keep the report
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        with:
          name: sentomaru-protect-report
          path: build/sentomaru/report.json
          if-no-files-found: warn
```

O AAB protegido e assinado fica em `build/sentomaru/<nome>.protected.aab`, pronto para o Play Console (certificado de
upload: o `upload.pem` gerado no cofre). **Play App Signing:** num app novo, o certificado do cofre é registrado no
primeiro envio; num app que já usa Play App Signing, peça a troca da chave de upload no Play Console; num app legado
sem Play App Signing, inscreva-o antes (a chave do cofre não é exportável e não vira chave de assinatura migrável).
O app instalado pela loja é assinado pela chave do Google: `output.signingCertSha256` é o de upload, e as restrições
por SHA-256 (Sign-In, Maps, Play Integrity, App Links e a atestação do Sentomaru) usam o certificado do App Signing.
Saída 7 com `signer-unavailable` é o OpenBao inacessível ou o login
recusado (papel, audiência, CA); `sign-failed` é a chave fora da regra (exportável, não RSA) ou um certificado de
outra chave. Uma falha de registro (saída 8) deixa o artefato pronto e o relatório com `closing`:
`sentomaru protect register --report build/sentomaru/report.json` refaz o registro.

### 3e. APK e `--sign keystore`

Um APK de entrada exige `--sign` também no `--dry-run` (sem ele, a CLI sai 2, `an APK needs --sign keystore, openbao
or none`). O portão de compatibilidade de um APK:

```bash
sentomaru protect --input app/build/outputs/apk/release/app-release.apk \
  --profile .sentomaru/protect-profile.json --out build/sentomaru --dry-run --sign none
```

A execução real com uma keystore, num APK ou num AAB. A keystore fica na sua máquina ou no runner e nunca vai ao
Sentomaru. O token e as senhas entram **só pelo ambiente** (`SENTOMARU_KEYSTORE_PASSWORD` e, se a chave tiver senha
própria, `SENTOMARU_KEY_PASSWORD`): no CI, no `env:` do passo que assina, nunca no `env:` do job nem no `GITHUB_ENV`;
numa shell, digitados sem eco (`read -rs SENTOMARU_BUILDER_TOKEN; export SENTOMARU_BUILDER_TOKEN`). Nunca em argumento,
arquivo ou log.

```bash
: "${SENTOMARU_API:?endereço da API do Sentomaru}" "${SENTOMARU_BUILDER_TOKEN:?credencial shield-builder (read -rs)}"
: "${SENTOMARU_KEYSTORE_PASSWORD:?senha da keystore (read -rs)}"
: "${KEYSTORE:?caminho da keystore}" "${KEY_ALIAS:?alias da chave}"
sentomaru protect --input app/build/outputs/apk/release/app-release.apk \
  --profile .sentomaru/protect-profile.json --out build/sentomaru \
  --sign keystore --keystore "$KEYSTORE" --key-alias "$KEY_ALIAS"
```

`--keystore` e `--key-alias` são obrigatórios com `--sign keystore`. O aviso `input-signature-removed` é esperado: a
assinatura de entrada sai e o artefato de saída é assinado com a sua chave. Pronto quando `build/sentomaru/report.json`
traz `registration.status = registered` (§5). Para o app se inscrever pelo SDK, o certificado dessa keystore tem de
estar cadastrado no escopo ([guia para terceiros, seção 4](GUIA_TERCEIRO.md#4-identidade-do-app-no-escopo)); uma keystore
gerada no job e descartada registra a corrida, mas o app com SDK não se inscreve.

### 3f. Pós-build por framework (APK de release)

A CLI olha o pacote, não o framework: o que muda de um framework para outro é o comando que gera o APK, onde ele sai e
o que costuma faltar nele. Todas as linhas abaixo rodaram só o `--dry-run --sign none` com o perfil mínimo (só
`runtime-injection`; §2 e o [guia para terceiros, "Só pós-build"](GUIA_TERCEIRO.md#só-pós-build-sem-sdk)), no
laboratório, sem credencial, sem registro e sem aparelho: **é o portão de compatibilidade, não evidência de proteção**.
O que cada linha mediu está no arquivo de prova do respectivo laboratório (pós-build de 29/11/2026), que não é distribuído
com este guia; peça ao operador do Sentomaru o resumo da linha que importa para você.

| Framework | Comando que gera o APK de release | Onde o APK sai | Armadilha medida | Prova |
|---|---|---|---|---|
| Gradle nativo | `./gradlew assembleRelease` | `app/build/outputs/apk/release/` | Sem `signingConfig` de release, o APK sai sem assinatura e a CLI recusa (saída 3, abaixo) | §3 e §3e |
| Flutter | `flutter build apk --release` | `build/app/outputs/flutter-apk/app-release.apk` | `INTERNET` ausente no manifesto principal: saída 5 (§3a) | §3a e a medição de integração do Flutter |
| React Native | em `android/`: `./gradlew assembleRelease` (nova arquitetura, `-PreactNativeArchitectures=arm64-v8a` para um só ABI) | `android/app/build/outputs/apk/release/app-release-unsigned.apk` | Sai sem assinatura (`-unsigned`): assine com o `apksigner` antes do `--dry-run`, ou a CLI sai 3. O Gradle não refaz o bundle JS quando só o código TypeScript mudou: use `--rerun-tasks` para o APK refletir a mudança. `INTERNET` já vem no manifesto principal | Prova do pós-build do lab React Native |
| Capacitor | `npm run build && npx cap sync android`, depois em `android/`: `./gradlew assembleRelease` | `android/app/build/outputs/apk/release/app-release-unsigned.apk` | O projeto gerado não traz `signingConfig` de release: o APK sai sem assinatura e a CLI responde só `input-signature` / `JAR_SIG_NO_MANIFEST` (saída 3), sem dizer o que fazer. Assinado com o `apksigner` (esquema v3), saída 0 | Prova do pós-build dos labs Capacitor e Cordova |
| Cordova | `cordova build android --release` (cordova-android 13) | `platforms/android/app/build/outputs/apk/release/app-release.apk` | Saída 0 com o APK assinado. O APK medido veio de uma build anterior de outra árvore, não do código atual: a prova vale para aquele arquivo | Prova do pós-build dos labs Capacitor e Cordova |
| Kotlin Multiplatform (KMP) | `./gradlew :androidApp:assembleRelease` no projeto Gradle do app | `androidApp/build/outputs/apk/release/` (`*-unsigned.apk`) | O `assembleRelease` cru sai sem assinatura: saída 3, `input-signature` / `JAR_SIG_NO_MANIFEST`, e o relatório sai com `errors` e sem `controls`. Assinado com o `apksigner`, saída 0. Medido com a CLI compilada da árvore (build 0.6.4), não com a publicada | Prova do pós-build do KMP |
| .NET MAUI | `dotnet build -f net10.0-android -c Release -t:SignAndroidPackage -p:AndroidPackageFormat=apk -p:EmbedAssembliesIntoApk=true` | `bin/Release/net10.0-android/<pacote>-Signed.apk` | `SignAndroidPackage` já assina (use o seu keystore); o `AndroidPackageFormat=apk` é obrigatório, o padrão do Release é AAB. Saída 0; medido com a CLI da árvore (0.6.4) | Prova do pós-build do Unity e do MAUI |
| Unity (2022.3 e 6000.3, IL2CPP) | `BuildPipeline` pelo Editor (`-executeMethod` em modo `batchmode`), alvo Android, ARM64, `minSdk` 28, **APK** e não AAB | a pasta de saída do `BuildPipeline` | O Unity assina com a chave de debug do Editor se nenhum keystore for dado; a CLI aceita (saída 0). Não foi medido que o app injetado ainda roda (multidex, stdlib do Kotlin). Medido com a CLI da árvore (0.6.4) | Prova do pós-build do Unity e do MAUI |

Regras que valem para todas as linhas:

- **A entrada precisa estar assinada.** APK sem nenhuma assinatura: saída 3, `input-signature` / `JAR_SIG_NO_MANIFEST`. A
  mensagem não diz como corrigir; assine com o `apksigner` (qualquer chave serve para o `--dry-run`, que não assina a saída)
  e rode de novo.
- **`--sign none`** já no `--dry-run` de um APK (§3e); para a loja, o AAB dispensa a escolha.
- **`INTERNET` no manifesto principal** (§2); Cordova, Capacitor, React Native, KMP, MAUI e Unity medidos já a traziam.
- **`network-signing` fica fora do perfil** de quem entrega só o binário (§2): sem o SDK linkado a CLI sai 5.
- O resultado vale para o arquivo medido e para a versão da CLI usada; um APK novo é uma medição nova.

## 4. GitLab CI

<!-- pipeline: gitlab-ci -->
```yaml
stages:
  - build
  - protect

build-app:
  stage: build
  image: $ANDROID_BUILD_IMAGE
  script:
    - ./gradlew --no-daemon bundleRelease
  artifacts:
    paths:
      - app/build/outputs/bundle/release/app-release.aab

sentomaru-protect:
  stage: protect
  image: $ANDROID_BUILD_IMAGE
  needs: [build-app]
  script:
    - ': "${SENTOMARU_CLI_VERSION:?defina a variável SENTOMARU_CLI_VERSION}"'
    - bash .sentomaru/install-cli.sh
    - export PATH="$PWD/sentomaru-cli/sentomaru-protect-${SENTOMARU_CLI_VERSION}/bin:$PATH"
    - sentomaru protect --input app/build/outputs/bundle/release/app-release.aab --profile .sentomaru/protect-profile.json --out build/sentomaru --dry-run
  artifacts:
    when: always
    paths:
      - build/sentomaru/report.json
```

`ANDROID_BUILD_IMAGE` é a imagem que já compila o app (JDK 17, Android SDK com `platforms;android-36`); o job da CLI
precisa também de `curl`, `python3` e `sha256sum`. `.sentomaru/install-cli.sh` é o bloco `install-release` da §1a, como
na §3. `SENTOMARU_CLI_VERSION` e `SENTOMARU_RELEASE_KEY_SHA256` são variáveis comuns (nenhuma é segredo), e o download
não usa token.

### Conferir recibos e exportações: `sentomaru verify`

`sentomaru verify receipt|audit-export` roda os verificadores de terceiros do Sentomaru (Python 3 e `openssl` na máquina; exit 0 válido,
1 inválido, 2 não foi possível verificar). Confiança: o Python, o `openssl` e os scripts só são usados se forem de root ou do seu usuário e
estiverem em diretórios que outros usuários não gravam. `SENTOMARU_PYTHON`, `SENTOMARU_OPENSSL`, `SENTOMARU_VERIFY_DIR` e o ambiente do
processo são **confiados como estão**: a checagem protege contra outros usuários, não contra código do mesmo usuário (um `openssl` falso
indicado em `SENTOMARU_OPENSSL` num diretório seu passa). O `openssl` não vem do `PATH` e roda com ambiente mínimo. Detalhes em
[`contracts/devsecops/cli-v1.md`](../../contracts/devsecops/cli-v1.md).

Se o `verify` sair com `verify-unavailable: the verifier … writable by group or others (mode 0775)`, a causa quase sempre é o `umask 002`
(runner de CI, conta compartilhada): o `unzip` da distribuição cria diretórios 775 e arquivos 664, e o launcher recusa qualquer nó
gravável por grupo ou outros. A regra não é afrouxada; a mensagem nomeia o nó e o modo. Três saídas: `chmod go-w` no nó nomeado (e nos
diretórios acima dele que forem seus); extrair a distribuição com `umask 022`; ou apontar `SENTOMARU_VERIFY_DIR` para um diretório que você
criou com modo 0700 e que contém `verify_receipt.py` e `verify_audit_export.py`. Os diretórios acima do caminho também contam: `/usr/local`
com dono `root:staff` e modo 2775 (Debian e Ubuntu; Homebrew em Intel) é gravável pelo grupo e faz o `python3` de lá ser recusado, e a mensagem do launcher diz isso. Nesse caso
não mude o diretório do sistema: indique `SENTOMARU_PYTHON` (e, para o `openssl`, `SENTOMARU_OPENSSL`) para um binário que fique em
caminho de dono único, por exemplo `/usr/bin/python3` ou `/usr/bin/openssl`. Entradas relativas ou vazias no `PATH` nunca são
procuradas; a mensagem de "nenhum Python confiável" lista as que foram ignoradas.

## 5. Ler o relatório e as saídas

`build/sentomaru/report.json` tem sempre os mesmos membros, também nas recusas: `reportVersion`, `runId`,
`startedAt`, `dryRun`, `cli`, `profile` (id e sha256), `input` (tipo, sha256, pacote, `versionCode`, `minSdk`,
`targetSdk`, certificado de assinatura, módulos), `output` (nulo no dry run), `controls` (cada controle com
`status: "planned"` e as mudanças que faria), `signing`, `registration`, `warnings` e `errors`. Nada de segredo, chave,
token nem conteúdo do app além de nomes e digests.

| Saída | Códigos | O que fazer |
|---|---|---|
| 0 | — | compatível; confira `warnings` |
| 1 | `internal-error` | falha inesperada da CLI: reporte com o `runId` |
| 2 | `usage`, `output-unwritable` | opção errada ou `--out` sem escrita (também na execução real, com o token); a partir da `cli-v0.5.0`, a execução real com `SENTOMARU_LAB=1` no ambiente (`detail` `lab-gate-registered`): tire a variável do pipeline |
| 3 | `input-format`, `input-signature`, `input-too-large`, `min-sdk-unsupported` | o artefato de entrada foi recusado (APK/AAB inválido, assinatura de entrada inválida, acima de 512 MiB, `minSdk` < 28) |
| 4 | `profile-format`, `control-not-available`, `control-version-unsupported`, `control-prerequisite`, `scope-mismatch` | corrija o perfil |
| 5 | `permission-missing`, `app-incompatible` | o app não comporta o perfil (ex.: falta `INTERNET` no manifesto principal, `network-signing` num app sem SDK, ou o app já está protegido) |
| 6 | `control-failed` | um controle falhou ao aplicar (execução real) |
| 7 | `sign-failed`, `signer-unavailable` | assinatura (execução real, G-03e) |
| 8 | `credential-missing`, `entitlement-denied`, `registry-unavailable`, `register-failed` | credencial, direito do módulo ou registro (execução real, G-03e) |

No `--dry-run` só as saídas 0 a 5 aparecem na prática: 6, 7 e 8 dependem da execução real.

**Compatível não é evidência.** Um `--dry-run` que sai 0 quer dizer que o app é **compatível**: o relatório traz
`dryRun: true`, os controles como `planned` e `registration.status` nulo, e nada foi registrado nem alterado. A
**evidência** de uma corrida é a execução real registrada: `registration.status = registered`, com o `buildId` da corrida.
Num app com SDK, o `network-signing` verde também não prova que a linha de assinatura roda com os hosts e as rotas do
perfil (aviso `network-signing-install-line`); essa prova é a requisição aceita no backend
([guia para terceiros, seção 7](GUIA_TERCEIRO.md#7-primeira-requisição-aceita)).

## 6. O que vem depois

| Fatia | Muda neste pipeline |
|---|---|
| G-03b3 | APK de entrada na execução real (`runtime-injection` e `ui-shield`, na `cli-v0.6.2`; a cifragem de assets na `cli-v0.6.3`, publicada em 21/11/2026; o pinning segue só AAB; a versão atual é a `cli-v0.6.5`) |
| G-03f | **publicada** (§1a): `cli-v0.6.5`, pelo bucket S3 público com o espelho no GitHub (antes `cli-v0.6.4`, `cli-v0.6.3`, `cli-v0.6.2`, `cli-v0.6.1`, `cli-v0.6.0`, `cli-v0.5.0`, `cli-v0.4.0`, `cli-v0.3.1` e `cli-v0.3.0`); cada versão nova é um release `cli-v<versão>` com uma linha nova na tabela de pinos do contrato |
| G-01 | Action (§3b): roda no CI do Sentomaru; **a publicar** no repositório público, com a tag `cli-v*` e o release espelho |
| G-02 | **disponível** (§3c): `actions/policy-gate` reprova sem perfil, sem SBOM válido ou com dependência vulnerável conhecida |

Os exemplos deste guia são conferidos no CI (pelo CI do Sentomaru) **por
análise estática, sem rodar num runner** (a Action em si roda de verdade no job `devsecops-cli-dist`, grupo `cli_dist`): YAML válido, os mesmos SHAs de ação do CI do Sentomaru, toda chamada
`sentomaru protect` com `--dry-run`, `--input`, `--profile` e `--out`, só opções que a CLI atual aceita, e nenhuma
opção de laboratório nem credencial da execução real em lugar nenhum do bloco. Rodar o pipeline de verdade é com o
cliente.

## Substituir `<SHA-DO-RELEASE>`

Os exemplos fixam a Action por SHA de commit completo (40 caracteres hexadecimais), nunca por branch ou tag móvel. Troque `<SHA-DO-RELEASE>` pelo SHA do commit do release que você verificou: `git ls-remote https://github.com/e-bees-dev/sentomaru-sdk.git refs/tags/cli-v<versão> 'refs/tags/cli-v<versão>^{}' | tail -n 1 | cut -f1` (com tag anotada a última linha é o commit apontado, `^{}`; com tag leve só existe a primeira, que já é o commit), e confira que é o mesmo commit que o release informa.

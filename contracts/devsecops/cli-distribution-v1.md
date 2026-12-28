# `sentomaru protect` — distribuição da CLI v1 (G-03f) e Action (G-01)

Como a CLI do contrato [`cli-v1.md`](cli-v1.md) chega ao cliente e como ele confere o que baixou antes de usar.
Mesmo modelo de confiança do Shield ([release-verification-v1](../shield/release-verification-v1.md)): um statement
in-toto assinado por uma chave do cofre, conferido sem conta nem acesso ao sistema do Sentomaru.

Distribuição de HML, sem release de produção por ora; uma futura chave de produção exigirá novo pino e nova chave
pública. A versão atual, a data e os pinos de cada release estão nas notas do release `cli-v<versão>`.

## Arquivos de um release `cli-v<versão>`

| Arquivo | Conteúdo |
|---|---|
| `sentomaru-protect-<versão>.zip` | a árvore `installDist` (launcher `bin/sentomaru`, JARs com o runtime DEX embutido e, em `lib/verify/`, os dois verificadores de terceiro do Trust usados por `sentomaru verify`) sob `sentomaru-protect-<versão>/`; entradas em ordem, horário fixo (1980-01-01), modos 0755 em `bin/` e 0644 no resto. Reconstruível bit a bit a partir do commit |
| `SHA256SUMS` | `<sha256>  sentomaru-protect-<versão>.zip` |
| `statement.json` | in-toto Statement v1, `predicateType` SLSA Provenance v1, `buildType` `https://e-bees.com.br/sentomaru/devsecops/cli-dist/v1`; sujeitos: o zip e o `SHA256SUMS`; `externalParameters.workflow` (`repository`, `ref`, `path`), `internalParameters` (`versionName` = `build` de `--version --json`, `buildNumber`, `contractVersion`, `runtimeSdk`, `runtimeDexSha256`), `resolvedDependencies` (commit e arquivos de trava do Gradle). **Item 36 (8/11/2026):** `internalParameters.runner` = `{environment, os, arch}` (`RUNNER_ENVIRONMENT` = `github-hosted` ou `self-hosted`, `RUNNER_OS`, `RUNNER_ARCH`; nunca o nome da máquina) e, em `resolvedDependencies`, uma entrada por arquivo de trava (`--material`, `uri` = `git+https://github.com/<repo>@<commit>#<caminho>`, `digest.sha256`), depois da entrada do commit. Statements sem `runner` (builds locais e releases anteriores) não dizem nada sobre o runner; um verificador deve ler isso como "não declarado", nunca como hospedado. `verification/check_release_claims.py` exige as flags em toda chamada do empacotador nos workflows. O `verify_cli.py` lê o campo (item 36, parte do verificador, 8/11/2026): forma fechada (`runner-shape`), `--require-runner` recusa a ausência (`runner-not-asserted`), `--expect-runner-environment` recusa outra classe (`runner-environment`) ou a ausência; sem as flags, um statement sem `runner` passa mas escreve `cli-notice: runner-not-asserted` no stderr (nunca em silêncio) e um com `runner` escreve `cli-notice: runner environment=… os=… arch=…`. É a afirmação do empacotador, assinada pela chave de release, não de terceiro. |
| `signature.sigstore.json` | bundle Sigstore v0.3 de **assinatura de mensagem** sobre os bytes do statement (`cosign sign-blob`, sem log de transparência) |

O empacotador escreve num `--out` novo **ou vazio** (um diretório vazio existente é aceito) e recusa um com arquivos.

## Verificação pelo cliente

`tools/devsecops/verify_cli.py` (stdlib + cosign; copie junto com `tools/shield/verify_release.py`, que ele carrega do
mesmo diretório):

```bash
python3 verify_cli.py --dist sentomaru-dist --version 0.2.0 \
  --key release-key.pub --key-sha256 <pin obtido por outro canal> \
  --cosign ./cosign --cosign-sha256 4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71 \
  --dest sentomaru-cli
```

### Pinos do cosign v3.1.3 (linux e darwin)

O `--cosign-sha256` é o SHA-256 do binário do cosign que o cliente baixou de `https://github.com/sigstore/cosign/releases/download/v3.1.3/<nome>`. A versão é a mesma para todas as plataformas.

| Binário | SHA-256 |
|---|---|
| `cosign-linux-amd64` | `4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71` |
| `cosign-darwin-arm64` | `5cf948c2f4dfe59687bdd0b8523709067383e03982cc543475c8a7dc70e92a76` |
| `cosign-darwin-amd64` | `2347488e5d5b25336644024dfeca5601b190e91197a71a917bda44744aff106c` |

**Estado da conferência (29/11/2026): assinatura da lista não verificada nesta máquina.** Os valores de darwin vêm da lista `cosign_checksums.txt` da release oficial e batem com o digest que o GitHub calcula para cada arquivo (`gh release view v3.1.3 --repo sigstore/cosign`, dois canais do mesmo servidor). O de linux é o pino que já valia e bate com a mesma lista. O binário `cosign-darwin-arm64` baixado tem o SHA-256 da tabela; o `amd64` não foi baixado. O que **não** foi feito: verificar a assinatura da própria lista. Tentativas de rodar um cosign para isso, no Mac e num contêiner descartável, foram negadas pelo controle de permissão da sessão; ninguém verificou. Até alguém verificar, estes dois pinos valem como "copiados da lista oficial", não como "conferidos contra a assinatura dela".

**Procedimento (repetir a cada troca de versão do cosign; quem verifica: a coordenação, ou o dono, numa máquina onde rodar o cosign linux pinado seja permitido):**

1. Baixe só de `https://github.com/sigstore/cosign/releases/download/<versão>/`: `cosign_checksums.txt`, `cosign_checksums.txt.sigstore.json` e `cosign-linux-amd64`. Confira o SHA-256 de `cosign-linux-amd64` contra o pino da tabela acima, **antes** de executá-lo (o pino atual vem deste contrato e dos fluxos do repositório; numa versão nova, o pino novo só vale depois do passo 3).
2. Num contêiner descartável (`docker run --rm --platform linux/amd64`, imagem fixada por digest, montando só a pasta com os três arquivos, somente leitura), rode:
   `cosign verify-blob --bundle cosign_checksums.txt.sigstore.json --certificate-identity keyless@projectsigstore.iam.gserviceaccount.com --certificate-oidc-issuer https://accounts.google.com cosign_checksums.txt`
   Esperado: `Verified OK`. O certificado do bundle de 3.1.3 traz exatamente essa identidade e esse emissor; numa versão nova, leia-os do bundle antes de confiar neles. Qualquer outra saída: pare, não atualize pino nenhum.
3. Só com `Verified OK`, copie da lista para a tabela as linhas `cosign-linux-amd64`, `cosign-darwin-arm64` e `cosign-darwin-amd64`, confira com o digest do GitHub (`gh release view <versão> --repo sigstore/cosign --json assets`) e troque "não verificada" pela data e por quem verificou.
4. Atualize no mesmo commit os lugares que repetem o pino de linux (`tools/shield/common.py`, `verification/shield_kms/tools.json`, os fluxos em `.github/workflows/`, `CLI_PIPELINE.md`, os testes de `verification/devsecops/`); o CI do repositório confere que eles são iguais.

Antes de tudo, os quatro arquivos são copiados para um diretório privado (0700) e só essa cópia é conferida, hasheada
e extraída: um arquivo trocado em `--dist` durante a conferência não muda nada. Ordem: `verify_release.py` (cosign e chave iguais aos pinos; bundle de assinatura de mensagem sobre o statement;
statement estrito; cada arquivo com digest de um sujeito; `repository` = `e-bees-dev/Sentomaru`, `ref` =
`refs/heads/main`, `workflow` = `.github/workflows/cli-release.yml`, `versionName` = `--version`) → `buildType` da CLI
(um statement de outro produto assinado pela mesma chave é recusado) → `SHA256SUMS` igual ao zip → extração num
`--dest` novo, recusando caminho absoluto, `..`, link, nome repetido, fora do prefixo e acima de 256 MiB. Saída 0 com
o caminho do launcher; 1 com `cli-invalid: <código>` e nada extraído. **O pino da chave vem de outro canal** (contrato
com o cliente, Console, este repositório): um pino tirado do mesmo lugar dos arquivos não prova nada. Sem
`--version` correto não se sabe qual release se tem (rollback): a versão é obrigatória e assinada.

**Os verificadores vêm do mesmo canal do zip.** `verify_cli.py` e `verify_release.py` são baixados do bucket
(desde a `cli-v0.5.0`) ou do repositório por uma tag (mutável). Por isso **o pino vale para a versão**: cada release `cli-v<versão>` lista nas notas os SHA-256
dos dois verificadores, os mesmos desta tabela, que é **append-only** (uma linha por versão, nunca removida; a linha
de uma versão a publicar acompanha os arquivos até a publicação; a de uma publicada nunca muda). Quem verifica confere o pino da versão que vai instalar antes de rodar os scripts, e o CI confere que a
linha da versão do código da CLI (`BUILD` do `Main.kt`, que pode ser uma versão a publicar) é a dos arquivos do
repositório, e que os guias trazem a linha da release publicada.

| Versão | `tools/devsecops/verify_cli.py` | `tools/shield/verify_release.py` |
|---|---|---|
| 0.3.0 | `56e0f2f73fdefe644e79c6e6b847ad064dc9e960d9c8199428c68f2084b893c4` | `12e20abc162831c1dfca9f160fd95becc7ed5bb8ef98b5bcbba6d796cf0234aa` |
| 0.3.1 | `a5a8df9e6d39710267abbfdac6223eada67d551255c8cf7bb4dbb4f245bedae5` | `12e20abc162831c1dfca9f160fd95becc7ed5bb8ef98b5bcbba6d796cf0234aa` |
| 0.4.0 | `a5a8df9e6d39710267abbfdac6223eada67d551255c8cf7bb4dbb4f245bedae5` | `12e20abc162831c1dfca9f160fd95becc7ed5bb8ef98b5bcbba6d796cf0234aa` |
| 0.5.0 | `a5a8df9e6d39710267abbfdac6223eada67d551255c8cf7bb4dbb4f245bedae5` | `106682c3f9a1e0195d1fb12ae6c6e60a7452008eed34bdddf1b496e100b74b0c` |
| 0.6.0 | `a5a8df9e6d39710267abbfdac6223eada67d551255c8cf7bb4dbb4f245bedae5` | `66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2` |
| 0.6.1 | `443b68e437f42400a43e0881797ee7dff1b7e56f2351eb62e51720086f4c237b` | `66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2` |
| 0.6.2 | `443b68e437f42400a43e0881797ee7dff1b7e56f2351eb62e51720086f4c237b` | `66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2` |
| 0.6.3 | `443b68e437f42400a43e0881797ee7dff1b7e56f2351eb62e51720086f4c237b` | `66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2` |
| 0.6.4 | `443b68e437f42400a43e0881797ee7dff1b7e56f2351eb62e51720086f4c237b` | `66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2` |
| 0.6.5 | `443b68e437f42400a43e0881797ee7dff1b7e56f2351eb62e51720086f4c237b` | `66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2` |
| 0.6.6 | `443b68e437f42400a43e0881797ee7dff1b7e56f2351eb62e51720086f4c237b` | `66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2` |
| 0.6.7 | `443b68e437f42400a43e0881797ee7dff1b7e56f2351eb62e51720086f4c237b` | `66192c65c6eb256be60a84f1c4ce3bd6ade97a4ffef6986a036c762fd91263b2` |
| 0.6.8 | `56235ca841b4581da57bca1f05a86f8bde119b09d6cc298d2532382f0dcf0dda` | `63ff448f2412d751365b0b26323efa8c5ae54c6de25df76c0f2eba8d4ddc4b7a` |
| 0.6.9 | `56235ca841b4581da57bca1f05a86f8bde119b09d6cc298d2532382f0dcf0dda` | `63ff448f2412d751365b0b26323efa8c5ae54c6de25df76c0f2eba8d4ddc4b7a` |

**Linha 0.6.1 (publicada em 8/11/2026, run 42526346854, commit `c4cfa8d6`):** o `verify_cli.py` (`443b68e4…`) lê a classe do runner assinada (item 36: `runner-shape`, `--require-runner`, `--expect-runner-environment`, aviso `cli-notice: runner-not-asserted` no stderr); o `verify_release.py` é o da 0.6.0 (`66192c65…`) e os controles são os da 0.6.0. O zip publicado tem SHA-256 `4ec358940ac289bf45a82ff6e01581468391f131c8ece3bc72e77b8863dd0113` (digest do ativo no release `cli-v0.6.1` do GitHub). A linha 0.6.0 acima não muda (bytes publicados). A linha 0.6.1 é fixa desde a publicação.

**Linha 0.6.2 (publicada em 17/11/2026, run 44138346049, commit `2c9bb54e7`; `invocationId` do statement 44138346049, classe do runner assinada no statement):** `verify_cli.py` (`443b68e4…`) e `verify_release.py` (`66192c65…`) são os da 0.6.1 e os controles de `Controls.all` são os mesmos seis. O zip publicado tem SHA-256 `4e38c94fef3135da8a03dcee7df57b4350b4e754315a854ebca293335e7e71a8` (linha do `SHA256SUMS` do bucket e digest do ativo no release `cli-v0.6.2` do GitHub; o DEX do runtime do statement é `836bae92…`, o da 0.6.1). A linha 0.6.1 acima não muda (bytes publicados). **O que a 0.6.2 faz com APK:** a execução real aceita **APK** de entrada (G-03b3) com `runtime-injection` e `ui-shield`; saída `<entrada>.protected.apk` assinada com apksig (`--sign keystore`) ou sem assinatura (`--sign none`); `--sign openbao` com APK sai 2; `asset-encryption` e `network-pinning` em APK respondem `control-failed` (6). O relatório de proteção (gerador e esquema) só cobre AAB. Prova em aparelho do APK protegido: **não feita**. Esta linha foi escrita depois da publicação: até 20/11/2026 o contrato e os guias a davam como "preparada"; a publicação em si não foi verificada por terceiro neste registro (Q13 do dossiê de 19/11). O `asset-encryption` em APK **não** está na 0.6.2: vai na `cli-v0.6.3` (ver a linha 0.6.3 abaixo). O S3 não sobrescreve, e uma segunda execução do `cli-release.yml` com `version=0.6.2` (18/11, run 44373608568) foi recusada por isso.

**Linha 0.6.3 (publicada e verificada em 21/11/2026, run 44894548679, commit `5c87e92e6`; preparada em 20/11/2026):** `verify_cli.py` (`443b68e4…`) e `verify_release.py` (`66192c65…`) são os da 0.6.2 e os controles de `Controls.all` são os mesmos seis. O `BUILD` do `Main.kt` é 0.6.3. O zip publicado tem SHA-256 `e4d4d960cea73cafb9122060d2c5ac73541ffaea3976073cb7f6cb36a55613e0` (conferido igual no bucket e no espelho do GitHub pelo modo `verificar` de `ops/release/dono-publicar-cli.sh`, com o cosign v3.1.3 de darwin e o pino do binário informado por `COSIGN_SHA256`). **Mudança de comportamento:** a execução real com **APK** de entrada passa a aplicar também o `asset-encryption` (formato selado v1, entradas na raiz do APK, originais removidos, sem `assets.pb`); `network-pinning` em APK segue `control-failed`. O relatório de proteção continua só com AAB. Prova em aparelho: roteiro em `docs/devsecops/PROVA_APK_APARELHO.md`, **não executada**; a publicação saiu mesmo assim porque a conferência do script casou a linha-modelo `Resultado: aprovada (CLI 0.6.3)` do bloco de código do roteiro, não um resultado registrado (falha da conferência, registrada em `docs/devsecops/RELEASE_CLI_0_6_3.md`). Publicação: `docs/devsecops/PUBLICAR_CLI_0_6_3.md` e `ops/release/dono-publicar-cli.sh`. A linha 0.6.2 acima não muda.

**Linha 0.6.4 (publicada em 01/12/2026, run 46758889006, commit `aa63b01d9`; preparada em 23/11/2026):** `verify_cli.py` (`443b68e4…`) e `verify_release.py` (`66192c65…`) são os da 0.6.3. O `BUILD` do `Main.kt` era 0.6.4 e `Controls.all` lista sete controles: o `device-signals` saiu do laboratório (decidido em 23/11/2026). O DEX do runtime é o da 0.6.3 (`630568915c8f…`). O zip publicado tem SHA-256 `d8ea54e625970bb10d74c7645327cb0e2c2f7a31825d4b397dd518d87d4d008d` (o mesmo da linha 0.6.4 do gerador do relatório, 1.0.21). Também desta versão: os comandos `declare`, `sbom` e `profile fetch` e a credencial OIDC do GitHub (plano 37), que a Action `actions/shield` exige. A linha 0.6.4 é fixa desde a publicação.

**Linha 0.6.5 (publicada em 09/12/2026, run 48421422303, commit `e9225acb8`; preparada em 08/12/2026):** `verify_cli.py` (`443b68e4…`) e `verify_release.py` (`66192c65…`) são os da 0.6.4 e os controles de `Controls.all` são os mesmos sete. O `BUILD` do `Main.kt` é 0.6.5. O zip publicado tem SHA-256 `962b288e15e0f24fb2789383e0690ca4d14910fefd67e415cc2e995697224d43` (digest do ativo `sentomaru-protect-0.6.5.zip` no release `cli-v0.6.5` do GitHub, o mesmo nome do `SHA256SUMS` do bucket `cli/v0.6.5/`). Os releases `cli-v0.6.5` de `e-bees-dev/sentomaru-sdk` (main `c9555ac15`) e `e-bees-dev/sentomaru-shield` (main `566736d70`, run 48422138532 do `release.yml`, atestações conferidas) levam os mesmos quatro ativos. **Novidades:** `ci login` com o código de pareamento (`--pair` / `SENTOMARU_CI_PAIR`; a Action ganha a entrada `pair:`, ExampleBackend#1748) e as mudanças do runtime do `ui-shield` posteriores à 0.6.4 (`1968bb806`, `e8d380b2e`), por isso o DEX do runtime não é o da 0.6.4 (o statement da release o nomeia). **Prova em aparelho do APK:** dispensada pelo dono para a 0.6.5 (08/12/2026, `docs/devsecops/PROVA_APK_APARELHO.md`); nada nesta linha diz que a 0.6.5 foi provada em aparelho. A linha 0.6.5 é fixa desde a publicação.

A linha 0.5.0 é a da release `cli-v0.5.0`, **publicada** em 30/10/2026 (escrita na D-08f, 27/10/2026, e fixa desde a publicação). O `verify_cli.py` não mudou; o
`verify_release.py` mudou em 30/10/2026 (gerador do relatório de proteção 1.0.5): copia o cosign uma vez para o
diretório privado (0700), confere o pino na cópia e executa a cópia, então um binário trocado em `--cosign` depois da
conferência não roda (TOCTOU, M-3 da R da D-16b); de novo na 1.0.6 (R da D-16f, M-5): a cópia tem teto de 512 MiB
(`cosign-size`) e uma falha de escrita dela é `cosign-copy`. Os arquivos publicados na `cli-v0.5.0` têm esses pinos.
Ela fica sem marca na tabela porque a tabela é append-only e o workflow de release procura a linha exata; o que diz
qual versão está publicada é o "Estado" no topo deste documento.

Controles que cada versão lista em `controls --json` (append-only, a partir da 0.4.0: a linha de uma versão publicada
nunca muda; a de uma versão **a publicar** acompanha o código até a publicação). O CI confere que a linha da versão do
código é o `Controls.all` e que o perfil de exemplo do guia só usa controles da versão fixada nele.

| Versão | Controles |
|---|---|
| 0.4.0 | `runtime-injection`, `network-signing` |
| 0.5.0 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning` |
| 0.6.0 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield` |
| 0.6.1 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield` |
| 0.6.2 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield` |
| 0.6.3 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield` |
| 0.6.4 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield`, `device-signals` |
| 0.6.5 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield`, `device-signals` |
| 0.6.6 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield`, `device-signals` |
| 0.6.7 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield`, `device-signals` |
| 0.6.8 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield`, `device-signals` |
| 0.6.9 | `runtime-injection`, `network-signing`, `build-obfuscation`, `asset-encryption`, `network-pinning`, `ui-shield`, `device-signals` |

A linha 0.5.0 ganhou `network-pinning` na D-07f (27/10/2026), antes da publicação (a `cli-v0.5.0` saiu em 30/10/2026 com a linha completa); quem
construiu a CLI do repositório entre a D-08f e a D-07f viu a lista sem `network-pinning`.
A D-16-lab-gate (27/10/2026) mudou o comportamento do código da 0.5.0, também antes da publicação, sem mudar as
linhas 0.5.0 das duas tabelas (os verificadores e a lista de controles são os mesmos): a execução real registrada com
`SENTOMARU_LAB=1` passou a sair 2 (`usage`, `lab-gate-registered`); a mudança está registrada no
[contrato da CLI](cli-v1.md#invocação). Quem construiu a CLI do repositório antes dela tem uma 0.5.0 que aceitava o gate
numa corrida registrada.
A linha 0.6.0 é a da release `cli-v0.6.0`, **publicada** em 8/11/2026 (escrita na G-10c, 5/11/2026, antes da publicação, e fixa desde então): o `verify_cli.py` é byte a byte o da 0.5.0 e o `verify_release.py` só trocou os exemplos do cabeçalho por valores neutros (6/11/2026, antes da publicação; nenhuma linha de código mudou), por isso o pino dele é novo; a lista de controles ganha `ui-shield`, que sai do gate de laboratório.
A linha 0.5.0 ganhou `asset-encryption` na D-14e (30/10/2026), também antes da publicação, na ordem das etapas
(`harden/20`, entre `build-obfuscation` e `network-pinning`); quem construiu a CLI do repositório antes dela viu a
lista sem `asset-encryption`, e o controle só existia com `SENTOMARU_LAB=1`.

A chave pública é salva pelo cliente com o nome neutro `release-key.pub` (o arquivo no repositório é
`contracts/devsecops/keys/shield-cli-release-hml-g1.pub`); o pino dela vem de outro canal.

| Chave | Ambiente | Criada | SHA-256 do PEM (pino) |
|---|---|---|---|
| `shield-cli-release-hml-g1` | HML | 16/10/2026 | `ec993b125a12b1779ee6c6e38d96fb0a96e5bbd70177d06cd7067b8f1c3c91a3` |

## Rotação da chave de release

Uma chave nova (`-g2`, ou a futura chave de produção) entra por PR com o PEM novo e o seu pino neste contrato; a
antiga continua publicada para verificar releases antigos. O cliente recebe o **novo pino** pelo canal do contrato,
troca `SENTOMARU_RELEASE_KEY_SHA256` (e a chave salva como `release-key.pub`), e releases novos só verificam com o pino
novo. O verificador confere **uma** chave e **um** pino por execução: um release da chave nova não passa com o pino antigo, e o novo pino é entregue **antes** do primeiro release da chave nova, com a versão a partir da qual vale; o cliente guarda um par por geração enquanto usar releases de gerações diferentes. Uma chave retirada por comprometimento é removida e anunciada: o pino dela sai de todos os jobs. Um pino que
chegue junto com os arquivos do release nunca é aceito.

## Action (G-01)

`actions/protect/action.yml`, composite, sem lógica própria: verifica a distribuição com `verify_cli.py`, roda
`sentomaru protect` com as entradas (`input`, `profile`, `out`, `dry-run` padrão `"true"`, `sign`, `extra-args`),
guarda `<out>/report.json` como artefato (sempre) e falha com o código de saída da CLI; publica `exit-code` e `code` (primeiro erro do relatório) também quando a CLI recusa, e com `fail: "false"` só publica sem falhar o passo. Uma
distribuição que não verifica falha **antes** de a CLI rodar. Fixe a Action por SHA de commit (`uses:
e-bees-dev/sentomaru-sdk/actions/protect@<sha>`). A execução real (`dry-run: "false"`: AAB com `sign: openbao`, G-03e2,
`keystore` ou `none`) exige `SENTOMARU_BUILDER_TOKEN` e `SENTOMARU_API` no ambiente do job; a entrada APK (G-03b3) está na `cli-v0.6.2` publicada (`runtime-injection` e `ui-shield`); o `asset-encryption` em APK entra na `cli-v0.6.3` (publicada em 21/11/2026).

### Download dentro da Action (G-05)

`distribution` é opcional. Informada, a Action verifica esse diretório como sempre (o chamador baixou). **Vazia**, o primeiro
passo roda `tools/devsecops/download_cli.py` e baixa `sentomaru-protect-<version>.zip`, `SHA256SUMS`, `statement.json` e
`signature.sigstore.json` do release `cli-v<version>` de `release-repository` (padrão `e-bees-dev/sentomaru-sdk`) pela API REST do
GitHub (`release-api-url`, padrão `https://api.github.com`: https, ou loopback nos testes), para um diretório novo em
`$RUNNER_TEMP`, e o `verify_cli.py` roda sem alteração sobre ele.

- **Token:** entrada `token`, com leitura dos releases de `release-repository`; vai por variável de ambiente (nunca na linha de
  comando, nunca impresso) e só ao host da API, nunca ao destino do redirecionamento (a URL assinada do arquivo). O
  repositório de distribuição é público e o `GITHUB_TOKEN` padrão do workflow do cliente basta (o script exige um token, mesmo para release público).
  Sem o token, o caminho continua sendo o bucket S3 público com `distribution` (CLI_PIPELINE §1a).
- **Sem confiança nova:** o baixado é não confiável até o `verify_cli.py` passar. O pino da chave (`key`, `key-sha256`) vem por
  outro canal; a Action não busca chave no release. `expect-*` e os pinos do cosign não mudam.
- **Limites do download:** versão `^[0-9]+\.[0-9]+\.[0-9]+$` (mais estrita que a do verificador, que aceita `-prerelease`),
  repositório `dono/nome`, nomes dos arquivos fixos pela versão (outros nomes do release são ignorados), até 128 MiB por
  arquivo, corpo truncado recusado, destino preexistente recusado.
- **Erro:** `cli-download-failed:<motivo>` (`version`, `repository`, `url`, `token`, `dest-exists`, `http-<status>`, `network`,
  `release-malformed`, `missing-<zip|sha256sums|statement|signature>`, `redirect`, `too-large`, `truncated`, `io`), publicado na saída
  `verify-error` como qualquer recusa de verificação, antes de a CLI rodar.
- **Provado:** testes do script contra um servidor local e a Action no job `devsecops-cli-dist` contra stand-ins loopback.
  **Não provado:** o release real do GitHub (token real, URL assinada).


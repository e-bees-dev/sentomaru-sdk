# Exemplo mínimo: app Flutter que assina as requisições

`detran_go_signed_request.dart` é um arquivo só, para copiar para o app. Faz três coisas:

1. `SignedApi.start(...)`: configura o SDK (`SentomaruConfig` do seu escopo) e garante a inscrição (`ensureEnrolled`:
   reaproveita, rotaciona depois de uma atualização do app, reinscreve só quando precisa).
2. `SignedApi(client, dio, baseUrl)`: instala o interceptor (`dio.addSentomaru(client)`). Toda requisição para um host da
   lista `allowedHosts` sai assinada (RFC 9421); para outro host com operação declarada, o SDK recusa (`hostNotAllowed`)
   sem enviar.
3. `api.post(path, corpo, operation: ...)`: `POST` JSON assinado. O corpo vai como bytes, exatamente o que foi assinado.

**O que trocar ao copiar**

- `SentomaruConfig`: `organization`, `app`, `environment`, `enrollmentUrl`, `allowedHosts` do seu escopo (nunca `prod` em teste).
- `fetchChallenge`: a chamada ao **seu** backend que devolve um desafio novo (`EnrollmentChallenge`: `id`, `token`,
  `expiresAt`, `attestationChallenge` em bytes). O backend deriva sujeito e tenant da sessão autenticada; o app não decide.
- O nome da operação (`consultar`, `concluir_pedido`...) tem de existir na política do escopo.

**Android:** `minSdk 28`; permissão `INTERNET` no manifesto de **release** (o Flutter só a põe em debug e profile).
**iOS:** 15.0 ou mais; capability App Attest no App ID e `com.apple.developer.devicecheck.appattest-environment` no
`Runner.entitlements`; simulador não tem App Attest (`SentomaruErrorCode.unsupported`).

**Falha:** `textForUser(erro, locale: 'pt-BR')` devolve o texto padrão só quando a operação ficou bloqueada; senão `null` e o
app decide. Nunca mostre o código ou a mensagem ao usuário.

Teste: `sample/test/lab_test.dart`, grupo "exemplo copiavel" (servidor falso, sem rede).

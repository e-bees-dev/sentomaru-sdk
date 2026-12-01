# Changelog

## 1.0.0-rc.1

- `SentomaruError.attestationReason` (getter novo, compatível): o motivo do 422 `hardware-not-proven` lido de ` attestation-reason=<token>` da mensagem de `ServerRejected:*`; nulo em servidor/bridge antigo e para outros códigos. `serverCode` e `userMessage` não mudam.

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

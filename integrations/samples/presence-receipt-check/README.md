# presence-receipt-check

Conferidor offline do recibo de presença v2 (`sentomaru-web-presence-receipt/2`), Plano 46 (#602, #631). Lê os recibos que a loja
exporta e confere cada um contra a chave pública do Trust fixada no catálogo `contracts/trust/receipt-keys/index.json`, **sem
chamar o servidor**. Usa o verificador de `integrations/aspnetcore` (`SentomaruWebPresenceReceipt.VerifyReceipt`, #636).

```bash
dotnet run --project integrations/samples/presence-receipt-check -- \
  --keys contracts/trust/receipt-keys --key trust-receipt-hml-g1 \
  --scope <org>/<app>/hml --not-before <unix> recibos.json
```

- O catálogo é conferido antes: cada `.pub` precisa bater com o `pemSha256` do índice, senão a execução para (código 2).
- Entrada aceita: lista de recibos, `{ "receipts": [...] }`, a avaliação com `presence.receipt`, `{ "receipt": {...} }` ou o recibo solto.
- Saída: uma linha `ok`/`fail <motivo>` por recibo e `summary n/m ok`. Código 0 só com ao menos um recibo e todos válidos.
- Motivos: `not-a-receipt`, `receipt-format`, `key-unknown`, `key-not-allowed`, `signature`, `scope-mismatch`,
  `operation-mismatch`, `too-old`.
- O que **não** prova: que o recibo corresponde à operação do comerciante (isso é `ReceiptMatches` com o digest do payload, do lado
  da loja), nem que a chave privada está protegida. Prova só que o Trust assinou exatamente aqueles doze campos.

Testes: no repositório do Sentomaru (`PresenceReceiptCheckTests`), sobre os vetores `contracts/web/web-presence-receipt-vectors-v1.json`.

# Laboratório do canal web (não publicado)

`sentomaru-web-signals.mjs` é o coletor da página do W-20 (`docs/web/W20_BOT_COLLECTOR_DESIGN.md`), **só para laboratório e em modo sombra**. Não faz parte do pacote `@ebees/sentomaru-web` (`files` e `exports` não o citam), não tem entrada em `SRI.json` e **não deve rodar em tráfego de visitante real** até a banca W-22 medir o falso positivo (decisão de 12/11/2026 sobre D-PR1/D-PR2: legítimo interesse, retenção igual à da avaliação do Fraud). Está desligado a menos que o chamador passe `enabled: true`; sem isso não lê nada.

```bash
node --test sentomaru-web-signals.test.mjs
```

O objeto devolvido (`sentomaru-web-signals/1`) só tem booleanos ou `null` e é lido do lado do servidor por `WebBotSignalsInput`. Os vetores compartilhados estão em `contracts/web/web-bot-signals-vectors-v1.json`. Os valores são declaração do código da página: quem controla o cliente os muda, e um valor ausente não prova nada. **Coletor `0.2.0` (02/12/2026, plano 42 Q1):** o S4 ganhou o par de Linux desktop; no `0.1.0` o Firefox e todo Linux desktop davam S4 `null` sempre e o estado nunca era `NOT_DETECTED`. **Coletor `0.3.0` (17/12/2026, achado da W-22 no lan199):** a condição «janela externa 0x0» do S2 só vale com a janela interna também 0x0 (um Chrome real com a janela fora da tela sob `xvfb` informa externa 0x0 com viewport normal); o coletor passa a ler `innerWidth` e `innerHeight`. Detalhes e o que ficou sem medir: `docs/web/W22_BENCH_REPORT.md`. As listas de nomes e de pares lidas por S2, S3 e S4 são uma escolha inicial **não medida**; a bancada W-22 decide o que fica.

`sentomaru-gateway-signals.mjs` é o leitor de laboratório de S5, S6 e S7 (plano 42, lote R3; contrato em `docs/web/W20_BOT_COLLECTOR_DESIGN.md` §5), para o gateway do consumidor. Função pura, desligada salvo `enabled: true`, devolve só `s5` e `s6` booleanos ou `null` e `s7` como faixa `baixo`, `medio`, `alto` ou `null`; nenhum valor de entrada sai dele. Regras e limiares iniciais; **primeira medida em 22/12/2026** (`docs/web/W22_BANCA_GATEWAY_S5_S7.md`, sem mudança de limiar); S6 fica `null` até existir tabela JA4 aprovada.

```bash
node --test sentomaru-gateway-signals.test.mjs
```

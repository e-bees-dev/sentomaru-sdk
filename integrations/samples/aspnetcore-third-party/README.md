# Sample: backend de terceiro com o adaptador ASP.NET Core

**Só para laboratório. Não é código de produção e não deve ser copiado como está.**

Mostra, em poucas linhas, como um backend usa `Sentomaru.AspNetCore`: rotas de inscrição
(`EnrollmentController`), uma ação protegida (`[SentomaruIntegrity("concluir_pedido")]` em
`OrdersController`), o resolvedor de quem chama (`CallerContextResolver`) e um step-up falso (`StepUpHandler`).
Os trechos marcados com `guide:begin` são os que o [INTEGRATION_GUIDE](../../../docs/api/INTEGRATION_GUIDE.md) cita e que
`verification/check_api_docs.py` confere.

## O que o sample **não** tem

- **Autenticação.** Nenhum esquema é registrado. Sem um, as rotas protegidas não identificam ninguém. Para rodar em
  laboratório, acrescente um esquema de demonstração (por exemplo, ler `X-Demo-User` e montar as claims `sub` e
  tenant). Isso não é login.
- **TLS.** `Program` sobe em HTTP. Um app Android só fala HTTPS; em laboratório use um certificado autoassinado e fixe-o
  no app de teste.
- **Persistência.** `OrderStore` é memória.
- **Autorização por tenant**, limites de taxa, logs de auditoria e o resto do que um serviço real tem.

## O que um backend real precisa acrescentar

1. O **seu** esquema de autenticação. `ISentomaruContextResolver` tira sujeito e tenant dele, nunca do corpo do app.
2. TLS com certificado de autoridade confiável.
3. A credencial de workload (`Sentomaru__WorkloadToken`) vinda do cofre de segredos do deploy, nunca de arquivo
   versionado (`sentomaru.example.json` é só o formato).
4. Persistência e autorização por tenant nas suas rotas.

Guia: [GUIA_TERCEIRO §3](../../../docs/devsecops/GUIA_TERCEIRO.md#3-backend-adaptador-e-rotas-de-inscrição).

using Microsoft.AspNetCore.Mvc;
using Sentomaru.AspNetCore;
using ThirdPartyApi;

namespace RaspLabHost;

/// <summary>
/// Lab only: the purchase of high value (R$ 500,00 or more in the Loja Aurora app) is its own operation, `concluir_pedido_alto_valor`,
/// so the policy can require a human-presence signature (transaction key, biometrics; `transaction-keys-v1` §5) for it alone. Same
/// guard as the ordinary purchase: the verdict decides, and the adapter forwards `x-sentomaru-tx-signature` with the evaluation.
/// </summary>
[ApiController]
[Route("pedidos")]
public sealed class LabHighValueOrdersController(OrderStore store) : ControllerBase
{
    [HttpPost("{id}/concluir-alto-valor")]
    [SentomaruIntegrity("concluir_pedido_alto_valor")]
    public IActionResult Complete(string id)
    {
        store.Complete(id);
        return Ok(new { id, status = "concluido" });
    }
}

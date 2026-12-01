"""Ponto de entrada: valida a configuração (lança SentomaruConfigError) e monta o cliente, a decisão e o repasse."""
import threading

from .client import create_client
from .config import normalize_config
from .pipeline import Context, Notices, decide
from .relay import Relay


class Sentomaru:
    """Adaptador montado. `client` pode ser injetado em testes. Os adaptadores de framework (wsgi.py, asgi.py) usam `decide` e `relay`."""

    def __init__(self, config, client):
        self.config = config
        self.client = client
        self.relay = Relay(config, client) if client is not None else None
        self._notices = Notices()

    def decide(self, request, route, principal=None):
        """A decisão para uma requisição neutra (`extract.Request`) numa rota (`pipeline.Route`). Síncrona; bloqueia na chamada HTTP."""
        return decide(Context(self.config, self.client, self._notices, request, principal), route)

    def release_in_background(self, decision):
        """Admitido pela primeira vez e a resposta terminou em 5xx: libera o id de operação (melhor esforço, 5 s, em outra thread), para o
        retry do app não receber 409. O chamador só invoca quando o status final foi >= 500."""
        evaluation = decision.evaluation
        if (decision.reason != "verified" or not evaluation or decision.first_admission is not True or not decision.operation_id
                or self.client is None):
            return None

        def work():
            log = self.config.logger
            try:
                released = self.client.release_operation(evaluation.get("installationId"), decision.operation_id, timeout_ms=5000)
                if not released.ok:
                    log.warn(f"Sentomaru: não liberou o id de operação ({released.code}).")
            except Exception as error:  # noqa: BLE001
                log.warn(f"Sentomaru: a liberação do id de operação falhou: {type(error).__name__}.")

        thread = threading.Thread(target=work, name="sentomaru-release", daemon=True)
        thread.start()
        return thread


def create_sentomaru(client=None, **options):
    config = normalize_config(**options)
    if client is None and config.enabled:
        client = create_client(config)
    return Sentomaru(config, client)

"""Erros do adaptador. Nenhum carrega texto livre do servidor, do corpo ou de credencial."""


class SentomaruConfigError(Exception):
    """Configuração inválida: o cliente não é construído (equivalente ao ValidateOnStart do adaptador .NET)."""

    def __init__(self, errors):
        self.errors = tuple(errors)
        super().__init__("Sentomaru: configuração inválida:\n- " + "\n- ".join(self.errors))


class BodyTooLargeError(Exception):
    """O corpo recebido passa de 64 KiB: não é encaminhado ao Sentomaru (413 body-limit)."""

    def __init__(self):
        super().__init__("body-limit")


class ForwardFormatError(Exception):
    """Não há @target-uri válido para a requisição (400 forward-format). O Sentomaru não é chamado."""

    def __init__(self, reason):
        super().__init__(f"forward-format: {reason}")


class MissingRawBodyError(Exception):
    """O adaptador do framework não entregou os bytes crus do corpo (erro de integração, nunca da requisição)."""

    def __init__(self):
        super().__init__("raw request body was not captured")

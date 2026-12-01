/** Erro de configuração: o cliente não é construído (equivalente ao ValidateOnStart do adaptador .NET). */
export class SentomaruConfigError extends Error {
  constructor(errors) {
    super(`Sentomaru: configuração inválida:\n- ${errors.join('\n- ')}`);
    this.name = 'SentomaruConfigError';
    this.errors = Object.freeze([...errors]);
  }
}

/** O corpo recebido passa de 64 KiB: não é encaminhado ao Sentomaru (413 body-limit). */
export class BodyTooLargeError extends Error {
  constructor() {
    super('body-limit');
    this.name = 'BodyTooLargeError';
  }
}

/** Não há @target-uri válido para a requisição (400 forward-format). Sentomaru não é chamado. */
export class ForwardFormatError extends Error {
  constructor(reason) {
    super(`forward-format: ${reason}`);
    this.name = 'ForwardFormatError';
  }
}

/** O adaptador do framework não entregou os bytes crus do corpo (erro de integração, nunca da requisição). */
export class MissingRawBodyError extends Error {
  constructor() {
    super('raw request body was not captured');
    this.name = 'MissingRawBodyError';
  }
}

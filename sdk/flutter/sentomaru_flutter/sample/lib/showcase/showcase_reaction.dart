// Reação do app às respostas do Sentomaru: cada tipo de resposta vira uma explicação na tela (o que o servidor disse,
// o que o app faz, se a pessoa pode tentar de novo). A classificação usa o status HTTP e o código fechado da resposta;
// o que o app NÃO sabe, ele não inventa (código desconhecido cai na classe do status).
import 'package:flutter/material.dart';

enum ReactionKind {
  allowed,
  challenge,
  proofRequired,
  denied,
  replay,
  rateLimited,
  unavailable,
  hostBlocked,
  suspended,
  localDone,
  biometric,
  unknown,
}

class Reaction {
  final ReactionKind kind;
  final String title;

  /// O que o servidor (ou o SDK) respondeu, em palavras simples.
  final String said;

  /// O que o app faz na tela diante disso.
  final String appDoes;

  /// A pessoa pode repetir a ação agora?
  final bool canRetry;
  final IconData icon;
  final Color color;
  const Reaction({
    required this.kind,
    required this.title,
    required this.said,
    required this.appDoes,
    required this.canRetry,
    required this.icon,
    required this.color,
  });
}

const _green = Color(0xFF2E7D32);
const _amber = Color(0xFFFFB300);
const _red = Color(0xFFE53935);
const _grey = Color(0xFF90A4AE);

/// `status` null = o SDK recusou antes de enviar; `code` é o código fechado da resposta ('-' quando não há).
Reaction classifyResponse(int? status, String code) {
  final c = code.toLowerCase().replaceAll(RegExp(r'[^a-z]'), '');
  const biometricCodes = [
    'cancelled',
    'lockedout',
    'nouserauthentication',
    'keyinvalidated',
    'notenrolled',
    'txkeynotenrolled',
    'txsignatureinvalid',
    'txnoncereplay',
    'txsignaturestale',
    'txunavailable',
    'txsigningfailed',
    'txunsupported',
  ];
  if (biometricCodes.any(c.contains)) {
    return Reaction(
      kind: ReactionKind.biometric,
      title: 'Biometria não concluída',
      said: c.contains('cancelled')
          ? 'A pessoa fechou o pedido de biometria. Nada foi gasto.'
          : c.contains('lockedout')
          ? 'O sensor está bloqueado por tentativas erradas.'
          : c.contains('notenrolled')
          ? 'Não há chave biométrica cadastrada para esta instalação.'
          : c.contains('keyinvalidated')
          ? 'Uma biometria nova foi cadastrada no aparelho e invalidou a chave.'
          : c.contains('txunavailable') || c.contains('txunsupported')
          ? 'Este aparelho não consegue pedir a biometria agora (sem biometria cadastrada ou sem chave de hardware).'
          : c.contains('txsigningfailed')
          ? 'O aparelho não conseguiu assinar a compra com a chave biométrica.'
          : 'A assinatura da transação não foi aceita ($code).',
      appDoes: c.contains('cancelled')
          ? 'Mantém o carrinho e deixa a pessoa tentar de novo.'
          : 'Leva a pessoa a cadastrar a chave de novo em Configurações e só então repetir a compra.',
      canRetry: true,
      icon: Icons.fingerprint,
      color: _amber,
    );
  }
  if (status == null && ['rotated', 'reenrolled', 'completed', 'notnow'].contains(c)) {
    return Reaction(
      kind: ReactionKind.localDone,
      title: c == 'notnow' ? 'Reatestação adiada' : 'Operação do SDK concluída',
      said: c == 'notnow'
          ? 'O SDK decidiu não reatestar agora (intervalo mínimo ainda não passou).'
          : 'A operação rodou no aparelho e o servidor aceitou ($code). Não houve decisão sobre uma compra.',
      appDoes: c == 'notnow'
          ? 'Segue a compra e tenta a reatestação mais tarde.'
          : 'Segue o fluxo normal: as próximas compras já usam a chave ou a instalação nova.',
      canRetry: false,
      icon: Icons.verified_outlined,
      color: _green,
    );
  }
  if (status == null) {
    return c.contains('hostnotallowed')
        ? const Reaction(
            kind: ReactionKind.hostBlocked,
            title: 'Host fora da lista',
            said:
                'O SDK recusou assinar: o destino não está na lista de hosts permitidos. Nada saiu do aparelho.',
            appDoes:
                'Mostra um erro de configuração. Não é decisão do servidor e não adianta tentar de novo.',
            canRetry: false,
            icon: Icons.block,
            color: _grey,
          )
        : const Reaction(
            kind: ReactionKind.unavailable,
            title: 'Sem resposta',
            said: 'O pedido não chegou ao servidor ou não houve resposta.',
            appDoes:
                'Avisa que não foi possível concluir agora e oferece tentar de novo. O app decide se libera ou bloqueia sem resposta; este lab bloqueia.',
            canRetry: true,
            icon: Icons.cloud_off_outlined,
            color: _grey,
          );
  }
  if (status >= 200 && status < 300) {
    return const Reaction(
      kind: ReactionKind.allowed,
      title: 'Aprovado',
      said: 'O servidor liberou a operação (allow).',
      appDoes: 'Conclui a compra e mostra o número do pedido.',
      canRetry: false,
      icon: Icons.check_circle_outline,
      color: _green,
    );
  }
  if (status == 403 && c.contains('tokenhardwaremismatch')) {
    return const Reaction(
      kind: ReactionKind.denied,
      title: 'Sessão não confere com o aparelho',
      said:
          'O servidor recusou (token-hardware-mismatch): a sessão de login apresentada não é a que foi vinculada a este aparelho. Fica registrado um evento de risco.',
      appDoes:
          'Não conclui, não oferece tentar de novo e pede um novo login. Nenhum pedido é criado.',
      canRetry: false,
      icon: Icons.gpp_bad_outlined,
      color: _red,
    );
  }
  if (status == 403 && c.contains('installationsuspended')) {
    return const Reaction(
      kind: ReactionKind.suspended,
      title: 'Instalação suspensa',
      said:
          'O servidor suspendeu esta instalação (installation-suspended): toda prova dela é recusada até a suspensão acabar.',
      appDoes:
          'Mantém o carrinho, não tenta de novo agora e mostra "Não foi possível concluir neste aparelho". Volta a tentar quando o suporte liberar.',
      canRetry: false,
      icon: Icons.pause_circle_outline,
      color: _red,
    );
  }
  if (status == 401 && (c.contains('installationunknown') || c.contains('sessionunknown'))) {
    return const Reaction(
      kind: ReactionKind.suspended,
      title: 'Instalação revogada ou desconhecida',
      said:
          'O servidor não reconhece mais esta instalação (installation-unknown): foi revogada ou apagada.',
      appDoes:
          'Zera a instalação local e cadastra o aparelho de novo na próxima compra.',
      canRetry: true,
      icon: Icons.phonelink_erase_outlined,
      color: _amber,
    );
  }
  if (status == 401 && c.contains('proofrequired')) {
    return const Reaction(
      kind: ReactionKind.proofRequired,
      title: 'Prova de integridade ausente',
      said:
          'A requisição chegou sem a assinatura do Sentomaru (proof-required). Acontece quando o app não assina ou o proxy a perde.',
      appDoes:
          'Trata como falha do app, não da pessoa: não pede senha. Assina de novo e reenvia.',
      canRetry: true,
      icon: Icons.verified_user_outlined,
      color: _amber,
    );
  }
  if (status == 401 && c.contains('challenge')) {
    return const Reaction(
      kind: ReactionKind.challenge,
      title: 'Confirmação extra pedida',
      said:
          'O servidor respondeu challenge-required: precisa de mais uma prova antes de liberar (login recente, reatestação ou outra). O motivo vem no corpo da resposta.',
      appDoes:
          'Mantém o carrinho, mostra a faixa "Precisamos confirmar que é você" e leva a pessoa a se autenticar de novo; depois tenta outra vez.',
      canRetry: true,
      icon: Icons.shield_outlined,
      color: _amber,
    );
  }
  if (status == 401) {
    return const Reaction(
      kind: ReactionKind.denied,
      title: 'Assinatura recusada',
      said:
          'O servidor não aceitou a assinatura (corpo alterado depois de assinar, assinatura inválida ou vencida).',
      appDoes:
          'Não conclui. Assina de novo uma vez; se repetir, trata como bloqueio.',
      canRetry: true,
      icon: Icons.gpp_bad_outlined,
      color: _red,
    );
  }
  if (status == 403) {
    return const Reaction(
      kind: ReactionKind.denied,
      title: 'Operação negada',
      said:
          'O servidor negou (deny) por uma regra da política: por exemplo aparelho com root, sem atestação de hardware ou app com assinante trocado. O código diz qual.',
      appDoes:
          'Não conclui e NÃO oferece tentar de novo: repetir dá o mesmo resultado. Mostra mensagem neutra e o caminho de suporte.',
      canRetry: false,
      icon: Icons.gpp_bad_outlined,
      color: _red,
    );
  }
  if (status == 409) {
    return const Reaction(
      kind: ReactionKind.replay,
      title: 'Requisição repetida',
      said:
          'O servidor já viu esta mesma requisição assinada (replay) e a recusou.',
      appDoes:
          'Não reenvia a mesma requisição. Gera uma operação nova (novo id) se a pessoa quiser repetir a compra.',
      canRetry: true,
      icon: Icons.content_copy_outlined,
      color: _amber,
    );
  }
  if (status == 429) {
    return const Reaction(
      kind: ReactionKind.rateLimited,
      title: 'Muitas requisições',
      said: 'O limite de volume foi atingido.',
      appDoes: 'Espera um pouco e deixa a pessoa tentar de novo depois.',
      canRetry: true,
      icon: Icons.speed,
      color: _amber,
    );
  }
  if (status >= 500) {
    return const Reaction(
      kind: ReactionKind.unavailable,
      title: 'Serviço indisponível',
      said: 'O servidor falhou (erro 5xx). Não é decisão sobre a pessoa.',
      appDoes:
          'Avisa que não foi possível concluir agora e oferece tentar de novo.',
      canRetry: true,
      icon: Icons.cloud_off_outlined,
      color: _grey,
    );
  }
  return Reaction(
    kind: ReactionKind.unknown,
    title: 'Resposta não prevista ($status)',
    said: 'O app não tem uma reação desenhada para esta resposta.',
    appDoes: 'Mostra erro genérico e não repete sozinho.',
    canRetry: false,
    icon: Icons.help_outline,
    color: _grey,
  );
}

/// A reação desenhada na tela, com a leitura do que o Sentomaru disse.
class ReactionCard extends StatelessWidget {
  final int? status;
  final String code;
  const ReactionCard({super.key, required this.status, required this.code});

  @override
  Widget build(BuildContext context) {
    final r = classifyResponse(status, code);
    final theme = Theme.of(context);
    return Card(
      key: const Key('reaction_card'),
      margin: const EdgeInsets.only(bottom: 12),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: r.color),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(r.icon, color: r.color),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    'Reação do app: ${r.title}',
                    style: theme.textTheme.titleSmall,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text('O Sentomaru disse: ${r.said}'),
            const SizedBox(height: 4),
            Text('O app faz: ${r.appDoes}'),
            const SizedBox(height: 4),
            Text(
              r.canRetry
                  ? 'Pode tentar de novo: sim'
                  : 'Pode tentar de novo: não',
            ),
          ],
        ),
      ),
    );
  }
}

/// Exemplos de cada tipo de resposta, para o guia (não vêm de um servidor).
const reactionExamples = <(int?, String, String)>[
  (200, '-', 'allow'),
  (401, 'challenge-required', 'challenge'),
  (401, 'proof-required', 'sem prova'),
  (401, 'invalid-signature', 'assinatura recusada'),
  (403, 'denied', 'deny por regra'),
  (403, 'installation-suspended', 'instalação suspensa'),
  (409, 'replay', 'replay'),
  (429, 'rate-limited', 'volume'),
  (503, '-', 'servidor fora'),
  (null, 'hostNotAllowed', 'host fora da lista'),
  (null, 'cancelled', 'biometria cancelada'),
  (403, 'tx-key-not-enrolled', 'chave biométrica ausente'),
];

/// Guia: cada tipo de resposta e a reação do app, interpretada na tela.
class RespostasScreen extends StatelessWidget {
  const RespostasScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Reação a cada resposta')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text(
            'Exemplos de resposta do Sentomaru e como o app reage. Não vêm de um servidor: servem para a pessoa ler a interpretação de cada tipo. As reações reais aparecem no resultado da compra e dos eventos.',
            style: Theme.of(context).textTheme.bodySmall,
          ),
          const SizedBox(height: 12),
          for (final (status, code, label) in reactionExamples) ...[
            Text(
              '${status ?? 'sem envio'} · $code · $label',
              style: Theme.of(context).textTheme.labelLarge,
            ),
            const SizedBox(height: 4),
            ReactionCard(status: status, code: code),
          ],
        ],
      ),
    );
  }
}

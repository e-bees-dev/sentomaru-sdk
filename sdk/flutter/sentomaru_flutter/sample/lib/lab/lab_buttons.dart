import 'lab_engine.dart';

enum LabGroup {
  lifecycle('Ciclo de vida'),
  signals('Sinais do aparelho (root/jailbreak, depurador, emulador, hook)'),
  signed('Requisições assinadas (o servidor decide)');

  final String title;
  const LabGroup(this.title);
}

/// Um botao do laboratorio: o rotulo, o grupo e a chamada que ele faz no [LabEngine]. [composite] marca os botoes que
/// rodam varios passos e escrevem as proprias linhas (roteiro completo, eventos das politicas, fumaca D22).
class LabButton {
  final String id;
  final String label;
  final LabGroup group;
  final bool composite;
  final Future<void> Function(LabEngine engine) call;

  const LabButton(this.id, this.label, this.group, this.call, {this.composite = false});
}

/// Mapeamento botao -> chamada (docs/sdk/lab-eventos-especificacao-2026-11-18.md, secao 5), na ordem da tela.
final List<LabButton> labButtons = [
  LabButton('initialize', 'Inicializar', LabGroup.lifecycle, (e) => e.initialize()),
  LabButton('state', 'Estado / motivo de re-inscrição', LabGroup.lifecycle, (e) => e.state()),
  LabButton('enroll', 'Enroll (desafio)', LabGroup.lifecycle, (e) => e.enroll()),
  LabButton('rotate', 'Rotacionar chave', LabGroup.lifecycle, (e) => e.rotate()),
  LabButton('renew', 'Renovar sessão', LabGroup.lifecycle, (e) => e.renewSession()),
  LabButton('reattestationDue', 'Reatestação devida?', LabGroup.lifecycle, (e) => e.reattestationDue()),
  LabButton('reset', 'Resetar (apaga o estado)', LabGroup.lifecycle, (e) => e.reset()),
  LabButton('runAll', 'Executar roteiro completo', LabGroup.lifecycle, (e) => e.runAll(), composite: true),
  LabButton(
    'runPolicy',
    'Executar TODOS os eventos das políticas',
    LabGroup.lifecycle,
    (e) => e.runPolicyEvents(),
    composite: true,
  ),
  LabButton('smoke', 'Executar fumaça D22', LabGroup.lifecycle, (e) => e.smoke(), composite: true),
  LabButton('collectSignals', 'Coletar sinais', LabGroup.signals, (e) => e.collectSignals()),
  LabButton('snapshotRasp', 'Snapshot com RASP', LabGroup.signals, (e) => e.snapshotRasp()),
  LabButton(
    'snapshotWrongSigner',
    'Snapshot: assinatura do app trocada (simula repack)',
    LabGroup.signals,
    (e) => e.snapshotWrongSigner(),
  ),
  LabButton('signedOk', 'POST assinado válido', LabGroup.signed, (e) => e.signedOk()),
  LabButton('tamper', 'Corpo adulterado após assinar', LabGroup.signed, (e) => e.tamper()),
  LabButton('replay', 'Repetir a mesma requisição (replay)', LabGroup.signed, (e) => e.replay()),
  LabButton('burst', 'Rajada de 20 assinadas', LabGroup.signed, (e) => e.burst()),
  LabButton('wrongHost', 'Assinar para outro host (fora da lista)', LabGroup.signed, (e) => e.wrongHost()),
];

/// Roda o botao como a tela roda: os simples passam por [LabEngine.run] (que registra o erro); os compostos cuidam disso.
Future<void> pressLabButton(LabEngine engine, LabButton button) =>
    button.composite ? button.call(engine) : engine.run(button.label, () => button.call(engine));

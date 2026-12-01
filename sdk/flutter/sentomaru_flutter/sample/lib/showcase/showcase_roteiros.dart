// Roteiros do laboratório: cada um descreve a configuração sob teste, os passos, o que o app mostra e o que deve
// aparecer no Console para o usuário validar. A fonte é assets/showcase/roteiros.json, a mesma que o runner
// verification/run_lab_roteiro.py lê para montar o escopo e rodar o gate do roteiro.
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'showcase_backend.dart';
import 'showcase_reaction.dart';
import 'showcase_settings.dart';

/// Roteiro do build em execução (`--dart-define=SHOWCASE_ROTEIRO=<id>`); vazio quando o app roda solto.
const activeRoteiroId = String.fromEnvironment('SHOWCASE_ROTEIRO');

class ConsoleCheck {
  final String where;
  final String text;
  const ConsoleCheck(this.where, this.text);
}

class Roteiro {
  final String id;
  final String title;
  final String goal;
  final String signedBy;
  final String policy;

  /// Caso real da loja (`acao.tipo` loja) e a idade do login (s) ao iniciar.
  final String? storeCase;
  final int? loginAge;

  /// Lugar declarado ao iniciar o roteiro (id de `declaredPlaces`); 'nenhum' = sem cabeçalho.
  final String place;
  final Object signals;
  final List<String> steps;
  final List<String> appShows;
  final List<ConsoleCheck> consoleShows;
  final String? gateAction;
  final String? gateReason;

  /// Event roteiros (`acao.tipo` evento): the lab event the screen fires and the answer the gate expects.
  final String? eventId;
  final int? gateStatus;
  final String? gateCode;

  const Roteiro({
    required this.id,
    required this.title,
    required this.goal,
    required this.signedBy,
    required this.policy,
    this.storeCase,
    this.loginAge,
    this.place = 'nenhum',
    required this.signals,
    required this.steps,
    required this.appShows,
    required this.consoleShows,
    required this.gateAction,
    required this.gateReason,
    this.eventId,
    this.gateStatus,
    this.gateCode,
  });

  factory Roteiro.fromJson(Map<String, dynamic> json) {
    final scenario = json['cenario'] as Map<String, dynamic>;
    final gate = json['gate'] as Map<String, dynamic>;
    return Roteiro(
      id: json['id'] as String,
      title: json['titulo'] as String,
      goal: json['objetivo'] as String,
      signedBy: scenario['assinante'] as String,
      policy: scenario['politica'] as String,
      storeCase: (json['acao'] as Map<String, dynamic>?)?['caso'] as String?,
      loginAge: scenario['authAgeSeconds'] as int?,
      place: (scenario['lugar'] as String?) ?? 'nenhum',
      signals: scenario['sinais'] is List
          ? List<String>.from(scenario['sinais'] as List)
          : scenario['sinais'] as String,
      steps: List<String>.from(json['passos'] as List),
      appShows: List<String>.from(json['appMostra'] as List),
      consoleShows: [
        for (final c in json['consoleMostra'] as List)
          ConsoleCheck(
            (c as Map<String, dynamic>)['onde'] as String,
            c['texto'] as String,
          ),
      ],
      gateAction: gate['acao'] as String?,
      gateReason: gate['razao'] as String?,
      eventId: (json['acao'] as Map<String, dynamic>?)?['evento'] as String?,
      gateStatus: gate['status'] as int?,
      gateCode: gate['codigo'] as String?,
    );
  }

  /// Ids dos sinais que este roteiro liga.
  /// What the gate expects, in one line (shown to the person).
  String get expectation => eventId == null
      ? 'ação ${gateAction ?? '-'}${gateReason == null ? '' : ' · $gateReason'}'
      : 'resposta ${gateStatus ?? 'sem envio'}${gateCode == null ? '' : ' $gateCode'}';

  Set<String> get enabledSignals => switch (signals) {
    'todos' => {for (final s in allTamperSignals) s.id},
    'nenhum' => <String>{},
    final List<String> list => list.toSet(),
    _ => {for (final s in allTamperSignals) s.id},
  };
}

List<Roteiro> parseRoteiros(String source) {
  final data = jsonDecode(source) as Map<String, dynamic>;
  return [
    for (final r in data['roteiros'] as List)
      Roteiro.fromJson(r as Map<String, dynamic>),
  ];
}

Future<List<Roteiro>> loadRoteiros() async =>
    parseRoteiros(await rootBundle.loadString('assets/showcase/roteiros.json'));

/// Menu de roteiros: o usuário escolhe a configuração a testar.
class RoteirosScreen extends StatelessWidget {
  final ShowcaseSettings settings;
  final ShowcaseBackend? backend;
  final Future<List<Roteiro>> Function() load;
  const RoteirosScreen({
    super.key,
    required this.settings,
    this.backend,
    this.load = loadRoteiros,
  });

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Roteiros de teste')),
      body: FutureBuilder<List<Roteiro>>(
        future: load(),
        builder: (context, snapshot) {
          if (snapshot.hasError) {
            return const Center(
              child: Text('Não foi possível ler os roteiros.'),
            );
          }
          final items = snapshot.data;
          if (items == null) {
            return const Center(child: CircularProgressIndicator());
          }
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [
              Text(
                'Escolha o roteiro da configuração a testar. O app ajusta os sinais; o escopo no servidor é montado pelo runner (verification/run_lab_roteiro.py --roteiro <id>).',
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
              Card(
                child: ListTile(
                  key: const Key('guia_respostas'),
                  leading: const Icon(Icons.menu_book_outlined),
                  title: const Text('Guia: reação a cada resposta'),
                  subtitle: const Text(
                    'Como o app interpreta allow, challenge, deny, replay e as demais respostas.',
                  ),
                  trailing: const Icon(Icons.chevron_right),
                  onTap: () => Navigator.of(context).push(
                    MaterialPageRoute<void>(
                      builder: (_) => const RespostasScreen(),
                    ),
                  ),
                ),
              ),
              for (final r in items)
                Card(
                  child: ListTile(
                    key: Key('roteiro_${r.id}'),
                    title: Text(r.title),
                    subtitle: Text(r.goal),
                    trailing: r.id == activeRoteiroId
                        ? const Chip(label: Text('em execução'))
                        : const Icon(Icons.chevron_right),
                    onTap: () => Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => RoteiroDetailScreen(
                          roteiro: r,
                          settings: settings,
                          backend: backend,
                        ),
                      ),
                    ),
                  ),
                ),
            ],
          );
        },
      ),
    );
  }
}

class RoteiroDetailScreen extends StatefulWidget {
  final Roteiro roteiro;
  final ShowcaseSettings settings;
  final ShowcaseBackend? backend;
  const RoteiroDetailScreen({
    super.key,
    required this.roteiro,
    required this.settings,
    this.backend,
  });

  @override
  State<RoteiroDetailScreen> createState() => _RoteiroDetailScreenState();
}

class _RoteiroDetailScreenState extends State<RoteiroDetailScreen> {
  EventOutcome? _result;
  bool _busy = false;
  String? _error;

  Roteiro get roteiro => widget.roteiro;
  ShowcaseSettings get settings => widget.settings;

  Future<void> _fire() async {
    final backend = widget.backend;
    if (backend == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final r = await backend.runEvent(roteiro.eventId!);
      if (mounted) setState(() => _result = r);
    } catch (_) {
      if (mounted) {
        setState(() => _error = 'Não foi possível disparar o evento agora.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final running = roteiro.id == activeRoteiroId;
    return Scaffold(
      appBar: AppBar(title: Text(roteiro.title)),
      // O botão de ação fica fixo e dentro da área segura: no fim da lista ele cairia sob a barra de navegação do sistema.
      bottomNavigationBar: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: roteiro.eventId == null
              ? FilledButton(
                  key: const Key('apply_roteiro'),
                  onPressed: () {
                    settings.applyRoteiro(roteiro);
                    Navigator.of(context).popUntil((r) => r.isFirst);
                  },
                  child: const Text('Aplicar sinais e começar'),
                )
              : FilledButton(
                  key: const Key('fire_event'),
                  onPressed: _busy ? null : _fire,
                  child: Text(_busy ? 'Disparando…' : 'Disparar evento'),
                ),
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text(roteiro.goal),
          const SizedBox(height: 12),
          _Section('Configuração', [
            'Assinante no servidor: ${roteiro.signedBy == 'registrado' ? 'o do app (registrado)' : 'outro (não é o do app)'}',
            'Política: ${roteiro.policy}',
            'Sinais ligados: ${roteiro.enabledSignals.length} de ${allTamperSignals.length}',
          ]),
          _Section('Passos', [
            for (var i = 0; i < roteiro.steps.length; i++)
              '${i + 1}. ${roteiro.steps[i]}',
          ]),
          _Section('O app deve mostrar', roteiro.appShows),
          _Section('No Console, confira', [
            for (final c in roteiro.consoleShows) '${c.where}: ${c.text}',
          ]),
          _Section('Gate (automático)', [
            'Esperado: ${roteiro.expectation}',
            'Rode: python3 verification/run_lab_roteiro.py --device --roteiro ${roteiro.id} --gate --report <arquivo>',
          ]),
          const SizedBox(height: 8),
          if (!running)
            Text(
              'Este build não foi montado para este roteiro: o escopo do servidor é o do roteiro "${activeRoteiroId.isEmpty ? 'nenhum' : activeRoteiroId}". Para o resultado esperado, suba com --roteiro ${roteiro.id}.',
              style: theme.textTheme.bodySmall,
            ),
          const SizedBox(height: 8),
          if (_error != null) Text(_error!),
          if (_result != null) _EventResult(result: _result!, roteiro: roteiro),
        ],
      ),
    );
  }
}

class _Section extends StatelessWidget {
  final String title;
  final List<String> lines;
  const _Section(this.title, this.lines);

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title, style: Theme.of(context).textTheme.titleSmall),
          const SizedBox(height: 4),
          for (final l in lines)
            Padding(padding: const EdgeInsets.only(bottom: 2), child: Text(l)),
        ],
      ),
    );
  }
}

class _EventResult extends StatelessWidget {
  final EventOutcome result;
  final Roteiro roteiro;
  const _EventResult({required this.result, required this.roteiro});

  @override
  Widget build(BuildContext context) {
    final got = result.status == null ? 'sem envio' : '${result.status}';
    final matches =
        result.status == roteiro.gateStatus &&
        (roteiro.gateCode == null || roteiro.gateCode == result.code);
    return Card(
      key: const Key('event_result'),
      margin: const EdgeInsets.only(top: 12),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Evento ${result.id}',
              style: Theme.of(context).textTheme.titleSmall,
            ),
            const SizedBox(height: 6),
            if (result.scope != null)
              Text(
                'Escopo: ${result.scope!.organization} / ${result.scope!.app} / ${result.scope!.environment}',
              ),
            Text('Resultado: $got ${result.code}'),
            if (result.detail.isNotEmpty) Text(result.detail),
            Text('Esperado: ${roteiro.expectation}'),
            Text(matches ? 'Conforme o esperado' : 'DIFERENTE do esperado'),
            const SizedBox(height: 10),
            ReactionCard(status: result.status, code: result.code),
          ],
        ),
      ),
    );
  }
}

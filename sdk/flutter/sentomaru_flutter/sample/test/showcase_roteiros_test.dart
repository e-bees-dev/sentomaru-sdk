import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_backend.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_roteiros.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_settings.dart';

Future<List<Roteiro>> _real() async =>
    parseRoteiros(File('assets/showcase/roteiros.json').readAsStringSync());

void main() {
  test(
    'catalog parses: unique ids, every roteiro has steps, app and console checks',
    () async {
      final all = await _real();
      expect(all, isNotEmpty);
      expect({for (final r in all) r.id}.length, all.length);
      for (final r in all) {
        expect(r.steps, isNotEmpty, reason: r.id);
        expect(r.appShows, isNotEmpty, reason: r.id);
        expect(r.consoleShows, isNotEmpty, reason: r.id);
        expect(
          r.gateAction != null || r.gateStatus != null || r.gateCode != null,
          isTrue,
          reason: r.id,
        );
      }
    },
  );

  test('applyRoteiro turns on only the roteiro signals', () async {
    final settings = ShowcaseSettings();
    final none = (await _real()).firstWhere((r) => r.id == 'sem-sinais');
    settings.applyRoteiro(none);
    expect(settings.onCount, 0);
    settings.applyRoteiro(
      (await _real()).firstWhere((r) => r.id == 'saudavel'),
    );
    expect(settings.onCount, allTamperSignals.length);
  });

  testWidgets(
    'menu lists the roteiros and the detail shows the console checks',
    (tester) async {
      final settings = ShowcaseSettings();
      await tester.pumpWidget(
        MaterialApp(
          home: RoteirosScreen(settings: settings, load: _real),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Compra saudável'), findsOneWidget);
      await tester.tap(find.byKey(const Key('roteiro_sem-sinais')));
      await tester.pumpAndSettle();
      expect(find.text('No Console, confira'), findsOneWidget);
      await tester.scrollUntilVisible(
        find.byKey(const Key('apply_roteiro')),
        300,
      );
      await tester.tap(find.byKey(const Key('apply_roteiro')));
      await tester.pumpAndSettle();
      expect(settings.onCount, 0);
    },
  );

  testWidgets(
    'event roteiro fires the event and compares with the expected answer',
    (tester) async {
      tester.view.physicalSize = const Size(800, 3000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final backend = _EventBackend();
      await tester.pumpWidget(
        MaterialApp(
          home: RoteirosScreen(
            settings: ShowcaseSettings(),
            backend: backend,
            load: _real,
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('roteiro_e01-sem-prova')),
        200,
      );
      await tester.tap(find.byKey(const Key('roteiro_e01-sem-prova')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(find.byKey(const Key('fire_event')), 300);
      await tester.tap(find.byKey(const Key('fire_event')));
      await tester.pumpAndSettle();
      expect(backend.fired, ['E01']);
      expect(find.text('Resultado: 401 proof-required'), findsOneWidget);
      expect(find.text('Conforme o esperado'), findsOneWidget);
    },
  );
}

class _EventBackend implements ShowcaseBackend {
  final fired = <String>[];
  @override
  Future<EventOutcome> runEvent(String id) async {
    fired.add(id);
    return EventOutcome(id: id, status: 401, code: 'proof-required');
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';
import 'package:sentomaru_flutter/sentomaru_refusal_widgets.dart';

void main() {
  final refusal = SentomaruRefusal.fromResponse(403, {'code': 'installation-suspended'})!;
  final diagnosis = RefusalDiagnosis.of(refusal);

  Future<void> narrow(WidgetTester tester, Widget home) async {
    tester.view.physicalSize = const Size(280, 520);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(
      builder: (context, child) => MediaQuery(data: MediaQuery.of(context).copyWith(textScaler: const TextScaler.linear(2)), child: child!),
      home: home,
    ));
  }

  bool live(WidgetTester tester) => tester.widgetList<Semantics>(find.byType(Semantics)).any((s) => s.properties.liveRegion == true);

  testWidgets('suspended screen fits 280dp, shows the code, spaces the retries', (tester) async {
    var retries = 0;
    await narrow(tester, SentomaruSuspendedScreen(diagnosis: diagnosis, suspendedUntil: DateTime(2026, 12, 8, 15, 5), onRetry: () async => retries++));
    expect(tester.takeException(), isNull);
    expect(find.textContaining('SM-H403'), findsOneWidget);
    expect(find.textContaining('15:05'), findsOneWidget);
    expect(live(tester), isTrue);
    await tester.ensureVisible(find.text('Tentar novamente'));
    await tester.tap(find.text('Tentar novamente'));
    await tester.pump();
    await tester.tap(find.text('Tentar novamente'), warnIfMissed: false);
    expect(retries, 1);
    await tester.pump(const Duration(seconds: 31));
    await tester.tap(find.text('Tentar novamente'));
    expect(retries, 2);
    await tester.pump(const Duration(seconds: 31));
  });

  testWidgets('blocked screen and banners fit 280dp', (tester) async {
    await narrow(tester, SentomaruBlockedScreen(type: SentomaruRefusalType.enrollmentRefused, diagnosis: diagnosis, onSignOut: () {}));
    expect(tester.takeException(), isNull);
    expect(find.text('Copiar dados para o suporte'), findsOneWidget);
    for (final state in SentomaruGateState.values) {
      await narrow(tester, Scaffold(body: SingleChildScrollView(child: SentomaruStatusBanner(state: state, onRetry: () {}))));
      await tester.pump();
      expect(tester.takeException(), isNull, reason: state.name);
      expect(live(tester) || state == SentomaruGateState.ready, isTrue, reason: state.name);
    }
  });

  testWidgets('refusal dialog and confirmation fit 280dp; cancel confirms nothing', (tester) async {
    bool? confirmed;
    await narrow(
        tester,
        Builder(
            builder: (context) => Scaffold(
                    body: Column(children: [
                  TextButton(onPressed: () => showSentomaruRefusalDialog(context, refusal: refusal, diagnosis: diagnosis), child: const Text('a')),
                  TextButton(onPressed: () async => confirmed = await showSentomaruConfirmation(context, summary: 'Pagar R\$ 899,00'), child: const Text('b')),
                ]))));
    await tester.tap(find.text('a'));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.textContaining('SM-H403'), findsOneWidget);
    await tester.tap(find.text('Fechar'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('b'));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    await tester.tap(find.text('Cancelar'));
    await tester.pumpAndSettle();
    expect(confirmed, isFalse);
  });
}

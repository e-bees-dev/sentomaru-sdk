import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter_sample/refusal_example.dart';
import 'package:sentomaru_flutter/sentomaru_refusal_widgets.dart';

void main() {
  Future<void> open(WidgetTester tester, String label) async {
    await tester.pumpWidget(const RefusalExampleApp(reattestTime: Duration(milliseconds: 100)));
    await tester.tap(find.text(label));
    await tester.pumpAndSettle();
  }

  testWidgets('suspended screen', (tester) async {
    await open(tester, 'Instalação suspensa');
    expect(find.byType(SentomaruSuspendedScreen), findsOneWidget);
    expect(find.textContaining('SM-H403'), findsOneWidget);
    await tester.tap(find.text('Sair da conta'));
    await tester.pumpAndSettle();
    expect(find.byType(SentomaruSuspendedScreen), findsNothing);
  });

  testWidgets('blocked screen', (tester) async {
    await open(tester, 'Acesso bloqueado');
    expect(find.byType(SentomaruBlockedScreen), findsOneWidget);
    expect(find.text('Copiar dados para o suporte'), findsOneWidget);
  });

  testWidgets('refusal dialog', (tester) async {
    await open(tester, 'Operação recusada pela política');
    expect(find.text('Ação não concluída'), findsOneWidget);
    expect(find.textContaining('SM-H403'), findsOneWidget);
  });

  testWidgets('status banner after three outages', (tester) async {
    await tester.pumpWidget(const RefusalExampleApp());
    for (var i = 0; i < 3; i++) {
      await tester.tap(find.text('Verificação fora do ar (3 vezes liga a faixa)'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Fechar'));
      await tester.pumpAndSettle();
    }
    expect(find.descendant(of: find.byType(SentomaruStatusBanner), matching: find.textContaining('fora do ar')), findsOneWidget);
  });

  testWidgets('confirmation modal: cancel sends nothing', (tester) async {
    await open(tester, 'Confirmação com biometria');
    expect(find.text('Confirmar com biometria'), findsOneWidget);
    await tester.tap(find.text('Cancelar'));
    await tester.pumpAndSettle();
    expect(find.text('Cancelado: nada foi enviado'), findsOneWidget);
  });

  testWidgets('validating indicator during the reattestation, then the operation passes', (tester) async {
    await tester.pumpWidget(const RefusalExampleApp(reattestTime: Duration(seconds: 1)));
    await tester.tap(find.text('Reatestação'));
    await tester.pump(const Duration(milliseconds: 50));
    await tester.pump(const Duration(milliseconds: 50));
    expect(find.byType(SentomaruValidatingIndicator), findsOneWidget);
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(find.text('Operação concluída'), findsOneWidget);
    expect(find.byType(SentomaruValidatingIndicator), findsNothing);
  });
}

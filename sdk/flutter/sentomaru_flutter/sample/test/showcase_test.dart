import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_app.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_backend.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_data.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_settings.dart';

class _FakeBackend implements ShowcaseBackend {
  final CheckoutVerdict verdict;
  int calls = 0;
  int? lastTotal;
  Set<String>? lastSignals;
  /// High-value fake: the server challenges the unsigned purchase and approves the one the person confirmed with biometrics.
  bool needsPresence = false;
  final presences = <PresenceMode>[];
  _FakeBackend(this.verdict);

  @override
  Future<EnrollmentSummary> enroll() async =>
      const EnrollmentSummary('hardware', 'verified');

  @override
  Future<BiometricOutcome> enrollBiometric() async =>
      const BiometricOutcome(ok: true, code: 'enrolled');

  @override
  Future<BiometricOutcome> biometricStatus() async =>
      const BiometricOutcome(ok: true, code: 'enrolled');

  @override
  Future<String> setServerPolicy(String name) async => 'ok';

  @override
  Future<EventOutcome> runEvent(String id) async =>
      EventOutcome(id: id, status: 401, code: 'proof-required');

  @override
  Future<CheckoutOutcome> placeOrder({
    required String orderId,
    required int totalCents,
    Set<String> signals = const {},
    DeclaredPlace? place,
    bool biometric = false,
    StoreCase storeCase = StoreCase.normal,
    int? loginAgeSeconds,
    PresenceMode presence = PresenceMode.auto,
    void Function(String message)? onProgress,
  }) async {
    calls++;
    lastSignals = signals;
    lastTotal = totalCents;
    presences.add(presence);
    if (needsPresence) {
      final signed = presence == PresenceMode.force;
      return CheckoutOutcome(
        verdict: signed ? CheckoutVerdict.approved : CheckoutVerdict.challenge,
        orderNumber: signed ? orderId.toUpperCase() : null,
        httpStatus: signed ? 200 : 401,
        code: signed ? '-' : 'challenge-required',
        hardware: 'hardware',
        attestation: 'verified',
        highValue: true,
        presenceSigned: signed,
      );
    }
    return CheckoutOutcome(
      verdict: verdict,
      orderNumber: verdict == CheckoutVerdict.approved
          ? orderId.toUpperCase()
          : null,
      httpStatus: verdict == CheckoutVerdict.approved ? 200 : 401,
      code: verdict == CheckoutVerdict.approved ? '-' : 'challenge-required',
      hardware: 'hardware',
      attestation: 'verified',
      scope: (organization: 'ebees', app: 'rasp-lab', environment: 'hml'),
      sentSignals: {for (final id in signals) id: 'NOT_DETECTED'},
    );
  }

  @override
  Future<void> dispose() async {}
}

Future<void> _toCheckout(WidgetTester tester) async {
  tester.view.physicalSize = const Size(900, 3000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  await tester.tap(find.byKey(const Key('login_button')));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('add_p-fone')));
  await tester.tap(find.byKey(const Key('add_p-mouse')));
  await tester.tap(find.byKey(const Key('add_p-mouse')));
  await tester.pump();
  await tester.tap(find.byKey(const Key('cart_button')));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('checkout_button')));
  await tester.pumpAndSettle();
}

void main() {
  highValueTests();
  splashTests();
  settingsTests();
  test('formatMoney', () {
    expect(formatMoney(89900), 'R\$ 899,00');
    expect(formatMoney(149905), 'R\$ 1.499,05');
    expect(formatMoney(5), 'R\$ 0,05');
  });

  testWidgets(
    'login validates, then catalog, cart total and approved checkout',
    (tester) async {
      final backend = _FakeBackend(CheckoutVerdict.approved);
      await tester.pumpWidget(ShowcaseApp(backend: backend, showSplash: false));
      await tester.enterText(
        find.byKey(const Key('login_email')),
        'sem-arroba',
      );
      await tester.tap(find.byKey(const Key('login_button')));
      await tester.pump();
      expect(find.text('Informe um e-mail válido'), findsOneWidget);
      await tester.enterText(
        find.byKey(const Key('login_email')),
        'ana@exemplo.com.br',
      );

      await _toCheckout(tester);
      expect(find.byKey(const Key('checkout_total')), findsOneWidget);
      expect(
        tester.widget<Text>(find.byKey(const Key('checkout_total'))).data,
        'R\$ 1.497,00',
      );

      await tester.tap(find.byKey(const Key('pay_button')));
      await tester.pumpAndSettle();
      expect(backend.calls, 1);
      expect(backend.lastTotal, 89900 + 2 * 29900);
      expect(find.byKey(const Key('result_title')), findsOneWidget);
      expect(find.text('Compra confirmada!'), findsOneWidget);
      expect(find.byKey(const Key('order_number')), findsOneWidget);
      expect(find.text('Organização: ebees'), findsOneWidget);
      expect(find.text('App: rasp-lab'), findsOneWidget);
      expect(find.text('Ambiente: hml'), findsOneWidget);

      await tester.tap(find.byKey(const Key('done_button')));
      await tester.pumpAndSettle();
      expect(find.text('Ofertas'), findsOneWidget);
      expect(find.byKey(const Key('cart_badge')), findsNothing);
    },
  );

  testWidgets('challenge keeps the cart and offers a retry', (tester) async {
    final backend = _FakeBackend(CheckoutVerdict.challenge);
    await tester.pumpWidget(ShowcaseApp(backend: backend, showSplash: false));
    await _toCheckout(tester);
    await tester.tap(find.byKey(const Key('pay_button')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('challenge_banner')), findsOneWidget);
    expect(find.text('Tentar novamente'), findsOneWidget);
    expect(find.byKey(const Key('order_number')), findsNothing);
    expect(find.byKey(const Key('checkout_total')), findsOneWidget);
  });

  testWidgets('challenge of a high-value purchase asks for the biometrics and sends it again signed', (tester) async {
    final backend = _FakeBackend(CheckoutVerdict.challenge)..needsPresence = true;
    await tester.pumpWidget(ShowcaseApp(backend: backend, showSplash: false));
    await _toCheckout(tester);
    await tester.tap(find.byKey(const Key('pay_button')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('presence_dialog')), findsOneWidget);
    await tester.tap(find.byKey(const Key('presence_confirm')));
    await tester.pumpAndSettle();
    expect(backend.presences, [PresenceMode.auto, PresenceMode.force]);
    expect(find.byKey(const Key('order_number')), findsOneWidget);
  });
}

void splashTests() {
  testWidgets('splash shows the lab opening, then the login', (tester) async {
    await tester.pumpWidget(
      ShowcaseApp(backend: _FakeBackend(CheckoutVerdict.approved)),
    );
    expect(find.text('Loja Aurora · Showcase'), findsOneWidget);
    expect(find.byKey(const Key('login_button')), findsNothing);
    await tester.pumpAndSettle(const Duration(seconds: 4));
    expect(find.byKey(const Key('login_button')), findsOneWidget);
  });
}

void settingsTests() {
  testWidgets('settings: switches control the signals sent with the checkout', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(900, 3000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final backend = _FakeBackend(CheckoutVerdict.approved);
    await tester.pumpWidget(ShowcaseApp(backend: backend, showSplash: false));
    await tester.tap(find.byKey(const Key('login_settings_button')));
    await tester.pumpAndSettle();
    expect(find.text('9 de 9 ligados'), findsOneWidget);
    await tester.tap(find.byKey(const Key('signals_all_off')));
    await tester.pump();
    expect(find.text('0 de 9 ligados'), findsOneWidget);
    await tester.tap(find.byKey(const Key('signal_debugger_attached')));
    await tester.tap(find.byKey(const Key('signal_code_integrity')));
    await tester.pump();
    expect(find.text('2 de 9 ligados'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('login_button')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('add_p-fone')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('cart_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('checkout_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('pay_button')));
    await tester.pumpAndSettle();
    expect(backend.lastSignals, {'debugger_attached', 'code_integrity'});
    expect(
      tester.widget<Text>(find.byKey(const Key('sent_signals_count'))).data,
      'Sinais enviados: 2',
    );
  });
}

void highValueTests() {
  test('high value starts at R\$ 500,00', () {
    expect(isHighValue(49999), isFalse);
    expect(isHighValue(50000), isTrue);
  });
}

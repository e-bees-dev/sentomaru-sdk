import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_reaction.dart';

void main() {
  test('each response type maps to its reaction', () {
    ReactionKind k(int? s, String c) => classifyResponse(s, c).kind;
    expect(k(200, '-'), ReactionKind.allowed);
    expect(k(401, 'challenge-required'), ReactionKind.challenge);
    expect(k(401, 'proof-required'), ReactionKind.proofRequired);
    expect(k(401, 'invalid-signature'), ReactionKind.denied);
    expect(k(403, 'denied'), ReactionKind.denied);
    expect(k(409, 'replay'), ReactionKind.replay);
    expect(k(429, '-'), ReactionKind.rateLimited);
    expect(k(503, '-'), ReactionKind.unavailable);
    expect(k(null, 'hostNotAllowed'), ReactionKind.hostBlocked);
    expect(k(418, '-'), ReactionKind.unknown);
    expect(k(null, 'cancelled'), ReactionKind.biometric);
    expect(k(403, 'tx-key-not-enrolled'), ReactionKind.biometric);
  });

  test('a deny cannot be retried, a challenge can', () {
    expect(classifyResponse(403, 'x').canRetry, isFalse);
    expect(classifyResponse(401, 'challenge-required').canRetry, isTrue);
  });

  testWidgets('guide shows every example with its interpretation', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(800, 12000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(const MaterialApp(home: RespostasScreen()));
    expect(
      find.byKey(const Key('reaction_card')),
      findsNWidgets(reactionExamples.length),
    );
    expect(
      find.textContaining('Reação do app: Operação negada'),
      findsOneWidget,
    );
  });

  test('a suspended installation is its own reaction and is not retried', () {
    final r = classifyResponse(403, 'installation-suspended');
    expect(r.kind, ReactionKind.suspended);
    expect(r.canRetry, isFalse);
    expect(classifyResponse(401, 'installation-unknown').canRetry, isTrue);
  });
}

import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_geo_guard.dart';

void main() {
  test('only the synthetic lab points are declared', () {
    for (final (lat, lon) in syntheticLabPoints) {
      expect(isSyntheticLabPoint(lat, lon), isTrue);
    }
    expect(isSyntheticLabPoint(-23.55051, -46.63329), isTrue);
    expect(isSyntheticLabPoint(-23.5515, -46.6333), isFalse); // about 110 m away
    expect(isSyntheticLabPoint(0, 0), isFalse);
    expect(isSyntheticLabPoint(51.5, -0.12), isFalse);
    expect(isSyntheticLabPoint(null, -46.6333), isFalse);
    expect(isSyntheticLabPoint(double.nan, double.nan), isFalse);
  });
}

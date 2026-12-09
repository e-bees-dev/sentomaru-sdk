/// #507, prova em aparelho: o build de laboratório só declara coordenadas SINTÉTICAS. Qualquer outro valor lido do
/// aparelho (por exemplo a posição real, se a simulação não estiver valendo) é descartado: nenhum cabeçalho.
const syntheticLabPoints = <(double, double)>[
  (-23.5505, -46.6333), // centro da regra (praça da Sé, ponto público)
  (-22.9000, -43.2000), // fora da área
  (-23.09634, -46.6333), // fronteira: 50,5 km ao norte do centro
];

/// Tolerância em graus (cerca de 11 m): cobre arredondamento, nunca um lugar vizinho.
const _tolerance = 0.0001;

bool isSyntheticLabPoint(double? latitude, double? longitude) =>
    latitude != null &&
    longitude != null &&
    syntheticLabPoints.any(
      (p) =>
          (latitude - p.$1).abs() <= _tolerance &&
          (longitude - p.$2).abs() <= _tolerance,
    );

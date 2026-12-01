// Showcase store (fake): catalog, cart and money formatting. Nothing here talks to a server.
import 'package:flutter/widgets.dart';
import 'package:flutter/material.dart' show Icons;

class Product {
  final String id;
  final String name;
  final String tagline;
  final int priceCents;
  final int colorValue;
  final IconData icon;

  const Product({
    required this.id,
    required this.name,
    required this.tagline,
    required this.priceCents,
    required this.colorValue,
    required this.icon,
  });
}

const catalog = <Product>[
  Product(
    id: 'p-fone',
    name: 'Fone Aurora ANC',
    tagline: 'Cancelamento de ruído, 40 h de bateria',
    priceCents: 89900,
    colorValue: 0xFF2A6BFF,
    icon: Icons.headphones,
  ),
  Product(
    id: 'p-relogio',
    name: 'Relógio Pulse',
    tagline: 'GPS, ECG e 7 dias de bateria',
    priceCents: 149900,
    colorValue: 0xFF7C4DFF,
    icon: Icons.watch,
  ),
  Product(
    id: 'p-caixa',
    name: 'Caixa Nimbus',
    tagline: 'Som 360° à prova d\'água',
    priceCents: 59900,
    colorValue: 0xFF00B8A9,
    icon: Icons.speaker,
  ),
  Product(
    id: 'p-teclado',
    name: 'Teclado Orbit',
    tagline: 'Mecânico sem fio, layout ABNT2',
    priceCents: 74900,
    colorValue: 0xFFFF8F00,
    icon: Icons.keyboard,
  ),
  Product(
    id: 'p-camera',
    name: 'Câmera Lumen 4K',
    tagline: 'Estabilização de 3 eixos',
    priceCents: 219900,
    colorValue: 0xFFE53935,
    icon: Icons.camera_alt,
  ),
  Product(
    id: 'p-mouse',
    name: 'Mouse Vector',
    tagline: 'Ergonômico, 8 botões',
    priceCents: 29900,
    colorValue: 0xFF43A047,
    icon: Icons.mouse,
  ),
];

String formatMoney(int cents) {
  final reais = cents ~/ 100;
  final digits = reais.toString();
  final buf = StringBuffer();
  for (var i = 0; i < digits.length; i++) {
    if (i > 0 && (digits.length - i) % 3 == 0) buf.write('.');
    buf.write(digits[i]);
  }
  return 'R\$ $buf,${(cents % 100).toString().padLeft(2, '0')}';
}

class Cart extends ChangeNotifier {
  final Map<String, int> _qty = {};

  int quantityOf(Product p) => _qty[p.id] ?? 0;
  int get itemCount => _qty.values.fold(0, (a, b) => a + b);
  bool get isEmpty => _qty.isEmpty;

  List<MapEntry<Product, int>> get lines => [
    for (final p in catalog)
      if (quantityOf(p) > 0) MapEntry(p, quantityOf(p)),
  ];

  int get totalCents =>
      lines.fold(0, (sum, e) => sum + e.key.priceCents * e.value);

  void add(Product p) {
    _qty[p.id] = quantityOf(p) + 1;
    notifyListeners();
  }

  void remove(Product p) {
    final q = quantityOf(p);
    if (q <= 1) {
      _qty.remove(p.id);
    } else {
      _qty[p.id] = q - 1;
    }
    notifyListeners();
  }

  void clear() {
    _qty.clear();
    notifyListeners();
  }
}

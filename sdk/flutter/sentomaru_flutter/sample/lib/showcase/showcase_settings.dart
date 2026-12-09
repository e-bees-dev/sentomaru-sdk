// Showcase settings: which tamper/modification signals the app collects and sends with the checkout. Each switch is one
// client-observed capability of the Sentomaru signals catalog; a switched-off one is not sent. All start ON.
import 'package:flutter/foundation.dart';

import 'showcase_roteiros.dart';

class TamperSignal {
  final String id;
  final String title;
  final String detail;
  const TamperSignal(this.id, this.title, this.detail);
}

/// `rasp` group (collectSignalsSnapshot(rasp: true)) and `appIntegrity` group (appIntegrity: ...).
const raspSignals = <TamperSignal>[
  TamperSignal(
    'debugger_attached',
    'Depurador acoplado',
    'Há um depurador (JDWP) ligado ao app?',
  ),
  TamperSignal(
    'app_debuggable',
    'App depurável',
    'O build do app é depurável (FLAG_DEBUGGABLE)?',
  ),
  TamperSignal(
    'dev_settings_enabled',
    'Opções de desenvolvedor',
    'As opções do desenvolvedor estão ligadas?',
  ),
  TamperSignal(
    'root_artifacts',
    'Indícios de root',
    'Há rastros de root no aparelho?',
  ),
  TamperSignal(
    'emulator_indicated',
    'Emulador',
    'O ambiente parece um emulador?',
  ),
  TamperSignal(
    'hook_framework_java',
    'Framework de hook',
    'Há sinais de hook (Xposed, Frida) no processo Java?',
  ),
];

const appIntegritySignals = <TamperSignal>[
  TamperSignal(
    'app_signer_mismatch',
    'Assinante do app',
    'O app está assinado pela chave esperada?',
  ),
  TamperSignal(
    'installer_class',
    'Origem da instalação',
    'Quem instalou o app (loja ou sideload)?',
  ),
  TamperSignal(
    'code_integrity',
    'Integridade do código',
    'O código do app foi alterado?',
  ),
];

const allTamperSignals = <TamperSignal>[...raspSignals, ...appIntegritySignals];

/// Lugar que o app DECLARA ao Sentomaru (cabeçalho `x-sentomaru-location`). É uma declaração simulada do lab: o servidor
/// nunca prova o lugar. `fix` null = não declara nada.
class DeclaredPlace {
  final String id;
  final String label;
  final double? latitude;
  final double? longitude;
  const DeclaredPlace(this.id, this.label, [this.latitude, this.longitude]);
  bool get declares => fromDevice || (latitude != null && longitude != null);

  /// Prova #507: a coordenada vem do SDK Android (`SentomaruLocationSharing.fromContext`), com a permissão do SO.
  bool get fromDevice => id == 'aparelho';
}

const declaredPlaces = <DeclaredPlace>[
  DeclaredPlace('nenhum', 'Sem localização'),
  DeclaredPlace('aparelho', 'Localização do aparelho'),
  DeclaredPlace('sao-paulo', 'São Paulo', -23.5505, -46.6333),
  DeclaredPlace('toquio', 'Tóquio', 35.6762, 139.6503),
  DeclaredPlace('lisboa', 'Lisboa', 38.7223, -9.1393),
];

/// Caso real da loja: como o checkout se comporta nesta compra (o resto do fluxo é o mesmo). `normal` = compra comum.
enum StoreCase {
  normal('Compra comum'),
  tamper('Valor alterado no caminho'),
  doubleTap('Toque duplo no Confirmar'),
  payRetry('Cobrança com retry de rede'),
  noSdk('Compra por script, sem o SDK'),
  reattest('Compra que exige reatestação'),
  rotateBuy('Troca de chave antes da compra'),
  reinstallBuy('Reinstalação do app antes da compra'),
  flashSale('Promoção relâmpago (20 pedidos)'),
  trackOrder('Compra e acompanhamento do pedido'),
  hijackedSession('Token de outra pessoa (sessão roubada)'),
  highValueNoBio('Compra de alto valor sem biometria');

  final String label;
  const StoreCase(this.label);

  static StoreCase byName(String? name) => StoreCase.values.firstWhere(
    (c) => c.name == name,
    orElse: () => StoreCase.normal,
  );
}

class ShowcaseSettings extends ChangeNotifier {
  StoreCase _storeCase = StoreCase.normal;
  StoreCase get storeCase => _storeCase;
  void setStoreCase(StoreCase value) {
    if (_storeCase == value) return;
    _storeCase = value;
    notifyListeners();
  }

  /// Idade do login da sessão em segundos (cabeçalho do host do lab); null = a do build.
  int? _loginAge;
  int? get loginAge => _loginAge;
  void setLoginAge(int? seconds) {
    if (_loginAge == seconds) return;
    _loginAge = seconds;
    notifyListeners();
  }

  DeclaredPlace _place = declaredPlaces.first;
  DeclaredPlace get place => _place;

  /// Assinar a compra com a chave de transação (BiometricPrompt a cada compra).
  bool _biometric = false;
  bool get biometric => _biometric;
  void setBiometric(bool on) {
    if (_biometric == on) return;
    _biometric = on;
    notifyListeners();
  }

  /// Compra de alto valor: por padrão o app sempre pede a biometria (como um app de banco). Ligado, o app só pede quando o servidor
  /// desafia a compra (a política decide), para ver o desafio e a confirmação.
  bool _serverDecidesPresence = false;
  bool get serverDecidesPresence => _serverDecidesPresence;
  void setServerDecidesPresence(bool on) {
    if (_serverDecidesPresence == on) return;
    _serverDecidesPresence = on;
    notifyListeners();
  }

  void setPlace(String id) {
    _place = declaredPlaces.firstWhere(
      (p) => p.id == id,
      orElse: () => declaredPlaces.first,
    );
    notifyListeners();
  }

  final Set<String> _enabled = {for (final s in allTamperSignals) s.id};

  Set<String> get enabled => Set.unmodifiable(_enabled);
  bool isOn(String id) => _enabled.contains(id);
  bool get wantsRasp => raspSignals.any((s) => _enabled.contains(s.id));
  bool get wantsAppIntegrity =>
      appIntegritySignals.any((s) => _enabled.contains(s.id));
  int get onCount => _enabled.length;

  void set(String id, bool on) {
    if (on ? _enabled.add(id) : _enabled.remove(id)) notifyListeners();
  }

  /// Liga só os sinais do roteiro escolhido.
  void applyRoteiro(Roteiro roteiro) {
    _storeCase = StoreCase.byName(roteiro.storeCase);
    _loginAge = roteiro.loginAge;
    _place = declaredPlaces.firstWhere(
      (p) => p.id == roteiro.place,
      orElse: () => declaredPlaces.first,
    );
    _enabled
      ..clear()
      ..addAll(roteiro.enabledSignals);
    notifyListeners();
  }

  void setAll(bool on) {
    _enabled
      ..clear()
      ..addAll(on ? allTamperSignals.map((s) => s.id) : const <String>[]);
    notifyListeners();
  }
}

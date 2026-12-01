import 'package:flutter/foundation.dart';

/// Tags do laboratorio: `SentomaruLab` (uma linha por botao) e `SentomaruSmoke` (protocolo D22).
const labTag = 'SentomaruLab';
const smokeTag = 'SentomaruSmoke';

/// Quantas linhas a tela mostra.
const labVisibleLines = 40;

/// Rede de seguranca do log: o laboratorio so deve escrever nomes e resultados, mas um texto de excecao vindo da camada
/// nativa ou do servidor nunca pode levar valor secreto (sessionId, chave, assinatura, token, desafio). Troca por
/// `[omitido]` o que tem a forma de um deles; o texto normal (nomes de metodo, codigos, status HTTP) passa.
String scrubSecrets(String text) {
  var out = text;
  for (final pattern in _secretShapes) {
    out = out.replaceAll(pattern, '[omitido]');
  }
  // Token, base64 ou hex longo. Um nome de metodo ou de campo e so letras (`reattestationChallengeUrl`, 25 letras):
  // passa ate 39 caracteres; com digito, `+`, `/`, `_`, `-` ou `=`, 24 ja bastam.
  return out.replaceAllMapped(_longRun, (m) {
    final run = m.group(0)!;
    if (_codeShaped.hasMatch(run)) return run;
    final onlyLetters = RegExp(r'^[A-Za-z]+$').hasMatch(run);
    return (onlyLetters && run.length < 40) ? run : '[omitido]';
  });
}

/// Codigo de recusa do servidor ou do SDK (`APP_SIGNING_DIGEST_MISMATCH`, `session-binding-limit`, `snake_case`): so
/// letras separadas por `_` ou `-`, sem digito. Um token aleatorio nao tem essa forma.
final RegExp _codeShaped = RegExp(r'^(?:[A-Z]+(?:_[A-Z]+)+|[a-z]+(?:[-_][a-z]+)+)$');

final RegExp _longRun = RegExp(r'[A-Za-z0-9+/_-]{24,}={0,2}');

final List<RegExp> _secretShapes = [
  // Valor de cabecalho assinado: `sig1=:...:`, `sha-256=:...:`.
  RegExp(r'[A-Za-z0-9-]+=:[A-Za-z0-9+/=_-]{8,}:'),
  // Cabecalho de assinatura inteiro.
  RegExp(r'(?:Signature|Signature-Input|Content-Digest|Authorization)\s*[:=]\s*\S+', caseSensitive: false),
  // UUID (id de instalacao, de desafio).
  RegExp(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'),
  // JWT.
  RegExp(r'\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?'),
  // Identificador de sessao (`sess-...`, `sid_...`, `session=...`).
  RegExp(r'\b(?:sess|sid|session)[-_=:][A-Za-z0-9_-]{4,}', caseSensitive: false),
];

/// Para onde vai cada linha: o log do aparelho (logcat / os_log) com a tag, e o arquivo `lab.log`.
typedef LabNativeSink = void Function(String tag, String line);
typedef LabFileWriter = Future<void> Function(String line);

/// Log do laboratorio: guarda as linhas da tela, copia cada uma no log do aparelho (tag `SentomaruLab`) e no arquivo
/// `lab.log`. Toda linha passa por [scrubSecrets].
class LabLog extends ChangeNotifier {
  LabLog({LabNativeSink? sink, LabFileWriter? file, DateTime Function()? now})
    : _sink = sink,
      _file = file,
      _now = now ?? DateTime.now;

  final LabNativeSink? _sink;
  final LabFileWriter? _file;
  final DateTime Function() _now;
  final List<String> _lines = [];

  /// Cauda da fila de escrita do arquivo: uma escrita so comeca quando a anterior terminou. Escritas em `append`
  /// disparadas sem esperar umas pelas outras se entrelacam e cortam ou perdem linhas (E14/E15 sumiram do `lab.log`).
  Future<void> _fileTail = Future<void>.value();

  /// Todas as linhas da execucao.
  List<String> get all => List.unmodifiable(_lines);

  /// Resultado de um roteiro a partir das linhas escritas desde [from] (`all.length` no inicio): `ERRO` se algum passo esta em
  /// ERRO (lista os passos), senao `OK`; sempre conta os `N/A`. Linha: `<hh:mm:ss> <passo> ERRO|N/A|... [detalhe]`.
  (String, String) summarySince(int from) {
    final erros = <String>[];
    var na = 0;
    final re = RegExp(r'^\S+ (.*?) (ERRO|N/A)(?:\s|$)');
    for (final l in _lines.skip(from)) {
      final m = re.firstMatch(l);
      if (m == null) continue;
      // "Assinar para outro host" termina em ERRO hostNotAllowed quando o SDK recusa, que e o resultado esperado.
      if (m.group(1) == 'Assinar para outro host' && l.toLowerCase().contains('hostnotallowed')) continue;
      if (m.group(2) == 'ERRO') {
        erros.add(m.group(1)!);
      } else {
        na++;
      }
    }
    return erros.isEmpty ? ('OK', 'N/A=$na') : ('ERRO', 'passos em ERRO: ${erros.join(', ')}; N/A=$na');
  }

  /// As ultimas [labVisibleLines] linhas, para a tela.
  List<String> get visible =>
      List.unmodifiable(_lines.length <= labVisibleLines ? _lines : _lines.sublist(_lines.length - labVisibleLines));

  /// Uma linha de botao: `SentomaruLab <botao> OK|ERRO <codigo>|HTTP <status> [detalhe]`.
  void line(String text) => _emit(labTag, scrubSecrets(text));

  /// Uma linha do protocolo D22: `SentomaruSmoke: SMOKE <fw> <metodo> OK|FAIL <detalhe>`.
  void smoke(String text) => _emit(smokeTag, scrubSecrets(text));

  void _emit(String tag, String text) {
    final n = _now();
    final stamp = '${_two(n.hour)}:${_two(n.minute)}:${_two(n.second)}';
    if (tag == labTag) {
      _lines.add('$stamp $text');
      notifyListeners();
    }
    try {
      _sink?.call(tag, text);
    } catch (_) {
      // O log do aparelho nunca derruba o laboratorio.
    }
    final file = _file;
    if (file != null) {
      final line = '$stamp $tag $text';
      _fileTail = _fileTail.then((_) => file(line)).catchError((Object _) {});
    }
  }

  static String _two(int n) => n < 10 ? '0$n' : '$n';
}

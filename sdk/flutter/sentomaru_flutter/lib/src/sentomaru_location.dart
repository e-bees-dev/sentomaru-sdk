import 'dart:convert';

/// One position, as the operating system gave it. Held in memory only; the plugin never stores or logs it.
class SentomaruLocationFix {
  const SentomaruLocationFix({required this.latitude, required this.longitude, this.accuracyMeters});

  final double latitude;
  final double longitude;

  /// Horizontal accuracy in meters as the OS reports it; null when unknown.
  final double? accuracyMeters;
}

/// Where the position comes from. Return null when there is none (no permission, no recent fix). It must not ask the
/// user for anything: the permission is the app's, and so is the explanation to the user.
typedef SentomaruLocationSource = Future<SentomaruLocationFix?> Function();

/// Geo rule (the geo condition of the Sentomaru policy contract), opt-in and OFF by default: pass it as `location:` to
/// [SentomaruDioInterceptor] and the signed operations carry the header `x-sentomaru-location` with the approximate
/// position of the device. The header is a declaration of the app: it is NOT part of the RFC 9421 signature (the
/// server's closed list of covered components does not include it yet) and it never proves where the user is. A
/// simulated location is not detected by the server.
///
/// The plugin has no native location code, never asks for the location permission and never declares it: [source] is
/// the app's own (for example the last known position of the location package the app already uses, read only while it
/// holds the permission). [operations] limits the header to the named operations (null = every signed one).
class SentomaruLocationSharing {
  const SentomaruLocationSharing(this.source, {this.operations});

  final SentomaruLocationSource source;
  final Set<String>? operations;

  /// Largest header value the server reads (a longer one is read as not declared).
  static const int maxHeaderBytes = 128;
  static const String headerName = 'x-sentomaru-location';

  /// The header value for [operation], or null (the header is then left out). Never throws.
  Future<String?> headerFor(String operation) async {
    if (operations != null && !operations!.contains(operation)) return null;
    try {
      final fix = await source();
      return fix == null ? null : encodeLocationHeader(fix);
    } catch (_) {
      return null;
    }
  }
}

/// `{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}`, at most 128 bytes; null when the fix is outside the
/// contract's ranges or would not fit (the header is then left out). Five decimals (about 1 m), plain notation.
String? encodeLocationHeader(SentomaruLocationFix fix) {
  final lat = fix.latitude, lon = fix.longitude;
  if (!lat.isFinite || !lon.isFinite || lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;
  int? accuracy;
  final meters = fix.accuracyMeters;
  if (meters != null) {
    if (!meters.isFinite || meters < 0 || meters > 100000) return null;
    accuracy = meters.ceil();
  }
  final json = '{"latitude":${_degrees(lat)},"longitude":${_degrees(lon)}${accuracy == null ? '' : ',"accuracyMeters":$accuracy'}}';
  return utf8.encode(json).length <= SentomaruLocationSharing.maxHeaderBytes ? json : null;
}

String _degrees(double value) {
  var text = value.toStringAsFixed(5);
  if (text.contains('.')) {
    text = text.replaceFirst(RegExp(r'0+$'), '').replaceFirst(RegExp(r'\.$'), '');
  }
  return text == '-0' ? '0' : text;
}

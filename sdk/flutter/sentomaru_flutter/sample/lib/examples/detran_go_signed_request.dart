// Exemplo mínimo e copiável: um app Flutter que inscreve a instalação e assina cada requisição ao backend (RFC 9421).
// Copie este arquivo para o app, troque `SentomaruConfig` pelos valores do escopo e `fetchChallenge` pela chamada ao seu
// backend. Nada aqui é específico de um cliente. Os pontos que o app NÃO decide: o sujeito e o tenant vêm da sessão
// autenticada do backend, nunca de armazenamento local ou de padrão de build.
import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

/// Busca um desafio novo no backend (`POST` com a sessão do usuário). O Sentomaru nunca guarda esse desafio.
typedef FetchChallenge = Future<EnrollmentChallenge> Function(String subject, String tenant);

class SignedApi {
  SignedApi({required this.client, required this.dio, required this.baseUrl}) {
    // O interceptor assina método, URL, operação e corpo; sem `Signature` a requisição nem sai.
    dio.addSentomaru(client);
  }

  final SentomaruClient client;
  final Dio dio;
  final String baseUrl;

  /// Uma vez por processo, antes da primeira chamada: configura o SDK e garante a inscrição (reaproveita, rotaciona
  /// depois de uma atualização do app ou reinscreve só quando necessário).
  static Future<EnsureEnrolledResult> start({
    required SentomaruClient client,
    required SentomaruConfig config,
    required String subject,
    required String tenant,
    required FetchChallenge fetchChallenge,
  }) async {
    await client.initialize(config);
    return SentomaruEnrollmentAssurance(
      client: client,
    ).ensureEnrolled(subject: subject, tenant: tenant, challengeProvider: fetchChallenge);
  }

  /// `POST` JSON assinado. [operation] é o nome da operação na política do escopo (`[a-z0-9._-]{1,64}`).
  /// O corpo vai como bytes: é exatamente o que foi assinado, então não o reserialize depois.
  Future<Response<String>> post(String path, Map<String, Object?> body, {required String operation}) {
    final bytes = Uint8List.fromList(utf8.encode(jsonEncode(body)));
    return dio.post<String>(
      '$baseUrl$path',
      data: bytes,
      options: Options(
        contentType: 'application/json',
        responseType: ResponseType.plain,
        extra: {'sentomaru_operation': operation},
      ),
    );
  }
}

/// Como o app trata a falha do SDK sem expor detalhe ao usuário: texto só quando a operação ficou bloqueada.
String? textForUser(Object error, {String? locale}) =>
    error is SentomaruException ? error.userMessage(locale: locale) : null;

import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:rakomi_flutter/src/internal/http_client.dart';

class _RealNetwork extends HttpOverrides {}

/// Sends a copy of each request, as interceptors do.
class _CopyingClient extends http.BaseClient {
  _CopyingClient(this._inner, {required this.finalizes});

  final http.Client _inner;
  final bool finalizes;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    if (finalizes) request.finalize();
    final copy = http.Request(request.method, request.url)
      ..headers.addAll(request.headers)
      ..bodyBytes = (request as http.Request).bodyBytes;
    return _inner.send(copy);
  }

  @override
  void close() => _inner.close();
}

/// Sends a request of its own in place of the one it was given, and reads
/// nothing of that one.
class _ReplacingClient extends http.BaseClient {
  _ReplacingClient(this._inner);

  final http.Client _inner;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) => _inner.send(
    http.Request(request.method, request.url)..body = 'refresh_token=rt',
  );

  @override
  void close() => _inner.close();
}

/// Posts to [url] over a real socket; returns the error, and whether the
/// request is known not to have been sent.
Future<(Object, bool)> _fail(
  String url, {
  http.Client Function(http.Client inner)? wrap,
}) async {
  // flutter_test replaces HttpClient with one that never connects.
  final io = IOClient(_RealNetwork().createHttpClient(null));
  final client = wrap?.call(io) ?? io;
  var notSent = false;
  try {
    final answer = await sendAbortable(
      client,
      'POST',
      Uri.parse(url),
      body: <String, String>{'refresh_token': 'rt'},
      timeout: const Duration(seconds: 5),
      onNotSent: () => notSent = true,
    );
    return (answer, notSent);
  } catch (e) {
    return (e, notSent);
  } finally {
    client.close();
  }
}

void main() {
  test('a refused connection: not sent', () async {
    final server = await ServerSocket.bind('127.0.0.1', 0);
    final port = server.port;
    await server.close();
    for (final scheme in ['http', 'https']) {
      final (error, notSent) = await _fail('$scheme://127.0.0.1:$port/token');
      expect(error, isA<SocketException>());
      expect(notSent, isTrue, reason: scheme);
    }
  });

  test('a server that does not speak TLS: not sent', () async {
    final server = await ServerSocket.bind('127.0.0.1', 0);
    server.listen((s) {
      s.listen((_) => s.destroy(), onError: (_) {});
      s.write('plain text');
    });
    final (error, notSent) = await _fail(
      'https://127.0.0.1:${server.port}/token',
    );
    expect(error, isA<TlsException>());
    expect(notSent, isTrue);
    await server.close();
  });

  for (final (name, wrap) in <(String, http.Client Function(http.Client)?)>[
    ('the default client', null),
    ('a client that sends a copy', (c) => _CopyingClient(c, finalizes: false)),
    (
      'a client that sends a copy and finalizes the original',
      (c) => _CopyingClient(c, finalizes: true),
    ),
    ('a client that sends a request of its own', _ReplacingClient.new),
  ]) {
    test(
      '$name, a server that reads the request and closes: no proof',
      () async {
        final server = await ServerSocket.bind('127.0.0.1', 0);
        final read = Completer<void>();
        server.listen((s) {
          s.listen((_) {
            if (!read.isCompleted) read.complete();
            s.destroy();
          }, onError: (_) {});
        });
        final (_, notSent) = await _fail(
          'http://127.0.0.1:${server.port}/token',
          wrap: wrap,
        );
        await read.future;
        expect(notSent, isFalse);
        await server.close();
      },
    );
  }
}

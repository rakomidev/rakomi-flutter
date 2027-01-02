import 'dart:async' show Completer, Future, Timer, TimeoutException, Zone;
import 'dart:convert' show jsonDecode, jsonEncode, utf8;
import 'dart:typed_data' show Uint8List;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:http/http.dart' as http;

/// Default total time one request to the issuer or the API may take (connect,
/// response and body). A hung server never holds the caller longer.
const Duration kDefaultRequestTimeout = Duration(seconds: 10);

/// Default total time of a refresh-token grant. Shorter than
/// [kDefaultRequestTimeout] so that the one retry after a transport failure
/// (see `refreshRetryOnceDeadline`, 8 s) still lands inside the window in
/// which the server keeps a lost rotation (10 s).
const Duration kDefaultRefreshTimeout = Duration(seconds: 6);

/// Knows whether the client can have sent it. A client that sends this request
/// calls [finalize] and reads the body; `IOClient` calls it before it connects
/// and reads only once the connection, TLS included, is ready. A client that
/// sends a copy instead reads [bodyBytes], or never calls [finalize].
class _ObservedRequest extends http.Request with http.Abortable {
  _ObservedRequest(super.method, super.url, {this.abortTrigger});

  @override
  final Future<void>? abortTrigger;

  bool _wasRead = false;

  /// `true` when the client took this request itself and never read the body.
  bool get notSent => finalized && !_wasRead;

  @override
  Uint8List get bodyBytes {
    _wasRead = true;
    return super.bodyBytes;
  }

  @override
  http.ByteStream finalize() {
    final readBefore = _wasRead;
    final body = super.finalize();
    _wasRead = readBefore;
    Stream<List<int>> observed() async* {
      _wasRead = true;
      yield* body;
    }

    return http.ByteStream(observed());
  }
}

/// One request that is really aborted on the time limit and on the caller's
/// cancellation, not merely abandoned: a `Future.timeout()` leaves the
/// request running, so a late answer (a refresh rotation) could still be
/// received after the caller was told it failed. The request is an
/// `http.Abortable` whose `abortTrigger` completes when [timeout] elapses
/// or when [abortTrigger] (the caller's cancellation) completes; the call
/// itself also ends at that moment.
///
/// Throws [TimeoutException] on the time limit and
/// `http.RequestAbortedException` on the caller's cancellation.
///
/// [onNotSent] is called before a transport error when the client took the
/// request and never read its body, so no part of it was sent. It is not called
/// for the two exceptions above.
Future<http.Response> sendAbortable(
  http.Client client,
  String method,
  Uri url, {
  Map<String, String>? headers,
  Object? body,
  required Duration timeout,
  Future<void>? abortTrigger,
  bool followRedirects = true,
  void Function()? onNotSent,
}) async {
  final abort = Completer<void>();
  var timedOut = false;
  final timer = Timer(timeout, () {
    timedOut = true;
    if (!abort.isCompleted) abort.complete();
  });
  abortTrigger?.then(
    (_) {
      if (!abort.isCompleted) abort.complete();
    },
    onError: (Object _) {
      if (!abort.isCompleted) abort.complete();
    },
  );

  final request = _ObservedRequest(method, url, abortTrigger: abort.future);
  request.followRedirects = followRedirects;
  if (headers != null) request.headers.addAll(headers);
  if (body is String) {
    request.body = body;
  } else if (body is Map<String, String>) {
    request.bodyFields = body;
  }

  // The call ends when the abort fires even if the client has not reacted yet.
  final ended = Completer<http.Response>();
  void endWithAbort() {
    if (ended.isCompleted) return;
    ended.completeError(
      timedOut
          ? TimeoutException('request timed out', timeout)
          : http.RequestAbortedException(url),
    );
  }

  abort.future.then((_) => endWithAbort());
  if (abort.isCompleted) endWithAbort();
  // A send that throws synchronously ends the call like any transport error.
  Future<http.StreamedResponse> sent;
  try {
    sent = client.send(request);
  } catch (e, st) {
    sent = Future<http.StreamedResponse>.error(e, st);
  }
  sent
      .then(http.Response.fromStream)
      .then(
        (r) {
          if (!ended.isCompleted) ended.complete(r);
        },
        onError: (Object e, StackTrace st) {
          if (ended.isCompleted) return;
          // The client's own abort error is reported as what caused it.
          if (e is http.RequestAbortedException && abort.isCompleted) {
            endWithAbort();
          } else {
            if (request.notSent) onNotSent?.call();
            ended.completeError(e, st);
          }
        },
      );
  try {
    return await ended.future;
  } finally {
    timer.cancel();
  }
}

/// Thin wrapper around `package:http` with:
///
/// - W3C Trace Context propagation (opt-in via `Zone.current[#traceparent]`,
///   no default behavior change).
/// - `User-Agent: rakomi_flutter/<version>` on iOS and Android. Not on the web:
///   the browser names itself there, and a header the page sets needs the
///   server's permission (CORS), which the API does not give for this one.
/// - The tenant's publishable key, as `X-API-Key`.
/// - JSON helpers + token redaction in error logs.
class RakomiHttpClient {
  RakomiHttpClient(
    this.inner, {
    required this.userAgent,
    this.publishableKey,
    this.requestTimeout = kDefaultRequestTimeout,
  });

  /// Total time per request; past it the call throws a [TimeoutException]
  /// (a transport failure, like any other network error).
  final Duration requestTimeout;

  final http.Client inner;
  final String userAgent;

  /// Tenant-scoped publishable key. The first-party auth routes are gated on it
  /// and read it from `X-API-Key`; a request without it is answered 401 before
  /// its body is considered.
  final String? publishableKey;

  Map<String, String> _baseHeaders(Map<String, String>? extra) {
    final h = <String, String>{
      if (!kIsWeb) 'User-Agent': userAgent,
      'Accept': 'application/json',
    };
    final key = publishableKey;
    if (key != null && key.isNotEmpty) h['X-API-Key'] = key;
    final traceparent = Zone.current[#traceparent];
    if (traceparent is String && traceparent.isNotEmpty) {
      h['traceparent'] = traceparent;
    }
    if (extra != null) h.addAll(extra);
    return h;
  }

  Future<http.Response> getJson(
    Uri url, {
    Map<String, String>? headers,
    Future<void>? abortTrigger,
  }) => sendAbortable(
    inner,
    'GET',
    url,
    headers: _baseHeaders(headers),
    timeout: requestTimeout,
    abortTrigger: abortTrigger,
  );

  Future<http.Response> postJson(
    Uri url,
    Map<String, Object?> body, {
    Map<String, String>? headers,
    Duration? timeout,
    Future<void>? abortTrigger,
    void Function()? onNotSent,
  }) {
    return sendAbortable(
      inner,
      'POST',
      url,
      headers: {..._baseHeaders(headers), 'Content-Type': 'application/json'},
      body: jsonEncodeBody(body),
      timeout: timeout ?? requestTimeout,
      abortTrigger: abortTrigger,
      onNotSent: onNotSent,
    );
  }

  Future<http.Response> postForm(
    Uri url,
    Map<String, String> body, {
    Map<String, String>? headers,
    Duration? timeout,
    Future<void>? abortTrigger,
    void Function()? onNotSent,
  }) {
    return sendAbortable(
      inner,
      'POST',
      url,
      headers: {
        ..._baseHeaders(headers),
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body,
      timeout: timeout ?? requestTimeout,
      abortTrigger: abortTrigger,
      onNotSent: onNotSent,
    );
  }

  static String jsonEncodeBody(Map<String, Object?> body) => jsonEncode(body);
}

/// Decode a JSON HTTP response body. Throws [FormatException] on invalid JSON.
Map<String, Object?> decodeJsonBody(http.Response r) {
  return jsonDecode(utf8.decode(r.bodyBytes)) as Map<String, Object?>;
}

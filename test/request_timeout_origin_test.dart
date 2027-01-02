// Requests to the issuer and the API are bounded by a total timeout (10 s by
// default, 6 s for a refresh-token grant), and the endpoints a discovery
// document names that receive a client secret, a code or a token — plus
// `jwks_uri` — must be on the origin the document was read from.

import 'dart:async';
import 'dart:convert';

import 'package:fake_async/fake_async.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/auth/refresh_failure.dart';
import 'package:rakomi_flutter/src/internal/http_client.dart';
import 'package:rakomi_flutter/src/internal/issuer_jwks.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';

import 'helpers/fake_adapter.dart';

const String _issuer = 'https://auth.example.test';
const String _tenant = 'acme';
const String _kRefreshKey = 'rakomi.v1.refresh_token.$_tenant';
const Duration _short = Duration(milliseconds: 80);

class _MemoryJwksStorage implements JwksStorage {
  final Map<String, String> _m = {};
  @override
  Future<String?> readKey(String key) async => _m[key];
  @override
  Future<void> writeKey(String key, String value) async => _m[key] = value;
  @override
  Future<void> deleteKey(String key) async => _m.remove(key);
}

http.Response _doc(Map<String, Object?> extra) => http.Response(
  jsonEncode(<String, Object?>{'issuer': _issuer, ...extra}),
  200,
  headers: <String, String>{'content-type': 'application/json'},
);

/// A request that never answers.
Future<http.Response> _hang() => Completer<http.Response>().future;

RakomiAuth _auth(
  http_test.MockClient client,
  FakeRakomiNativeAdapter adapter, {
  Duration? requestTimeout = _short,
}) {
  adapter.mockClient = client;
  return RakomiAuth(
    tenantId: _tenant,
    publishableKey: 'pk_test',
    apiBaseUrl: _issuer,
    issuer: _issuer,
    audience: 'pk_test_demo',
    adapter: adapter,
    clientId: 'client_1',
    requestTimeout: requestTimeout,
    jwksCache: JwksCache(
      tenantId: _tenant,
      jwksUrl: Uri.parse('$_issuer/jwks'),
      storage: _MemoryJwksStorage(),
      httpClient: client,
    ),
  );
}

/// Records the request it was sent and reports an abort the way
/// `package:http` clients do; a body held back until [answerLate].
class _AbortAwareClient extends http.BaseClient {
  _AbortAwareClient({required this.onAbort});
  final void Function() onAbort;
  http.BaseRequest? request;
  bool lateAnswerDelivered = false;
  final Completer<http.StreamedResponse> _answer =
      Completer<http.StreamedResponse>();

  void answerLate() {
    if (_answer.isCompleted) return;
    _answer.complete(
      http.StreamedResponse(const Stream<List<int>>.empty(), 200),
    );
  }

  @override
  Future<http.StreamedResponse> send(http.BaseRequest r) {
    request = r;
    if (r is http.Abortable) {
      r.abortTrigger?.then((_) {
        onAbort();
        if (!_answer.isCompleted) {
          _answer.completeError(http.RequestAbortedException(r.url));
        }
      });
    }
    return _answer.future.then((v) {
      lateAnswerDelivered = true;
      return v;
    });
  }
}

class _ThrowingClient extends http.BaseClient {
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      throw StateError('send threw');
}

void main() {
  group('request timeout', () {
    test('defaults: 10 seconds, 6 for a refresh-token grant', () {
      expect(kDefaultRequestTimeout, const Duration(seconds: 10));
      expect(kDefaultRefreshTimeout, const Duration(seconds: 6));
      // The one retry after a lost refresh answer must fit its deadline.
      expect(kDefaultRefreshTimeout < refreshRetryOnceDeadline, isTrue);
      final c = RakomiHttpClient(
        http_test.MockClient((_) async => http.Response('', 200)),
        userAgent: 'x',
      );
      expect(c.requestTimeout, const Duration(seconds: 10));
    });

    test('a hung server throws TimeoutException from every helper', () async {
      final c = RakomiHttpClient(
        http_test.MockClient((_) => _hang()),
        userAgent: 'x',
        requestTimeout: _short,
      );
      final url = Uri.parse('$_issuer/oauth/token');
      await expectLater(
        c.postForm(url, {'a': 'b'}),
        throwsA(isA<TimeoutException>()),
      );
      await expectLater(
        c.postJson(url, {'a': 'b'}),
        throwsA(isA<TimeoutException>()),
      );
      await expectLater(c.getJson(url), throwsA(isA<TimeoutException>()));
    });

    test(
      'the time limit really aborts the request (late answer cannot land)',
      () async {
        final aborted = Completer<void>();
        final client = _AbortAwareClient(onAbort: aborted.complete);
        final c = RakomiHttpClient(
          client,
          userAgent: 'x',
          requestTimeout: _short,
        );
        await expectLater(
          c.postForm(Uri.parse('$_issuer/oauth/token'), {'a': 'b'}),
          throwsA(isA<TimeoutException>()),
        );
        await aborted.future.timeout(const Duration(seconds: 2));
        expect(client.request!.method, 'POST');
        expect(client.request, isA<http.Abortable>());
        // The answer the server finally sends is not received by anyone.
        client.answerLate();
        await Future<void>.delayed(const Duration(milliseconds: 20));
        expect(client.lateAnswerDelivered, isFalse);
      },
    );

    test('a send that throws at once is a transport error, not an escape', () {
      final c = RakomiHttpClient(
        _ThrowingClient(),
        userAgent: 'x',
        requestTimeout: const Duration(seconds: 30),
      );
      return expectLater(
        c.getJson(Uri.parse('$_issuer/v1/x')),
        throwsA(isA<StateError>()),
      );
    });

    test(
      'caller cancellation aborts the request with RequestAbortedException',
      () async {
        final aborted = Completer<void>();
        final client = _AbortAwareClient(onAbort: aborted.complete);
        final c = RakomiHttpClient(
          client,
          userAgent: 'x',
          requestTimeout: const Duration(seconds: 30),
        );
        final cancel = Completer<void>();
        final f = c.getJson(
          Uri.parse('$_issuer/v1/x'),
          abortTrigger: cancel.future,
        );
        cancel.complete();
        await expectLater(f, throwsA(isA<http.RequestAbortedException>()));
        await aborted.future.timeout(const Duration(seconds: 2));
      },
    );

    test('a hung token endpoint fails the code exchange with a '
        'TimeoutException instead of hanging', () async {
      final adapter = FakeRakomiNativeAdapter();
      final auth = _auth(
        http_test.MockClient((r) async {
          if (r.url.path.contains('.well-known')) {
            return _doc({'token_endpoint': '$_issuer/oauth/token'});
          }
          return _hang();
        }),
        adapter,
      );
      await expectLater(
        auth
            .exchangeAuthorizationCode(<String, String>{
              'grant_type': 'authorization_code',
              'code': 'c',
            })
            .timeout(const Duration(seconds: 5)),
        throwsA(isA<TimeoutException>()),
      );
      auth.dispose();
    });

    test(
      'a hung discovery document is discovery_unavailable (network)',
      () async {
        final adapter = FakeRakomiNativeAdapter();
        final auth = _auth(http_test.MockClient((_) => _hang()), adapter);
        await expectLater(
          auth
              .issuerEndpoint('token_endpoint')
              .timeout(const Duration(seconds: 5)),
          throwsA(
            isA<SdkError>()
                .having((e) => e.code, 'code', SdkErrorCode.networkError)
                .having((e) => e.errorMessage, 'msg', 'discovery_unavailable'),
          ),
        );
        auth.dispose();
      },
    );

    test(
      'a hung refresh is retried once with the same token like a '
      'transport failure; a second hang is refresh_outcome_unknown',
      () async {
        final adapter = FakeRakomiNativeAdapter();
        var refreshCalls = 0;
        final auth = _auth(
          http_test.MockClient((r) async {
            if (r.url.path == '/v1/auth/refresh') {
              refreshCalls++;
              return _hang();
            }
            return http.Response('{}', 200);
          }),
          adapter,
        );
        final events = <AuthEvent>[];
        auth.events.listen(events.add);
        await adapter.storageWrite(_kRefreshKey, 'rt_stored');
        await auth
            .refreshTokens()
            .catchError((Object _) => null)
            .timeout(const Duration(seconds: 5));
        expect(refreshCalls, 2);
        expect(auth.authState, isA<AuthStateUnauthenticated>());
        expect(
          events.map((e) => e.errorMessage),
          contains('refresh_outcome_unknown'),
        );
        auth.dispose();
      },
    );

    for (final (label, wallStep, monotonicStep) in [
      (
        'the wall clock is set back',
        const Duration(minutes: -1),
        const Duration(milliseconds: 8001),
      ),
      (
        'the monotonic clock stands still',
        const Duration(milliseconds: 8001),
        Duration.zero,
      ),
    ]) {
      test('no retry past the 8 s deadline when $label', () async {
        final adapter = FakeRakomiNativeAdapter();
        var refreshCalls = 0;
        var wall = DateTime.utc(2026);
        var monotonic = Duration.zero;
        final auth = _auth(
          http_test.MockClient((r) async {
            if (r.url.path == '/v1/auth/refresh') {
              refreshCalls++;
              wall = wall.add(wallStep);
              monotonic += monotonicStep;
              return http.Response('{}', 500);
            }
            return http.Response('{}', 200);
          }),
          adapter,
        );
        auth.refreshTimer = () => startRefreshTimer(
          wallClock: () => wall,
          monotonicClock: () => monotonic,
        );
        final events = <AuthEvent>[];
        auth.events.listen(events.add);
        await adapter.storageWrite(_kRefreshKey, 'rt_stored');
        await auth
            .refreshTokens()
            .catchError((Object _) => null)
            .timeout(const Duration(seconds: 5));
        expect(refreshCalls, 1);
        expect(
          events.map((e) => e.errorMessage),
          contains('refresh_outcome_unknown'),
        );
        auth.dispose();
      });
    }

    test('with no caller value a refresh times out after 6 s and its retry '
        'is sent inside the 8 s deadline', () {
      fakeAsync((async) {
        final adapter = FakeRakomiNativeAdapter();
        var refreshCalls = 0;
        final auth = _auth(
          http_test.MockClient((r) async {
            if (r.url.path == '/v1/auth/refresh') {
              refreshCalls++;
              return _hang();
            }
            return http.Response('{}', 200);
          }),
          adapter,
          requestTimeout: null,
        );
        adapter.storageWrite(_kRefreshKey, 'rt_stored');
        var done = false;
        auth.refreshTokens().then((_) => done = true);
        async.elapse(const Duration(seconds: 5));
        expect(refreshCalls, 1);
        async.elapse(const Duration(seconds: 2));
        expect(refreshCalls, 2);
        expect(done, isFalse);
        async.elapse(const Duration(seconds: 6));
        expect(done, isTrue);
        auth.dispose();
      });
    });

    test('a caller timeout above 6 s is capped to 6 s for a refresh, so its '
        'retry is sent inside the 8 s deadline', () {
      fakeAsync((async) {
        final adapter = FakeRakomiNativeAdapter();
        var refreshCalls = 0;
        final auth = _auth(
          http_test.MockClient((r) async {
            if (r.url.path == '/v1/auth/refresh') {
              refreshCalls++;
              return _hang();
            }
            return http.Response('{}', 200);
          }),
          adapter,
          requestTimeout: const Duration(seconds: 30),
        );
        adapter.storageWrite(_kRefreshKey, 'rt_stored');
        auth.refreshTokens().then((_) {});
        async.elapse(const Duration(seconds: 5));
        expect(refreshCalls, 1);
        async.elapse(const Duration(seconds: 2));
        expect(refreshCalls, 2);
        auth.dispose();
      });
    });

    test('a caller timeout below 6 s applies to a refresh as given', () {
      fakeAsync((async) {
        final adapter = FakeRakomiNativeAdapter();
        var refreshCalls = 0;
        final auth = _auth(
          http_test.MockClient((r) async {
            if (r.url.path == '/v1/auth/refresh') {
              refreshCalls++;
              return _hang();
            }
            return http.Response('{}', 200);
          }),
          adapter,
          requestTimeout: const Duration(seconds: 2),
        );
        adapter.storageWrite(_kRefreshKey, 'rt_stored');
        auth.refreshTokens().then((_) {});
        async.elapse(const Duration(seconds: 3));
        expect(refreshCalls, 2);
        auth.dispose();
      });
    });

    test('a hung key set is a transport failure of the JwksCache', () async {
      final cache = JwksCache(
        tenantId: _tenant,
        jwksUrl: Uri.parse('$_issuer/jwks'),
        requestTimeout: _short,
        storage: _MemoryJwksStorage(),
        httpClient: http_test.MockClient((_) => _hang()),
      );
      await expectLater(cache.getKeys(), throwsA(isA<TimeoutException>()));
    });
  });

  group('discovery endpoints stay on the document origin', () {
    Future<Map<String, Object?>> resolve(Map<String, Object?> extra) =>
        resolveIssuerMetadata(
          _issuer,
          http_test.MockClient((_) async => _doc(extra)),
        );

    test(
      'same-origin endpoints are accepted (default port equals none)',
      () async {
        final doc = await resolve({
          'token_endpoint': '$_issuer/oauth/token',
          'revocation_endpoint': 'https://AUTH.example.test:443/oauth/revoke',
          'jwks_uri': '$_issuer/jwks',
          'device_authorization_endpoint': '$_issuer/oauth/device',
          'backchannel_authentication_endpoint': '$_issuer/oauth/bc',
        });
        expect(doc['token_endpoint'], '$_issuer/oauth/token');
      },
    );

    for (final name in const [
      'token_endpoint',
      'revocation_endpoint',
      'jwks_uri',
      'device_authorization_endpoint',
      'backchannel_authentication_endpoint',
      'introspection_endpoint',
      'pushed_authorization_request_endpoint',
    ]) {
      for (final other in const [
        'https://evil.example.test/x',
        'https://auth.example.test:8443/x',
        'http://localhost:3001/x',
      ]) {
        test('$name on $other is refused', () async {
          await expectLater(resolve({name: other}), throwsFormatException);
        });
      }
    }

    test('end_session_endpoint and authorization_endpoint may be on another '
        'origin (the prod accounts host)', () async {
      final doc = await resolve({
        'end_session_endpoint': 'https://accounts.example.test/logout',
        'authorization_endpoint': 'https://accounts.example.test/authorize',
      });
      expect(
        doc['end_session_endpoint'],
        'https://accounts.example.test/logout',
      );
    });

    test('an off-origin revocation_endpoint refuses the whole document, and '
        'every token-carrying endpoint is in the pinned set', () async {
      await expectLater(
        resolve({'revocation_endpoint': 'https://evil.example.test/revoke'}),
        throwsFormatException,
      );
      // A document with an off-origin endpoint that gets no credentials is
      // not what the pin is about: userinfo / end_session are not asserted.
    });

    test('a refused token_endpoint is discovery_untrusted and nothing is '
        'sent to it', () async {
      final adapter = FakeRakomiNativeAdapter();
      final sent = <Uri>[];
      final auth = _auth(
        http_test.MockClient((r) async {
          sent.add(r.url);
          return _doc({'token_endpoint': 'https://evil.example.test/token'});
        }),
        adapter,
        requestTimeout: null,
      );
      final result = await auth.exchangeAuthorizationCode(<String, String>{
        'grant_type': 'authorization_code',
        'code': 'c',
      });
      expect(result.response, isNull);
      expect(result.error?.errorMessage, 'discovery_untrusted');
      expect(result.error?.code, SdkErrorCode.invalidConfig);
      expect(sent.where((u) => u.host == 'evil.example.test'), isEmpty);
      auth.dispose();
    });

    test(
      'a jwks_uri on another origin is refused when resolving keys',
      () async {
        await expectLater(
          resolveIssuerJwksUri(
            _issuer,
            http_test.MockClient(
              (_) async => _doc({'jwks_uri': 'https://keys.example.test/jwks'}),
            ),
          ),
          throwsFormatException,
        );
      },
    );

    test(
      'for a platform issuer the origin is the configured base URL',
      () async {
        final fetched = <Uri>[];
        final doc = await resolveIssuerMetadata(
          'http://localhost:3001/t/x',
          http_test.MockClient((r) async {
            fetched.add(r.url);
            return http.Response(
              jsonEncode(<String, Object?>{
                'issuer': 'http://localhost:3001/t/x',
                'token_endpoint': 'http://127.0.0.1:4000/oauth/token',
              }),
              200,
            );
          }),
          discoveryOrigin: Uri.parse('http://127.0.0.1:4000'),
        );
        expect(fetched.first.port, 4000);
        expect(doc['token_endpoint'], 'http://127.0.0.1:4000/oauth/token');
      },
    );

    const productionShaped = <String, Object?>{
      'issuer': 'https://api.example.com',
      'authorization_endpoint': 'https://accounts.example.com/authorize',
      'token_endpoint': 'https://api.example.com/oauth/token',
      'revocation_endpoint': 'https://api.example.com/oauth/revoke',
      'jwks_uri': 'https://api.example.com/.well-known/jwks.json',
      'device_authorization_endpoint':
          'https://api.example.com/oauth/device/code',
      'backchannel_authentication_endpoint':
          'https://api.example.com/oauth/bc-authorize',
      'registration_endpoint': 'https://api.example.com/oauth/register',
      'userinfo_endpoint': 'https://api.example.com/oauth/userinfo',
      'end_session_endpoint': 'https://accounts.example.com/logout',
    };

    test(
      'production-shaped discovery document (api + accounts hosts) parses',
      () async {
        final doc = await resolveIssuerMetadata(
          'https://api.example.com',
          http_test.MockClient(
            (_) async => http.Response(jsonEncode(productionShaped), 200),
          ),
        );
        expect(
          doc['authorization_endpoint'],
          'https://accounts.example.com/authorize',
        );
        expect(
          doc['end_session_endpoint'],
          'https://accounts.example.com/logout',
        );
        expect(doc['token_endpoint'], 'https://api.example.com/oauth/token');
        expect(
          doc['revocation_endpoint'],
          'https://api.example.com/oauth/revoke',
        );
        expect(
          doc['jwks_uri'],
          'https://api.example.com/.well-known/jwks.json',
        );
      },
    );

    test(
      'production-shaped discovery document (api + accounts hosts) yields the api jwks_uri',
      () async {
        final jwks = await resolveIssuerJwksUri(
          'https://api.example.com',
          http_test.MockClient(
            (_) async => http.Response(jsonEncode(productionShaped), 200),
          ),
        );
        expect(
          jwks.toString(),
          'https://api.example.com/.well-known/jwks.json',
        );
      },
    );
  });
}

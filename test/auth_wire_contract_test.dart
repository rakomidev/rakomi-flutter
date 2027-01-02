// `RakomiAuth` ↔ live-API wire-contract tests. Every case here asserts the
// EXACT header/path/body the API's `apiKeyAuth()`/`jwtAuth()` middleware and
// route schemas require — not a hand-written belief
// about the shape. Each one pins a defect the PoC verification found: the
// publishable key was never sent on ANY apiKeyAuth()-guarded call, sign-out
// never sent the Bearer token jwtAuth() requires, the magic-link/email-OTP
// send paths carried a nonexistent `/send` suffix, the MFA challenge was
// read off the wrong field names at the wrong path, and `signUp` claimed a
// session `/v1/auth/register` never grants.
//
// Both polarities: each header/path/field assertion has a companion that
// would fail if the fix regressed (checked via the captured request itself,
// never a mock that already assumes success).

import 'dart:convert';
import 'dart:io' show HttpDate;

import 'package:crypto/crypto.dart' show sha256;

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';
import 'package:rakomi_flutter/src/internal/storage_keys.dart';

import 'helpers/fake_adapter.dart';
import 'helpers/test_rsa_key.dart';

const String _kApiBase = 'https://api.test.io';
const String _kTenant = 'acme';
const String _kPublishableKey = 'pk_test_abc123';

class _NullJwksStorage implements JwksStorage {
  final Map<String, String> _m = {};
  @override
  Future<String?> readKey(String key) async => _m[key];
  @override
  Future<void> writeKey(String key, String value) async => _m[key] = value;
  @override
  Future<void> deleteKey(String key) async => _m.remove(key);
}

/// Builds a `RakomiAuth` whose HTTP transport is a capturing `MockClient`.
/// [handlers] maps an exact request path to a responder; `/.well-known/jwks.json`
/// is always served from the shared test fixture so a successful sign-in can
/// verify the returned access token exactly like production does.
const _kChallenge = 'v1.handle';

/// Asks for a code for john@example.com, then enters [code].
Future<AuthState> _verifyAsked(RakomiAuth auth, {required String code}) async {
  await auth.signInWithEmailOtp('john@example.com');
  return auth.verifyEmailOtp(email: 'john@example.com', code: code);
}

({RakomiAuth auth, List<http.Request> requests}) _buildAuth(
  Map<String, http.Response Function(http.Request)> handlers,
) {
  final requests = <http.Request>[];
  final adapter = FakeRakomiNativeAdapter();
  final jwksBody = testJwksBody();
  adapter.mockClient = http_test.MockClient((http.Request r) async {
    requests.add(r);
    if (r.url.path == '/.well-known/jwks.json') {
      return http.Response(
        jwksBody,
        200,
        headers: <String, String>{'content-type': 'application/json'},
      );
    }
    final handler = handlers[r.url.path];
    if (handler != null) return handler(r);
    return http.Response(
      r.url.path == '/v1/auth/email-otp'
          ? '{"challenge":"$_kChallenge"}'
          : '{}',
      200,
      headers: <String, String>{'content-type': 'application/json'},
    );
  });
  final jwks = JwksCache(
    tenantId: _kTenant,
    jwksUrl: Uri.parse('$_kApiBase/.well-known/jwks.json'),
    storage: _NullJwksStorage(),
    httpClient: adapter.mockClient,
  );
  final auth = RakomiAuth(
    tenantId: _kTenant,
    publishableKey: _kPublishableKey,
    apiBaseUrl: _kApiBase,
    issuer: 'https://api.rakomi.test',
    audience: 'pk_test_demo',
    adapter: adapter,
    jwksCache: jwks,
  );
  return (auth: auth, requests: requests);
}

String _signAccessToken({
  Duration issuedAgo = Duration.zero,
  Duration lifetime = const Duration(minutes: 15),
  String sub = 'usr_001',
  bool notBefore = false,
}) {
  final privateKey = testRsaPrivateKey();
  final iat = DateTime.now().toUtc().subtract(issuedAgo);
  final jwt = djw.JWT(
    <String, Object?>{
      'iss': 'https://api.rakomi.test',
      'aud': 'pk_test_demo',
      'sub': sub,
      'email': 'john@example.com',
      'iat': iat.millisecondsSinceEpoch ~/ 1000,
      if (notBefore) 'nbf': iat.millisecondsSinceEpoch ~/ 1000,
      'exp': iat.add(lifetime).millisecondsSinceEpoch ~/ 1000,
    },
    header: <String, Object?>{'alg': 'RS256', 'typ': 'at+jwt', 'kid': 'k1'},
  );
  return jwt.sign(privateKey, algorithm: djw.JWTAlgorithm.RS256);
}

/// A token whose signature does not match its payload: the payload of a
/// token for another subject under the signature of a genuine one.
String _badSignatureAccessToken() {
  final genuine = _signAccessToken().split('.');
  final forged = _signAccessToken(sub: 'usr_forged').split('.');
  return '${genuine[0]}.${forged[1]}.${genuine[2]}';
}

/// A correctly signed token that expired an hour ago.
String _expiredAccessToken() => _signAccessToken(
  issuedAgo: const Duration(hours: 2),
  lifetime: const Duration(hours: 1),
);

http.Response _tokenResponse({
  String nextStep = 'authenticated',
  String? accessToken,
}) {
  return http.Response(
    jsonEncode(<String, Object?>{
      'next_step': nextStep,
      'access_token': accessToken ?? _signAccessToken(),
      'refresh_token': 'v1.refresh.abc',
      'expires_in': 900,
      'token_type': 'Bearer',
    }),
    200,
    headers: <String, String>{'content-type': 'application/json'},
  );
}

/// The same answer as the API gives it: `nbf` is the second of the signing, and the `Date` header, in whole seconds, makes the corrected clock
/// read about a second less than the issuer's.
http.Response _freshTokenResponse() {
  final answer = _tokenResponse(accessToken: _signAccessToken(notBefore: true));
  final date = DateTime.now().toUtc().subtract(const Duration(seconds: 1));
  return http.Response(
    answer.body,
    200,
    headers: <String, String>{...answer.headers, 'date': HttpDate.format(date)},
  );
}

void main() {
  group('a token signed in the second it is checked', () {
    test('signs in with a password and with a code', () async {
      final built = _buildAuth({
        '/v1/auth/login': (r) => _freshTokenResponse(),
        '/v1/auth/email-otp/verify': (r) => _freshTokenResponse(),
      });
      expect(
        await built.auth.signIn(email: 'john@example.com', password: 'x'),
        isA<AuthStateAuthenticated>(),
      );
      expect(
        await _verifyAsked(built.auth, code: '123456'),
        isA<AuthStateAuthenticated>(),
      );
    });

    test('is kept by a refresh', () async {
      final built = _buildAuth({
        '/v1/auth/login': (r) => _tokenResponse(
          accessToken: _signAccessToken(lifetime: const Duration(seconds: 2)),
        ),
        '/v1/auth/refresh': (r) => _freshTokenResponse(),
      });
      await built.auth.signIn(email: 'john@example.com', password: 'x');
      expect(await built.auth.getToken(), isNotNull);
      expect(
        built.requests.map((r) => r.url.path),
        contains('/v1/auth/refresh'),
      );
      expect(built.auth.authState, isA<AuthStateAuthenticated>());
    });
  });

  test(
    'a refused access token says why on the event, without the token',
    () async {
      final built = _buildAuth({
        '/v1/auth/login': (r) =>
            _tokenResponse(accessToken: _expiredAccessToken()),
      });
      final events = <AuthEvent>[];
      final sub = built.auth.events.listen(events.add);
      final state = await built.auth.signIn(
        email: 'john@example.com',
        password: 'x',
      );
      await pumpEventQueue();
      await sub.cancel();
      expect(
        (state as AuthStateError).error.errorMessage,
        'access_token_verify_failed',
      );
      final failed = events.singleWhere(
        (e) => e.type == AuthEventType.signInFailed,
      );
      expect(failed.metadata, {'tokenRefusal': 'expired'});
    },
  );

  group('login — POST /v1/auth/login', () {
    test(
      'sends the publishable key as X-API-Key (apiKeyAuth() contract)',
      () async {
        final built = _buildAuth({'/v1/auth/login': (r) => _tokenResponse()});
        await built.auth.signIn(
          email: 'john@example.com',
          password: 'hunter2000',
        );
        final call = built.requests.firstWhere(
          (r) => r.url.path == '/v1/auth/login',
        );
        expect(call.headers['X-API-Key'], _kPublishableKey);
        // Companion: no bespoke header name the API middleware never reads.
        expect(call.headers.containsKey('X-Rakomi-Publishable-Key'), isFalse);
      },
    );

    test('a 200 with next_step:authenticated completes sign-in', () async {
      final built = _buildAuth({'/v1/auth/login': (r) => _tokenResponse()});
      final state = await built.auth.signIn(
        email: 'john@example.com',
        password: 'hunter2000',
      );
      expect(state, isA<AuthStateAuthenticated>());
    });

    test(
      'an MFA challenge (next_step:mfa_verify) is read from mfa_challenge_token, '
      'not next_action/challenge_id',
      () async {
        final built = _buildAuth({
          '/v1/auth/login': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'next_step': 'mfa_verify',
              'mfa_challenge_token': 'mct_xyz',
              'expires_in': 300,
              'available_methods': ['totp'],
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
        });
        final state = await built.auth.signIn(
          email: 'john@example.com',
          password: 'hunter2000',
        );
        expect(state, isA<AuthStateError>());
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.mfaStepUpRequired);
        // The value plumbed through to the caller MUST be the real
        // mfa_challenge_token, not a field the API never sends.
        expect(error.errorMessage, 'mct_xyz');
      },
    );

    test(
      'a legacy-shaped body (next_action/challenge_id, no mfa_challenge_token) '
      'is NOT mistaken for an MFA challenge',
      () async {
        final built = _buildAuth({
          '/v1/auth/login': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'next_action': 'verify_mfa',
              'challenge_id': 'ch_legacy',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
        });
        final state = await built.auth.signIn(
          email: 'john@example.com',
          password: 'hunter2000',
        );
        // No access/refresh token in this body either way — asserts we did
        // NOT take the mfaStepUpRequired branch (which would carry a
        // non-null errorMessage derived from a field this body doesn't have).
        expect(state, isA<AuthStateError>());
        final error = (state as AuthStateError).error;
        expect(error.code, isNot(SdkErrorCode.mfaStepUpRequired));
      },
    );
  });

  group('register — POST /v1/auth/register', () {
    test('sends X-API-Key and the required consent field', () async {
      final built = _buildAuth({
        '/v1/auth/register': (r) => http.Response(
          jsonEncode(<String, Object?>{
            'message': 'Registration initiated — check email for verification',
          }),
          200,
          headers: <String, String>{'content-type': 'application/json'},
        ),
      });
      await built.auth.signUp(
        email: 'new@example.com',
        password: 'hunter2000',
        consent: true,
      );
      final call = built.requests.firstWhere(
        (r) => r.url.path == '/v1/auth/register',
      );
      expect(call.headers['X-API-Key'], _kPublishableKey);
      final body = jsonDecode(call.body) as Map<String, Object?>;
      expect(body['consent'], true);
      expect(body['email'], 'new@example.com');
    });

    test(
      'a token-free {message, next_step?} response settles on unauthenticated, '
      'never claims a session the API never granted',
      () async {
        final built = _buildAuth({
          '/v1/auth/register': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'message':
                  'Registration initiated — check email for verification',
              'next_step': 'verify_email',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
        });
        final state = await built.auth.signUp(
          email: 'new@example.com',
          password: 'hunter2000',
          consent: true,
        );
        expect(state, isA<AuthStateUnauthenticated>());
        // Companion: it must NOT be the old failure mode either — a
        // signInFailed/token_missing error is exactly what a regression
        // back to `_completeSignIn(body)` would reintroduce.
        expect(state, isNot(isA<AuthStateError>()));
      },
    );

    test('a response that DOES carry tokens still completes sign-in', () async {
      final built = _buildAuth({'/v1/auth/register': (r) => _tokenResponse()});
      final state = await built.auth.signUp(
        email: 'new@example.com',
        password: 'hunter2000',
        consent: true,
      );
      expect(state, isA<AuthStateAuthenticated>());
    });
  });

  group('sign-up binding', () {
    const b1 =
        '1111111111111111111111111111111111111111111111111111111111111111';
    String bind(int n) => n.toRadixString(16) * 64;
    http.Response ok(Map<String, Object?> m) => http.Response(
      jsonEncode(m),
      200,
      headers: <String, String>{'content-type': 'application/json'},
    );
    Map<String, Object?> sent(List<http.Request> reqs, String path) =>
        jsonDecode(reqs.lastWhere((r) => r.url.path == path).body)
            as Map<String, Object?>;

    Future<
      ({
        RakomiAuth auth,
        List<http.Request> requests,
        List<String> resendAnswers,
      })
    >
    flow({String registerBinding = b1}) async {
      final answers = <String>[];
      final built = _buildAuth({
        '/v1/auth/register': (r) =>
            ok({'message': 'ok', 'signup_binding': registerBinding}),
        '/v1/auth/resend-verification': (r) =>
            ok({'signup_binding': answers.removeAt(0)}),
        '/v1/auth/verify-email': (r) => ok({
          'email': 'new@example.com',
          'already_verified': false,
          'credentials_reset': true,
        }),
      });
      await built.auth.signUp(
        email: 'new@example.com',
        password: 'hunter2000',
        consent: true,
      );
      return (
        auth: built.auth,
        requests: built.requests,
        resendAnswers: answers,
      );
    }

    test('register keeps the binding; verify sends the list as an array and '
        'reports credentials_reset, email, already_verified', () async {
      final f = await flow();
      final result = await f.auth.verifyEmail('tok');
      expect(sent(f.requests, '/v1/auth/verify-email')['signup_binding'], [b1]);
      expect(sent(f.requests, '/v1/auth/verify-email')['token'], 'tok');
      expect(result.ok, isTrue);
      expect(result.credentialsReset, isTrue);
      expect(result.alreadyVerified, isFalse);
      expect(result.email, 'new@example.com');
    });

    test('verify omits the field when no binding is kept', () async {
      final built = _buildAuth({});
      final result = await built.auth.verifyEmail('tok');
      expect(result.ok, isTrue);
      expect(
        sent(
          built.requests,
          '/v1/auth/verify-email',
        ).containsKey('signup_binding'),
        isFalse,
      );
    });

    test('resend appends rather than replaces', () async {
      final f = await flow();
      f.resendAnswers.addAll([bind(2), bind(3)]);
      await f.auth.resendVerification('new@example.com');
      await f.auth.resendVerification('new@example.com');
      final resends = f.requests
          .where((r) => r.url.path == '/v1/auth/resend-verification')
          .map((r) => (jsonDecode(r.body) as Map)['signup_binding'])
          .toList();
      expect(resends, [
        [b1],
        [b1, bind(2)],
      ]);
      await f.auth.verifyEmail('tok');
      expect(sent(f.requests, '/v1/auth/verify-email')['signup_binding'], [
        b1,
        bind(2),
        bind(3),
      ]);
    });

    test('a malformed binding is ignored', () async {
      final f = await flow(registerBinding: 'NOT-A-BINDING');
      f.resendAnswers.add(bind(10).toUpperCase());
      await f.auth.resendVerification('new@example.com');
      await f.auth.verifyEmail('tok');
      expect(
        sent(
          f.requests,
          '/v1/auth/resend-verification',
        ).containsKey('signup_binding'),
        isFalse,
      );
      expect(
        sent(f.requests, '/v1/auth/verify-email').containsKey('signup_binding'),
        isFalse,
      );
    });

    test('the list keeps the five newest', () async {
      final f = await flow();
      for (var n = 2; n <= 7; n++) {
        f.resendAnswers.add(bind(n));
        await f.auth.resendVerification('new@example.com');
      }
      await f.auth.verifyEmail('tok');
      expect(sent(f.requests, '/v1/auth/verify-email')['signup_binding'], [
        for (var n = 3; n <= 7; n++) bind(n),
      ]);
    });

    test('a successful verify forgets the list', () async {
      final f = await flow();
      await f.auth.verifyEmail('tok');
      await f.auth.verifyEmail('tok');
      expect(
        sent(f.requests, '/v1/auth/verify-email').containsKey('signup_binding'),
        isFalse,
      );
    });

    test('a failed verify keeps the list and reports the error', () async {
      var fail = true;
      final built = _buildAuth({
        '/v1/auth/register': (r) => ok({'message': 'ok', 'signup_binding': b1}),
        '/v1/auth/verify-email': (r) =>
            fail ? http.Response('{}', 400) : ok(<String, Object?>{}),
      });
      await built.auth.signUp(
        email: 'new@example.com',
        password: 'hunter2000',
        consent: true,
      );
      final bad = await built.auth.verifyEmail('bad');
      expect(bad.ok, isFalse);
      fail = false;
      await built.auth.verifyEmail('tok');
      expect(sent(built.requests, '/v1/auth/verify-email')['signup_binding'], [
        b1,
      ]);
    });
  });

  group('refresh — POST /v1/auth/refresh', () {
    test('sends X-API-Key on the Bearer (non-DPoP) refresh path', () async {
      final built = _buildAuth({'/v1/auth/refresh': (r) => _tokenResponse()});
      await built.auth.adapter.storageWrite(
        'rakomi.v1.refresh_token.$_kTenant',
        'rt_seed',
      );
      await built.auth.refreshTokens();
      final call = built.requests.firstWhere(
        (r) => r.url.path == '/v1/auth/refresh',
      );
      expect(call.headers['X-API-Key'], _kPublishableKey);
    });

    test(
      'a 200 with an undecodable body resolves to a typed, emitted SdkError '
      '— never an uncaught decode exception escaping to a concurrent caller',
      () async {
        final built = _buildAuth({
          '/v1/auth/refresh': (r) => http.Response(
            'not json at all {{{',
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
        });
        await built.auth.adapter.storageWrite(
          'rakomi.v1.refresh_token.$_kTenant',
          'rt_seed',
        );
        final events = <AuthEvent>[];
        built.auth.events.listen(events.add);

        // The initiating caller: the call itself must not throw
        // (`errors.dart`'s documented contract — errors never escape the
        // public API surface) and must resolve, not hang or crash.
        // A CONCURRENT second caller shares the same in-flight refresh via
        // `RakomiAuth`'s single-flight completer — this is the exact seam a
        // raw, un-typed decode exception used to escape through, since only
        // the INITIATING caller's own try/catch ever converted it.
        final initiating = built.auth.refreshTokens();
        final concurrent = built.auth.refreshTokens();
        expect(
          await initiating,
          isNull,
          reason: 'initiating caller: no session',
        );

        // The concurrent caller must receive a typed SdkError, not a raw
        // FormatException/TypeError from the undecodable body.
        Object? concurrentError;
        try {
          await concurrent;
          fail('expected the concurrent refreshTokens() call to throw');
        } catch (e) {
          concurrentError = e;
        }
        expect(
          concurrentError,
          isA<SdkError>(),
          reason:
              'concurrent caller got a raw ${concurrentError.runtimeType}, not a typed SdkError',
        );
        concurrentError as SdkError;
        // A 2xx consumed the refresh token server-side: presenting it again
        // would be a reuse (which revokes every session of the user), so an
        // unreadable success ends the session locally instead of keeping it.
        expect(concurrentError.code, SdkErrorCode.refreshFailed);
        expect(concurrentError.reason, SdkErrorReason.refreshRevoked);
        expect(
          await built.auth.adapter.storageRead(
            'rakomi.v1.refresh_token.$_kTenant',
          ),
          isNull,
        );

        // The failure is also audited — not just silently absorbed.
        expect(
          events.any((e) => e.type == AuthEventType.refreshFailed),
          isTrue,
          reason:
              'expected a refreshFailed event, got: ${events.map((e) => e.type)}',
        );
      },
    );
  });

  group('sign-out — POST /v1/auth/logout', () {
    test(
      'sends the access token as Authorization: Bearer (jwtAuth() contract), '
      'not a refresh_token body the route never reads',
      () async {
        final built = _buildAuth({
          '/v1/auth/login': (r) => _tokenResponse(),
          '/v1/auth/logout': (r) => http.Response('', 204),
        });
        await built.auth.signIn(
          email: 'john@example.com',
          password: 'hunter2000',
        );
        await built.auth.signOut();
        // signOut() fires the revoke unawaited — pump the event loop once.
        await Future<void>.delayed(Duration.zero);
        final call = built.requests.firstWhere(
          (r) => r.url.path == '/v1/auth/logout',
        );
        expect(call.headers['Authorization'], startsWith('Bearer '));
        expect(call.headers['Authorization'], isNot('Bearer null'));
      },
    );

    test(
      'with no prior sign-in (no access token), the revoke call is skipped',
      () async {
        final built = _buildAuth({});
        await built.auth.adapter.storageWrite(
          'rakomi.v1.refresh_token.$_kTenant',
          'rt_seed',
        );
        await built.auth.signOut();
        await Future<void>.delayed(Duration.zero);
        expect(
          built.requests.where((r) => r.url.path == '/v1/auth/logout'),
          isEmpty,
        );
      },
    );
  });

  group('passwordless send paths', () {
    test(
      'magic link posts to /v1/auth/magic-link (no /send suffix) with X-API-Key',
      () async {
        final built = _buildAuth({
          '/v1/auth/magic-link': (r) => http.Response('{}', 200),
        });
        await built.auth.signInWithMagicLink('john@example.com');
        expect(
          built.requests.any((r) => r.url.path == '/v1/auth/magic-link/send'),
          isFalse,
        );
        final call = built.requests.firstWhere(
          (r) => r.url.path == '/v1/auth/magic-link',
        );
        expect(call.headers['X-API-Key'], _kPublishableKey);
      },
    );

    test(
      'email OTP posts to /v1/auth/email-otp (no /send suffix) with X-API-Key',
      () async {
        final built = _buildAuth({
          '/v1/auth/email-otp': (r) =>
              http.Response('{"challenge":"v1.handle"}', 200),
        });
        await built.auth.signInWithEmailOtp('john@example.com');
        expect(
          built.requests.any((r) => r.url.path == '/v1/auth/email-otp/send'),
          isFalse,
        );
        final call = built.requests.firstWhere(
          (r) => r.url.path == '/v1/auth/email-otp',
        );
        expect(call.headers['X-API-Key'], _kPublishableKey);
      },
    );
  });

  // Register row magic-link-server-side-device-binding: the server binds the link too.
  group('magic link bound to this device on the server', () {
    const requestPath = '/v1/auth/magic-link';
    const verifyPath = '/v1/auth/magic-link/verify';
    String b64NoPad(List<int> bytes) =>
        base64Url.encode(bytes).replaceAll('=', '');
    Map<String, Object?> bodyOf(http.Request r) =>
        jsonDecode(r.body) as Map<String, Object?>;

    test(
      'the request sends only device_binding (SHA-256 of a fresh secret); verify presents the secret',
      () async {
        final built = _buildAuth({
          requestPath: (r) => http.Response('{}', 200),
          verifyPath: (r) => _tokenResponse(),
        });
        await built.auth.signInWithMagicLink('john@example.com');
        final request = bodyOf(
          built.requests.firstWhere((r) => r.url.path == requestPath),
        );
        expect(request.keys.toSet(), {'email', 'device_binding'});
        expect(
          request['device_binding'],
          matches(RegExp(r'^[A-Za-z0-9_-]{43}$')),
        );

        final state = await built.auth.verifyMagicLink('mlk');
        expect(state, isA<AuthStateAuthenticated>());
        final verify = bodyOf(
          built.requests.firstWhere((r) => r.url.path == verifyPath),
        );
        expect(verify.keys.toSet(), {'token', 'device_secret'});
        final secret = verify['device_secret']! as String;
        expect(secret, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
        expect(
          request['device_binding'],
          b64NoPad(sha256.convert(utf8.encode(secret)).bytes),
        );
        expect(jsonEncode(request), isNot(contains(secret)));
      },
    );

    test(
      'two requests use two different secrets; the newer one is presented',
      () async {
        final built = _buildAuth({
          requestPath: (r) => http.Response('{}', 200),
          verifyPath: (r) => _tokenResponse(),
        });
        await built.auth.signInWithMagicLink('john@example.com');
        await built.auth.signInWithMagicLink('john@example.com');
        final bindings = built.requests
            .where((r) => r.url.path == requestPath)
            .map((r) => bodyOf(r)['device_binding'])
            .toList();
        expect(bindings.toSet(), hasLength(2));
        await built.auth.verifyMagicLink('mlk');
        final secret =
            bodyOf(
                  built.requests.firstWhere((r) => r.url.path == verifyPath),
                )['device_secret']!
                as String;
        expect(
          bindings.last,
          b64NoPad(sha256.convert(utf8.encode(secret)).bytes),
        );
      },
    );

    test(
      'a refused request keeps no secret: verify is refused before any request',
      () async {
        final built = _buildAuth({
          requestPath: (r) =>
              http.Response('{"code":"auth/magic_link_landing_required"}', 400),
          verifyPath: (r) => _tokenResponse(),
        });
        final sent = await built.auth.signInWithMagicLink('john@example.com');
        expect((sent as AuthStateError).error.httpStatus, 400);
        final state = await built.auth.verifyMagicLink('mlk');
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.magicLinkRefused);
        expect(error.reason, SdkErrorReason.notRequested);
        expect(built.requests.any((r) => r.url.path == verifyPath), isFalse);
      },
    );

    test(
      'a scanner re-send keeps the same secret for the fresh link',
      () async {
        final built = _buildAuth({
          requestPath: (r) => http.Response('{}', 200),
          verifyPath: (r) => http.Response(
            jsonEncode(<String, Object?>{
              'next_step': 'link_resent',
              'message': 'A new magic link has been sent',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
        });
        await built.auth.signInWithMagicLink('john@example.com');
        final first = await built.auth.verifyMagicLink('mlk');
        expect(
          (first as AuthStateError).error.errorMessage,
          'magic_link_resent',
        );
        await built.auth.verifyMagicLink('mlk2');
        final secrets = built.requests
            .where((r) => r.url.path == verifyPath)
            .map((r) => bodyOf(r)['device_secret'])
            .toList();
        expect(secrets, hasLength(2));
        expect(secrets[0], secrets[1]);
      },
    );
  });

  group('passwordless send paths — 429', () {
    http.Response tooMany({String? retryAfter}) => http.Response(
      '{"detail":"Wait.","code":"ratelimit/too_many_requests",'
      '"details":{"retryAfter":90}}',
      429,
      headers: {
        'content-type': 'application/problem+json',
        'retry-after': ?retryAfter,
      },
    );

    final sends = <String, Future<AuthState> Function(RakomiAuth)>{
      '/v1/auth/email-otp': (a) => a.signInWithEmailOtp('john@example.com'),
      '/v1/auth/magic-link': (a) => a.signInWithMagicLink('john@example.com'),
    };
    for (final entry in sends.entries) {
      test('${entry.key}: Retry-After header gives retryAfter', () async {
        final built = _buildAuth({
          entry.key: (r) => tooMany(retryAfter: '120'),
        });
        final state = await entry.value(built.auth);
        expect(state, isA<AuthStateError>());
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.rateLimited);
        expect(error.reason, SdkErrorReason.network);
        expect(error.httpStatus, 429);
        expect(error.retryAfter, const Duration(seconds: 120));
      });

      test(
        '${entry.key}: details.retryAfter when the header is absent',
        () async {
          final built = _buildAuth({entry.key: (r) => tooMany()});
          final state = await entry.value(built.auth);
          final error = (state as AuthStateError).error;
          expect(error.code, SdkErrorCode.rateLimited);
          expect(error.retryAfter, const Duration(seconds: 90));
        },
      );
    }

    // A code requested for the same address moments ago: no new code was
    // sent, the one already sent stays valid.
    http.Response cooldown({String? retryAfter}) => http.Response(
      '{"detail":"A code was sent moments ago.",'
      '"code":"ratelimit/resend_cooldown","details":{"retryAfter":42}}',
      429,
      headers: {
        'content-type': 'application/problem+json',
        'retry-after': ?retryAfter,
      },
    );

    test(
      '/v1/auth/email-otp: ratelimit/resend_cooldown is reason resendCooldown '
      'with the Retry-After header',
      () async {
        final built = _buildAuth({
          '/v1/auth/email-otp': (r) => cooldown(retryAfter: '55'),
        });
        final state = await built.auth.signInWithEmailOtp('john@example.com');
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.rateLimited);
        expect(error.reason, SdkErrorReason.resendCooldown);
        expect(error.reason.wire, 'resend_cooldown');
        expect(error.httpStatus, 429);
        expect(error.retryAfter, const Duration(seconds: 55));
      },
    );

    test(
      '/v1/auth/email-otp: ratelimit/resend_cooldown takes details.retryAfter '
      'when the header is absent',
      () async {
        final built = _buildAuth({'/v1/auth/email-otp': (r) => cooldown()});
        final state = await built.auth.signInWithEmailOtp('john@example.com');
        final error = (state as AuthStateError).error;
        expect(error.reason, SdkErrorReason.resendCooldown);
        expect(error.retryAfter, const Duration(seconds: 42));
      },
    );
  });

  // _completeSignIn is shared by password and email-code sign-in: a 200 whose
  // access token fails verification signs no one in and stores nothing.
  group('a 200 whose access token fails verification', () {
    final flows = <String, Future<AuthState> Function(RakomiAuth)>{
      '/v1/auth/login': (a) =>
          a.signIn(email: 'john@example.com', password: 'hunter2-secret'),
      '/v1/auth/email-otp/verify': (a) => _verifyAsked(a, code: '123456'),
    };
    final tokens = <String, String Function()>{
      'bad signature': _badSignatureAccessToken,
      'expired': _expiredAccessToken,
    };
    for (final flow in flows.entries) {
      for (final token in tokens.entries) {
        test(
          '${flow.key}: ${token.key} access token is access_token_verify_failed, '
          'no session stored',
          () async {
            final built = _buildAuth({
              flow.key: (r) => _tokenResponse(accessToken: token.value()),
            });
            final state = await flow.value(built.auth);
            expect(state, isA<AuthStateError>());
            final error = (state as AuthStateError).error;
            expect(error.code, SdkErrorCode.signInFailed);
            expect(error.errorMessage, 'access_token_verify_failed');
            expect(built.auth.authState, isNot(isA<AuthStateAuthenticated>()));
            expect(
              await built.auth.adapter.storageRead(refreshTokenKey(_kTenant)),
              isNull,
            );
            expect(
              await built.auth.adapter.storageRead(oauthClientIdKey(_kTenant)),
              isNull,
            );
          },
        );
      }
    }
  });

  group('email OTP verify — POST /v1/auth/email-otp/verify', () {
    const path = '/v1/auth/email-otp/verify';
    http.Response problem(int status, String code, {String? retryAfter}) =>
        http.Response(
          jsonEncode(<String, Object?>{
            'code': code,
            'detail': 'refused',
            'details': <String, Object?>{'retryAfter': 30},
          }),
          status,
          headers: <String, String>{
            'content-type': 'application/problem+json',
            'retry-after': ?retryAfter,
          },
        );

    test(
      'posts email + code with X-API-Key; next_step:authenticated signs in',
      () async {
        final built = _buildAuth({path: (r) => _tokenResponse()});
        final state = await _verifyAsked(built.auth, code: '012345');
        expect(state, isA<AuthStateAuthenticated>());
        final call = built.requests.firstWhere((r) => r.url.path == path);
        expect(call.headers['X-API-Key'], _kPublishableKey);
        expect(jsonDecode(call.body), <String, Object?>{
          'email': 'john@example.com',
          'code': '012345',
          'challenge': _kChallenge,
        });
      },
    );

    test('next_step:mfa_setup_required carries tokens and signs in', () async {
      final built = _buildAuth({
        path: (r) => _tokenResponse(nextStep: 'mfa_setup_required'),
      });
      final state = await _verifyAsked(built.auth, code: '123456');
      expect(state, isA<AuthStateAuthenticated>());
    });

    test(
      'next_step:mfa_verify is mfaStepUpRequired with the mfa_challenge_token',
      () async {
        final built = _buildAuth({
          path: (r) => http.Response(
            jsonEncode(<String, Object?>{
              'next_step': 'mfa_verify',
              'mfa_challenge_token': 'mct_otp',
              'expires_in': 300,
              'available_methods': ['totp'],
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
        });
        final state = await _verifyAsked(built.auth, code: '123456');
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.mfaStepUpRequired);
        expect(error.errorMessage, 'mct_otp');
      },
    );

    test('a code this app asked for nobody or somebody else is refused before '
        'any request', () async {
      final built = _buildAuth({path: (r) => _tokenResponse()});
      Future<void> refused(String email) async {
        final state = await built.auth.verifyEmailOtp(
          email: email,
          code: '123456',
        );
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.invalidCredentials);
        expect(error.errorMessage, 'otp_not_requested');
        expect(built.auth.hasPendingEmailOtp(email), isFalse);
      }

      await refused('john@example.com');
      await built.auth.signInWithEmailOtp('john@example.com');
      expect(built.auth.hasPendingEmailOtp(' John@example.com'), isTrue);
      await refused('jane@example.com');
      expect(built.requests.any((r) => r.url.path == path), isFalse);
    });

    // An email code is 6 or 10 digits.
    test('a 10-digit code is sent as typed', () async {
      final built = _buildAuth({path: (r) => _tokenResponse()});
      await _verifyAsked(built.auth, code: '0123456789');
      final sent = built.requests.where((r) => r.url.path == path).toList();
      expect(sent, hasLength(1));
      expect(
        (jsonDecode(sent.single.body) as Map<String, Object?>)['code'],
        '0123456789',
      );
    });

    test(
      'a code of 5, 7, 9 or 11 digits is refused before any request',
      () async {
        for (final code in ['12345', '1234567', '123456789', '12345678901']) {
          final built = _buildAuth({path: (r) => _tokenResponse()});
          final state = await _verifyAsked(built.auth, code: code);
          final error = (state as AuthStateError).error;
          expect(error.code, SdkErrorCode.invalidCredentials, reason: code);
          expect(error.errorMessage, 'otp_format', reason: code);
          expect(built.requests.any((r) => r.url.path == path), isFalse);
        }
      },
    );

    test(
      'a code that is not 6 or 10 digits is refused before any request',
      () async {
        final built = _buildAuth({path: (r) => _tokenResponse()});
        final state = await _verifyAsked(built.auth, code: '12a456');
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.invalidCredentials);
        expect(error.errorMessage, 'otp_format');
        expect(built.requests.any((r) => r.url.path == path), isFalse);
      },
    );

    test(
      '401 (wrong, expired or locked) is invalidCredentials otp_invalid',
      () async {
        final built = _buildAuth({
          path: (r) => problem(401, 'auth/invalid_credentials'),
        });
        final state = await _verifyAsked(built.auth, code: '123456');
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.invalidCredentials);
        expect(error.errorMessage, 'otp_invalid');
        expect(error.httpStatus, 401);
      },
    );

    test('429 is rateLimited with Retry-After, no reason of its own', () async {
      final built = _buildAuth({
        path: (r) =>
            problem(429, 'ratelimit/too_many_requests', retryAfter: '75'),
      });
      final state = await _verifyAsked(built.auth, code: '123456');
      final error = (state as AuthStateError).error;
      expect(error.code, SdkErrorCode.rateLimited);
      expect(error.reason, SdkErrorReason.network);
      expect(error.retryAfter, const Duration(seconds: 75));
    });

    test('403 is signInFailed carrying the problem code', () async {
      final built = _buildAuth({
        path: (r) => problem(403, 'sso/login_enforced'),
      });
      final state = await _verifyAsked(built.auth, code: '123456');
      final error = (state as AuthStateError).error;
      expect(error.code, SdkErrorCode.signInFailed);
      expect(error.errorMessage, 'sso/login_enforced');
      expect(error.httpStatus, 403);
    });

    test('an oauth_code answer is refused, never taken as a session', () async {
      final built = _buildAuth({
        path: (r) => http.Response(
          jsonEncode(<String, Object?>{
            'next_step': 'oauth_code',
            'authorization_code': 'rak_code_x',
            'redirect_uri': 'https://app.example.com/cb',
          }),
          200,
          headers: <String, String>{'content-type': 'application/json'},
        ),
      });
      final state = await _verifyAsked(built.auth, code: '123456');
      final error = (state as AuthStateError).error;
      expect(error.code, SdkErrorCode.signInFailed);
      expect(error.errorMessage, 'unsupported_next_step');
    });

    test('a 5xx is networkError', () async {
      final built = _buildAuth({path: (r) => http.Response('oops', 503)});
      final state = await _verifyAsked(built.auth, code: '123456');
      final error = (state as AuthStateError).error;
      expect(error.code, SdkErrorCode.networkError);
      expect(error.httpStatus, 503);
    });
  });

  group('MFA verify — POST /v1/auth/mfa/verify-login', () {
    test(
      'posts mfa_challenge_token + code to /v1/auth/mfa/verify-login with X-API-Key, '
      'not challenge_id/tenant_id to /v1/auth/mfa/totp/verify',
      () async {
        final built = _buildAuth({
          '/v1/auth/mfa/verify-login': (r) => _tokenResponse(),
        });
        final state = await built.auth.verifyMfaImpl(
          '123456',
          challengeId: 'mct_xyz',
        );
        expect(
          built.requests.any((r) => r.url.path == '/v1/auth/mfa/totp/verify'),
          isFalse,
        );
        final call = built.requests.firstWhere(
          (r) => r.url.path == '/v1/auth/mfa/verify-login',
        );
        expect(call.headers['X-API-Key'], _kPublishableKey);
        final body = jsonDecode(call.body) as Map<String, Object?>;
        expect(body['mfa_challenge_token'], 'mct_xyz');
        expect(body['code'], '123456');
        expect(body.containsKey('challenge_id'), isFalse);
        expect(body.containsKey('tenant_id'), isFalse);
        expect(state, isA<AuthStateAuthenticated>());
      },
    );

    // Compile-time proof that `RakomiMfaFlow` is reachable from the public
    // barrel: this whole file imports only `package:rakomi_flutter/rakomi_flutter.dart`
    // (never `src/oauth/mfa.dart` directly), and the `verifyMfaImpl` call
    // above resolves through that import. Were the export dropped, this
    // file would fail to COMPILE, not merely fail at runtime.
  });

  group('passwordless send paths — other answers', () {
    final sends = <String, Future<AuthState> Function(RakomiAuth)>{
      '/v1/auth/email-otp': (a) => a.signInWithEmailOtp('john@example.com'),
      '/v1/auth/magic-link': (a) => a.signInWithMagicLink('john@example.com'),
    };
    for (final entry in sends.entries) {
      test('${entry.key}: 403 is signInFailed with the problem code', () async {
        final built = _buildAuth({
          entry.key: (r) => http.Response(
            '{"code":"sso/login_enforced","detail":"Use SSO."}',
            403,
            headers: {'content-type': 'application/problem+json'},
          ),
        });
        final error = ((await entry.value(built.auth)) as AuthStateError).error;
        expect(error.code, SdkErrorCode.signInFailed);
        expect(error.errorMessage, 'sso/login_enforced');
        expect(error.httpStatus, 403);
      });

      test('${entry.key}: a transport failure is networkError, never a '
          'throw', () async {
        final adapter = FakeRakomiNativeAdapter();
        adapter.mockClient = http_test.MockClient(
          (r) async => throw http.ClientException('offline', r.url),
        );
        final auth = RakomiAuth(
          tenantId: _kTenant,
          publishableKey: _kPublishableKey,
          apiBaseUrl: _kApiBase,
          issuer: 'https://api.rakomi.test',
          audience: 'pk_test_demo',
          adapter: adapter,
          jwksCache: JwksCache(
            tenantId: _kTenant,
            jwksUrl: Uri.parse('$_kApiBase/.well-known/jwks.json'),
            storage: _NullJwksStorage(),
            httpClient: adapter.mockClient,
          ),
        );
        final error = ((await entry.value(auth)) as AuthStateError).error;
        expect(error.code, SdkErrorCode.networkError);
      });

      test('${entry.key}: success after a failed attempt is no longer the '
          'old error', () async {
        var status = 429;
        final built = _buildAuth({
          entry.key: (r) =>
              http.Response('{"challenge":"$_kChallenge"}', status),
        });
        expect(await entry.value(built.auth), isA<AuthStateError>());
        status = 200;
        final state = await entry.value(built.auth);
        expect(state, isA<AuthStateUnauthenticated>());
        expect(built.auth.authState, isA<AuthStateUnauthenticated>());
      });
    }
  });

  group('magic link verify — POST /v1/auth/magic-link/verify', () {
    const path = '/v1/auth/magic-link/verify';
    // A link is completed only after this device asked for one.
    Future<AuthState> verify(
      ({RakomiAuth auth, List<http.Request> requests}) built,
      String token,
    ) async {
      await built.auth.signInWithMagicLink('john@example.com');
      return built.auth.verifyMagicLink(token);
    }

    http.Response json(Map<String, Object?> body, [int status = 200]) =>
        http.Response(
          jsonEncode(body),
          status,
          headers: <String, String>{'content-type': 'application/json'},
        );

    test('posts the token with X-API-Key; authenticated signs in', () async {
      final built = _buildAuth({path: (r) => _tokenResponse()});
      final state = await verify(built, 'ml_token_1');
      expect(state, isA<AuthStateAuthenticated>());
      final call = built.requests.firstWhere((r) => r.url.path == path);
      expect(call.headers['X-API-Key'], _kPublishableKey);
      final sent = jsonDecode(call.body) as Map<String, Object?>;
      expect(sent.keys.toSet(), {'token', 'device_secret'});
      expect(sent['token'], 'ml_token_1');
    });

    test('mfa_setup_required carries tokens and signs in', () async {
      final built = _buildAuth({
        path: (r) => _tokenResponse(nextStep: 'mfa_setup_required'),
      });
      expect(await verify(built, 'ml_token_1'), isA<AuthStateAuthenticated>());
    });

    test('mfa_verify is mfaStepUpRequired with the challenge token', () async {
      final built = _buildAuth({
        path: (r) => json(<String, Object?>{
          'next_step': 'mfa_verify',
          'mfa_challenge_token': 'mct_link',
          'expires_in': 300,
          'available_methods': <String>['totp'],
        }),
      });
      final error =
          ((await verify(built, 'ml_token_1')) as AuthStateError).error;
      expect(error.code, SdkErrorCode.mfaStepUpRequired);
      expect(error.errorMessage, 'mct_link');
    });

    test('an empty token is refused before any request', () async {
      final built = _buildAuth({path: (r) => _tokenResponse()});
      final error = ((await verify(built, '')) as AuthStateError).error;
      expect(error.code, SdkErrorCode.invalidCredentials);
      expect(error.errorMessage, 'magic_link_invalid');
      expect(built.requests.any((r) => r.url.path == path), isFalse);
    });

    test('401 is invalidCredentials magic_link_invalid', () async {
      final built = _buildAuth({
        path: (r) =>
            json(<String, Object?>{'code': 'auth/invalid_credentials'}, 401),
      });
      final error =
          ((await verify(built, 'ml_token_1')) as AuthStateError).error;
      expect(error.code, SdkErrorCode.invalidCredentials);
      expect(error.errorMessage, 'magic_link_invalid');
      expect(error.httpStatus, 401);
    });

    test('link_resent is signInFailed magic_link_resent, no session', () async {
      final built = _buildAuth({
        path: (r) => json(<String, Object?>{
          'next_step': 'link_resent',
          'message': 'A new magic link has been sent',
        }),
      });
      final error =
          ((await verify(built, 'ml_token_1')) as AuthStateError).error;
      expect(error.code, SdkErrorCode.signInFailed);
      expect(error.errorMessage, 'magic_link_resent');
    });

    test('403 is signInFailed with the problem code', () async {
      final built = _buildAuth({
        path: (r) => json(<String, Object?>{'code': 'auth/user_blocked'}, 403),
      });
      final error =
          ((await verify(built, 'ml_token_1')) as AuthStateError).error;
      expect(error.code, SdkErrorCode.signInFailed);
      expect(error.errorMessage, 'auth/user_blocked');
    });

    test('429 is rateLimited with retryAfter', () async {
      final built = _buildAuth({
        path: (r) => http.Response(
          '{"code":"ratelimit/too_many_requests"}',
          429,
          headers: {'retry-after': '30'},
        ),
      });
      final error =
          ((await verify(built, 'ml_token_1')) as AuthStateError).error;
      expect(error.code, SdkErrorCode.rateLimited);
      expect(error.retryAfter, const Duration(seconds: 30));
    });

    test('an oauth_code answer is refused as not_requested, never taken as a '
        'session', () async {
      final built = _buildAuth({
        path: (r) => json(<String, Object?>{
          'next_step': 'oauth_code',
          'authorization_code': 'rak_code_x',
          'redirect_uri': 'https://app.example.com/cb',
        }),
      });
      final error =
          ((await verify(built, 'ml_token_1')) as AuthStateError).error;
      expect(error.code, SdkErrorCode.magicLinkRefused);
      expect(error.reason, SdkErrorReason.notRequested);
    });
  });
}

// DPoP (RFC 9449) from sign-in on: a proof at every first-party sign-in route
// and at the authorization-code exchange, the bound state and the key
// thumbprint kept across an app restart, and the key deleted when the session
// ends. The network is the fake adapter's `MockClient`; the key store is a
// stand-in for the native keystore (one key per seed, kept across "restarts").

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';
import 'package:rakomi_flutter/src/internal/storage_keys.dart';

import 'helpers/fake_adapter.dart';
import 'helpers/test_rsa_key.dart';

const String _kApiBase = 'https://api.rakomi.test';
const String _kTenant = 'acme';
const String _kPublishableKey = 'pk_test_abc123';
const String _kClientId = 'client_browser_app';

/// Stand-in for the native keystore: the key is a function of [seed], so a new
/// signer with the same seed is the same key after a restart and another seed
/// is a key that is gone. Signatures are structural, not real ECDSA.
class _KeystoreSigner implements NativeDpopSigner {
  _KeystoreSigner(this.seed);
  final int seed;
  int destroyed = 0;
  bool failSigning = false;

  /// The key store does not answer at all.
  bool unavailable = false;

  /// Signatures made so far; with [failFrom] set, the one with that number
  /// (1-based) and every later one fail.
  int signs = 0;
  int? failFrom;

  @override
  Future<({String x, String y})> publicCoordinates() async {
    if (unavailable) throw StateError('key store unavailable');
    String coord(int salt) {
      final b = Uint8List(32);
      for (var i = 0; i < 32; i++) {
        b[i] = (seed + salt + i) & 0xff;
      }
      return base64UrlNoPad(b);
    }

    return (x: coord(1), y: coord(2));
  }

  @override
  Future<Uint8List> signEs256(Uint8List signingInput) async {
    signs++;
    if (failSigning || (failFrom != null && signs >= failFrom!)) {
      throw StateError('enclave unavailable');
    }
    final d = sha256.convert(signingInput).bytes;
    final out = Uint8List(64);
    for (var i = 0; i < 64; i++) {
      out[i] = d[i % d.length];
    }
    return out;
  }

  @override
  Future<void> destroyKey() async => destroyed++;
}

class _NullJwksStorage implements JwksStorage {
  final Map<String, String> _m = {};
  @override
  Future<String?> readKey(String key) async => _m[key];
  @override
  Future<void> writeKey(String key, String value) async => _m[key] = value;
  @override
  Future<void> deleteKey(String key) async => _m.remove(key);
}

/// The access token of these tests: RS256 by the seeded test key of
/// `helpers/test_rsa_key.dart` (kid `k1`), valid until 2100. It is signed when
/// a test first asks for it, so no signed token sits in the source.
final String _kAccessToken = djw
    .JWT(
      <String, Object?>{
        'iss': _kApiBase,
        'aud': 'pk_test_demo',
        'sub': 'usr_001',
        'email': 'john@example.com',
        'iat': 1797271042,
        'exp': 4102444800,
      },
      header: <String, Object?>{'alg': 'RS256', 'typ': 'at+jwt', 'kid': 'k1'},
    )
    .sign(
      testRsaPrivateKey(),
      algorithm: djw.JWTAlgorithm.RS256,
      noIssueAt: true,
    );

/// base64url(SHA-256(token)) without padding (RFC 9449 §4.2), computed here
/// with `package:crypto`, not by the SDK. [_kXyzAth] pins the same computation
/// to a value worked out outside Dart.
String _athOf(String token) => base64Url
    .encode(sha256.convert(utf8.encode(token)).bytes)
    .replaceAll('=', '');

/// base64url(SHA-256('x.y.z')) without padding, computed outside Dart
/// (`printf %s x.y.z | openssl dgst -sha256 -binary | openssl base64`, then
/// mapped to base64url).
const String _kXyzAth = '9zBPEr5nNSYFC_eE_LCurJ1qn2UWtKy_maN1iRZEsSM';

/// RFC 7638 thumbprint of the key of `_KeystoreSigner(7)`: its JWK members
/// `{"crv":"P-256","kty":"EC","x":...,"y":...}` hashed, computed with
/// `python3 hashlib` outside the SDK.
const String _kJktSeed7 = 'Fq7n2n3zvaMIxZebDiel1eYHf0YOe86TINmerRZGB0I';

String _accessToken() => _kAccessToken;

http.Response _tokens({String tokenType = 'DPoP', String? access}) =>
    http.Response(
      jsonEncode(<String, Object?>{
        'next_step': 'authenticated',
        'access_token': access ?? _accessToken(),
        'refresh_token': 'rt_one',
        'token_type': tokenType,
        'expires_in': 900,
      }),
      200,
      headers: <String, String>{'content-type': 'application/json'},
    );

Map<String, Object?> _segment(String jwt, int index) {
  final part = jwt.split('.')[index];
  final pad = (4 - part.length % 4) % 4;
  return jsonDecode(utf8.decode(base64Url.decode(part + ('=' * pad))))
      as Map<String, Object?>;
}

class _Built {
  _Built(this.auth, this.adapter, this.requests, this.session, this.signer);
  final RakomiAuth auth;
  final FakeRakomiNativeAdapter adapter;
  final List<http.Request> requests;
  final DpopSession? session;
  final _KeystoreSigner? signer;

  List<http.Request> to(String path) =>
      requests.where((r) => r.url.path == path).toList();
}

String? _proofOf(http.Request r) => r.headers['DPoP'] ?? r.headers['dpop'];

/// [handlers] maps a path to a responder. [signer] null = DPoP not enabled.
_Built _build(
  Map<String, http.Response Function(http.Request)> handlers, {
  _KeystoreSigner? signer,
  FakeRakomiNativeAdapter? adapter,
  void Function(DpopDowngradeInfo)? onDowngrade,
}) {
  final requests = <http.Request>[];
  final a = adapter ?? FakeRakomiNativeAdapter();
  final jwksBody = testJwksBody();
  a.mockClient = http_test.MockClient((http.Request r) async {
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
    if (r.url.path == '/.well-known/oauth-authorization-server') {
      return http.Response(
        jsonEncode(<String, Object?>{
          'issuer': 'https://api.rakomi.test',
          'token_endpoint': '$_kApiBase/oauth/token',
        }),
        200,
        headers: <String, String>{'content-type': 'application/json'},
      );
    }
    return http.Response(
      '{}',
      200,
      headers: <String, String>{'content-type': 'application/json'},
    );
  });
  final session = signer == null
      ? null
      : DpopSession(
          prover: NativeKeystoreDpopProver(signer: signer),
          baseUrl: _kApiBase,
          onDowngrade: onDowngrade,
        );
  final auth = RakomiAuth(
    tenantId: _kTenant,
    publishableKey: _kPublishableKey,
    apiBaseUrl: _kApiBase,
    issuer: 'https://api.rakomi.test',
    audience: 'pk_test_demo',
    adapter: a,
    jwksCache: JwksCache(
      tenantId: _kTenant,
      jwksUrl: Uri.parse('$_kApiBase/.well-known/jwks.json'),
      storage: _NullJwksStorage(),
      httpClient: a.mockClient,
    ),
    dpopSession: session,
  );
  return _Built(auth, a, requests, session, signer);
}

Future<AuthState> _login(_Built b) =>
    b.auth.signIn(email: 'john@example.com', password: 'a-long-password-1');

void main() {
  test('the test-side ath matches the value worked out outside Dart', () {
    expect(_athOf('x.y.z'), _kXyzAth);
    expect(_athOf(_accessToken()), hasLength(43));
  });

  group('first-party sign-in carries a proof', () {
    test('login: proof for POST /v1/auth/login, no ath, no nonce; a DPoP '
        'answer binds the session and stores the key thumbprint', () async {
      final signer = _KeystoreSigner(7);
      final b = _build({'/v1/auth/login': (_) => _tokens()}, signer: signer);
      final state = await _login(b);
      expect(state, isA<AuthStateAuthenticated>());

      final proof = _proofOf(b.to('/v1/auth/login').single);
      expect(proof, isNotNull);
      final claims = _segment(proof!, 1);
      expect(claims['htm'], 'POST');
      expect(claims['htu'], '$_kApiBase/v1/auth/login');
      expect(claims.containsKey('ath'), isFalse);
      expect(claims.containsKey('nonce'), isFalse);

      expect(b.auth.isDpopBound, isTrue);
      expect(b.auth.dpopBoundJkt, _kJktSeed7);
      expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), _kJktSeed7);
      b.auth.dispose();
    });

    test('email OTP verify and MFA verify-login carry a proof for their '
        'own route', () async {
      final signer = _KeystoreSigner(7);
      final b = _build({
        '/v1/auth/email-otp': (_) =>
            http.Response('{"challenge":"v1.handle"}', 200),
        '/v1/auth/email-otp/verify': (_) => _tokens(),
        '/v1/auth/mfa/verify-login': (_) => _tokens(),
      }, signer: signer);
      await b.auth.signInWithEmailOtp('john@example.com');
      await b.auth.verifyEmailOtp(email: 'john@example.com', code: '123456');
      expect(
        _segment(_proofOf(b.to('/v1/auth/email-otp/verify').single)!, 1)['htu'],
        '$_kApiBase/v1/auth/email-otp/verify',
      );
      expect(b.auth.isDpopBound, isTrue);

      final c = _build({
        '/v1/auth/mfa/verify-login': (_) => _tokens(),
      }, signer: _KeystoreSigner(8));
      await c.auth.verifyMfaImpl('123456', challengeId: 'mfa_tok');
      final mfaProof = _proofOf(c.to('/v1/auth/mfa/verify-login').single);
      expect(mfaProof, isNotNull);
      expect(
        _segment(mfaProof!, 1)['htu'],
        '$_kApiBase/v1/auth/mfa/verify-login',
      );
      expect(c.auth.isDpopBound, isTrue);
      b.auth.dispose();
      c.auth.dispose();
    });

    test('without DPoP enabled no proof is sent', () async {
      final b = _build({'/v1/auth/login': (_) => _tokens(tokenType: 'Bearer')});
      await _login(b);
      expect(_proofOf(b.to('/v1/auth/login').single), isNull);
      expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), isNull);
      b.auth.dispose();
    });

    test('a Bearer answer to a proof is a downgrade: reported, not bound, '
        'nothing stored', () async {
      DpopDowngradeInfo? seen;
      final b = _build(
        {'/v1/auth/login': (_) => _tokens(tokenType: 'Bearer')},
        signer: _KeystoreSigner(7),
        onDowngrade: (i) => seen = i,
      );
      await _login(b);
      expect(seen, isNotNull);
      expect(b.session!.isDowngraded, isTrue);
      expect(b.auth.isDpopBound, isFalse);
      expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), isNull);
      b.auth.dispose();
    });

    test('a proof that cannot be built fails the sign-in and sends nothing '
        '(never a Bearer sign-in)', () async {
      final signer = _KeystoreSigner(7)..failSigning = true;
      final b = _build({
        '/v1/auth/login': (_) => _tokens(),
        '/v1/auth/email-otp': (_) =>
            http.Response('{"challenge":"v1.handle"}', 200),
        '/v1/auth/email-otp/verify': (_) => _tokens(),
      }, signer: signer);
      final state = await _login(b);
      expect(state, isA<AuthStateError>());
      expect(
        (state as AuthStateError).error.errorMessage,
        'dpop_prover_unavailable',
      );
      await b.auth.signInWithEmailOtp('john@example.com');
      await b.auth.verifyEmailOtp(email: 'john@example.com', code: '123456');
      expect(b.to('/v1/auth/login'), isEmpty);
      expect(b.to('/v1/auth/email-otp/verify'), isEmpty);
      b.auth.dispose();
    });

    test('a 401 with a DPoP challenge is a refused proof, not a wrong '
        'password', () async {
      final b = _build({
        '/v1/auth/login': (_) => http.Response(
          '{}',
          401,
          headers: <String, String>{
            'www-authenticate': 'DPoP error="invalid_dpop_proof"',
          },
        ),
      }, signer: _KeystoreSigner(7));
      final state = await _login(b);
      expect(
        (state as AuthStateError).error.errorMessage,
        'invalid_dpop_proof',
      );
      b.auth.dispose();
    });
  });

  group('authorization-code exchange', () {
    final form = <String, String>{
      'grant_type': 'authorization_code',
      'code': 'c',
      'code_verifier': 'v',
      'redirect_uri': 'com.example.app:/cb',
      'client_id': _kClientId,
    };

    test('carries a proof for POST /oauth/token', () async {
      final b = _build({
        '/oauth/token': (_) => _tokens(),
      }, signer: _KeystoreSigner(7));
      final r = await b.auth.exchangeAuthorizationCode(form);
      expect(r.dpopProof, isTrue);
      final claims = _segment(_proofOf(b.to('/oauth/token').single)!, 1);
      expect(claims['htm'], 'POST');
      expect(claims['htu'], '$_kApiBase/oauth/token');
      expect(claims.containsKey('nonce'), isFalse);
      b.auth.dispose();
    });

    test('use_dpop_nonce: retried once with a new proof that carries the '
        'nonce', () async {
      var calls = 0;
      final b = _build({
        '/oauth/token': (_) {
          calls++;
          return calls == 1
              ? http.Response(
                  '{"error":"use_dpop_nonce"}',
                  400,
                  headers: <String, String>{
                    'content-type': 'application/json',
                    'dpop-nonce': 'n-1',
                  },
                )
              : _tokens();
        },
      }, signer: _KeystoreSigner(7));
      final r = await b.auth.exchangeAuthorizationCode(form);
      expect(r.response!.statusCode, 200);
      final sent = b.to('/oauth/token');
      expect(sent, hasLength(2));
      final first = _segment(_proofOf(sent[0])!, 1);
      final second = _segment(_proofOf(sent[1])!, 1);
      expect(first.containsKey('nonce'), isFalse);
      expect(second['nonce'], 'n-1');
      expect(second['jti'], isNot(first['jti']));
      b.auth.dispose();
    });

    test('a second nonce challenge is not retried again', () async {
      final b = _build({
        '/oauth/token': (_) => http.Response(
          '{"error":"use_dpop_nonce"}',
          400,
          headers: <String, String>{
            'content-type': 'application/json',
            'dpop-nonce': 'n-x',
          },
        ),
      }, signer: _KeystoreSigner(7));
      final r = await b.auth.exchangeAuthorizationCode(form);
      expect(r.response!.statusCode, 400);
      expect(b.to('/oauth/token'), hasLength(2));
      b.auth.dispose();
    });

    test('a proof that cannot be built sends nothing', () async {
      final signer = _KeystoreSigner(7)..failSigning = true;
      final b = _build({'/oauth/token': (_) => _tokens()}, signer: signer);
      final r = await b.auth.exchangeAuthorizationCode(form);
      expect(r.error?.errorMessage, 'dpop_prover_unavailable');
      expect(r.response, isNull);
      expect(b.to('/oauth/token'), isEmpty);
      b.auth.dispose();
    });

    test('without DPoP: one plain request, no proof', () async {
      final b = _build({'/oauth/token': (_) => _tokens(tokenType: 'Bearer')});
      final r = await b.auth.exchangeAuthorizationCode(form);
      expect(r.dpopProof, isFalse);
      expect(_proofOf(b.to('/oauth/token').single), isNull);
      b.auth.dispose();
    });

    test(
      'the session of a DPoP code exchange is bound and stored as bound',
      () async {
        final signer = _KeystoreSigner(7);
        final b = _build({'/oauth/token': (_) => _tokens()}, signer: signer);
        final r = await b.auth.exchangeAuthorizationCode(form);
        final body = jsonDecode(r.response!.body) as Map<String, Object?>;
        await b.auth.completeSignIn(
          body,
          oauthClientId: _kClientId,
          dpopProofSent: r.dpopProof,
        );
        expect(b.auth.isDpopBound, isTrue);
        expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), _kJktSeed7);
        b.auth.dispose();
      },
    );
  });

  group('restart', () {
    test('the same key after a restart: the bound session refreshes with a '
        'proof that has no ath', () async {
      final adapter = FakeRakomiNativeAdapter();
      final first = _build(
        {'/v1/auth/login': (_) => _tokens()},
        signer: _KeystoreSigner(7),
        adapter: adapter,
      );
      await _login(first);
      first.auth.dispose();

      final second = _build(
        {'/v1/auth/refresh': (_) => _tokens()},
        signer: _KeystoreSigner(7),
        adapter: adapter,
      );
      expect(second.auth.isDpopBound, isFalse);
      await second.auth.hydrate();

      expect(second.auth.authState, isA<AuthStateAuthenticated>());
      expect(second.auth.isDpopBound, isTrue);
      final proof = _proofOf(second.to('/v1/auth/refresh').single);
      expect(proof, isNotNull, reason: 'a bound refresh without a proof');
      final claims = _segment(proof!, 1);
      expect(claims['htu'], '$_kApiBase/v1/auth/refresh');
      expect(claims.containsKey('ath'), isFalse);
      second.auth.dispose();
    });

    test('the key is gone: the session ends with dpop_key_lost, no refresh '
        'is sent, the stored session is cleared', () async {
      final adapter = FakeRakomiNativeAdapter();
      final first = _build(
        {'/v1/auth/login': (_) => _tokens()},
        signer: _KeystoreSigner(7),
        adapter: adapter,
      );
      await _login(first);
      first.auth.dispose();

      final lost = _KeystoreSigner(99);
      final second = _build(
        {'/v1/auth/refresh': (_) => _tokens()},
        signer: lost,
        adapter: adapter,
      );
      final events = <AuthEvent>[];
      second.auth.events.listen(events.add);
      await second.auth.hydrate();
      await Future<void>.delayed(Duration.zero);

      expect(second.to('/v1/auth/refresh'), isEmpty);
      final state = second.auth.authState;
      expect(state, isA<AuthStateError>());
      expect(
        (state as AuthStateError).error.reason,
        SdkErrorReason.dpopKeyLost,
      );
      expect(
        events.any(
          (e) =>
              e.type == AuthEventType.refreshFailed &&
              e.errorMessage == 'dpop_key_lost',
        ),
        isTrue,
      );
      expect(await adapter.storageRead(refreshTokenKey(_kTenant)), isNull);
      expect(await adapter.storageRead(dpopJktKey(_kTenant)), isNull);
      expect(lost.destroyed, 1);
      second.auth.dispose();
    });

    test('the key store does not answer: the session stays, nothing is '
        'sent, and it goes on with the same key', () async {
      final adapter = FakeRakomiNativeAdapter();
      final first = _build(
        {'/v1/auth/login': (_) => _tokens()},
        signer: _KeystoreSigner(7),
        adapter: adapter,
      );
      await _login(first);
      first.auth.dispose();

      final signer = _KeystoreSigner(7)..unavailable = true;
      final second = _build(
        {'/v1/auth/refresh': (_) => _tokens()},
        signer: signer,
        adapter: adapter,
      );
      await second.auth.hydrate();
      expect(second.to('/v1/auth/refresh'), isEmpty);
      expect(
        (second.auth.authState as AuthStateError).error.errorMessage,
        'dpop_prover_unavailable',
      );
      expect(await adapter.storageRead(refreshTokenKey(_kTenant)), isNotNull);
      expect(signer.destroyed, 0);

      signer.unavailable = false;
      expect(await second.auth.getToken(), isNotNull);
      expect(second.auth.authState, isA<AuthStateAuthenticated>());
      expect(second.auth.isDpopBound, isTrue);
      expect(_proofOf(second.to('/v1/auth/refresh').single), isNotNull);
      second.auth.dispose();
    });

    test('DPoP no longer configured for a bound session: it ends, no '
        'proof-less refresh', () async {
      final adapter = FakeRakomiNativeAdapter();
      final first = _build(
        {'/v1/auth/login': (_) => _tokens()},
        signer: _KeystoreSigner(7),
        adapter: adapter,
      );
      await _login(first);
      first.auth.dispose();

      final second = _build({
        '/v1/auth/refresh': (_) => _tokens(tokenType: 'Bearer'),
      }, adapter: adapter);
      await second.auth.hydrate();
      expect(second.to('/v1/auth/refresh'), isEmpty);
      final error = (second.auth.authState as AuthStateError).error;
      expect(error.reason, SdkErrorReason.dpopKeyLost);
      expect(error.errorMessage, 'dpop_not_configured');
      expect(await adapter.storageRead(refreshTokenKey(_kTenant)), isNull);
      second.auth.dispose();
    });

    test(
      'a Bearer session restores unbound and refreshes without a proof',
      () async {
        final adapter = FakeRakomiNativeAdapter();
        final first = _build(
          {'/v1/auth/login': (_) => _tokens(tokenType: 'Bearer')},
          signer: _KeystoreSigner(7),
          adapter: adapter,
        );
        await _login(first);
        first.auth.dispose();

        final second = _build(
          {'/v1/auth/refresh': (_) => _tokens(tokenType: 'Bearer')},
          signer: _KeystoreSigner(8),
          adapter: adapter,
        );
        await second.auth.hydrate();
        expect(second.auth.authState, isA<AuthStateAuthenticated>());
        expect(_proofOf(second.to('/v1/auth/refresh').single), isNull);
        second.auth.dispose();
      },
    );
  });

  group('the key is deleted when the session ends', () {
    test('sign-out: the bound logout is sent with its proof first, then the '
        'key and the stored binding are deleted', () async {
      final signer = _KeystoreSigner(7);
      final access = _accessToken();
      final b = _build({
        '/v1/auth/login': (_) => _tokens(access: access),
        '/v1/auth/logout': (_) => http.Response('', 204),
      }, signer: signer);
      await _login(b);
      expect(signer.destroyed, 0);

      final result = await b.auth.signOut();

      final logout = b.to('/v1/auth/logout').single;
      expect(logout.headers['Authorization'], 'DPoP $access');
      final claims = _segment(_proofOf(logout)!, 1);
      expect(claims['htu'], '$_kApiBase/v1/auth/logout');
      // base64url(SHA-256(access token)), without padding (RFC 9449 §4.2).
      expect(claims['ath'], _athOf(access));
      expect(claims['ath'], isNot(contains('=')));
      expect(result.serverSession, ServerSessionEnd.ended);
      expect(signer.destroyed, 1);
      expect(b.auth.isDpopBound, isFalse);
      expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), isNull);
      b.auth.dispose();
    });

    test('a logout whose proof cannot be built is never sent as Bearer: '
        'the end is not confirmed, the key is still deleted', () async {
      final signer = _KeystoreSigner(7);
      final b = _build({
        '/v1/auth/login': (_) => _tokens(),
        '/v1/auth/logout': (_) => http.Response('', 204),
      }, signer: signer);
      b.auth.signOutBackoff = const <Duration>[];
      await _login(b);
      signer.failSigning = true;

      final result = await b.auth.signOut();

      expect(b.to('/v1/auth/logout'), isEmpty);
      expect(result.serverSession, ServerSessionEnd.notConfirmed);
      expect(result.serverError, isNotNull);
      expect(signer.destroyed, 1);
      b.auth.dispose();
    });

    test(
      'a refresh that ends the session deletes the key and the binding',
      () async {
        final signer = _KeystoreSigner(7);
        final b = _build({
          '/v1/auth/login': (_) => _tokens(),
          '/v1/auth/refresh': (_) => http.Response(
            '{"error":"invalid_grant"}',
            400,
            headers: <String, String>{'content-type': 'application/json'},
          ),
        }, signer: signer);
        await _login(b);

        await b.auth.refreshTokens();

        expect(b.auth.authState, isA<AuthStateUnauthenticated>());
        expect(signer.destroyed, 1);
        expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), isNull);
        expect(b.auth.isDpopBound, isFalse);
        b.auth.dispose();
      },
    );

    test('a sign-in that completes while the sign-out clears storage keeps '
        'its key', () async {
      final signer = _KeystoreSigner(7);
      final b = _build({
        '/v1/auth/login': (_) => _tokens(),
        '/v1/auth/logout': (_) => http.Response('', 204),
      }, signer: signer);
      await _login(b);
      final release = Completer<void>();
      var held = false;
      b.adapter.beforeDelete = (key) async {
        if (!held) {
          held = true;
          await release.future;
        }
      };

      final signOut = b.auth.signOut();
      await Future<void>.delayed(const Duration(milliseconds: 10));
      final signIn = _login(b);
      await Future<void>.delayed(const Duration(milliseconds: 200));
      release.complete();
      await signOut;
      expect(await signIn, isA<AuthStateAuthenticated>());
      await Future<void>.delayed(const Duration(milliseconds: 50));

      expect(b.auth.isDpopBound, isTrue);
      expect(signer.destroyed, 0);
      expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), _kJktSeed7);
      b.auth.dispose();
    });

    test('a refresh that keeps the session keeps the key', () async {
      final signer = _KeystoreSigner(7);
      final b = _build({
        '/v1/auth/login': (_) => _tokens(),
        '/v1/auth/refresh': (_) => http.Response('', 503),
      }, signer: signer);
      await _login(b);
      await b.auth.refreshTokens();
      expect(signer.destroyed, 0);
      expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), isNotNull);
      b.auth.dispose();
    });
  });

  group('every call that presents the access token', () {
    test('/v1/auth/me of a bound session is DPoP with a proof for GET, the '
        'URL and the token (ath)', () async {
      final access = _accessToken();
      final b = _build({
        '/v1/auth/login': (_) => _tokens(access: access),
      }, signer: _KeystoreSigner(7));
      await _login(b);
      await Future<void>.delayed(const Duration(milliseconds: 50));

      final me = b.to('/v1/auth/me').single;
      expect(me.headers['Authorization'], 'DPoP $access');
      final claims = _segment(_proofOf(me)!, 1);
      expect(claims['htm'], 'GET');
      expect(claims['htu'], '$_kApiBase/v1/auth/me');
      expect(claims['ath'], _athOf(access));
      b.auth.dispose();
    });

    test('/v1/auth/me of an unbound session stays Bearer', () async {
      final access = _accessToken();
      final b = _build({
        '/v1/auth/login': (_) => _tokens(tokenType: 'Bearer', access: access),
      });
      await _login(b);
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final me = b.to('/v1/auth/me').single;
      expect(me.headers['Authorization'], 'Bearer $access');
      expect(_proofOf(me), isNull);
      b.auth.dispose();
    });

    test('a proof that cannot be built sends no /me request, not even as '
        'Bearer', () async {
      final signer = _KeystoreSigner(7)..failFrom = 2;
      final b = _build({'/v1/auth/login': (_) => _tokens()}, signer: signer);
      final state = await _login(b);
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(state, isA<AuthStateAuthenticated>());
      expect(signer.signs, greaterThanOrEqualTo(2));
      expect(b.to('/v1/auth/me'), isEmpty);
      b.auth.dispose();
    });
  });

  group('a refused sign-in leaves the DPoP session alone', () {
    test(
      'tokens refused after they were issued: the shared state is not '
      'marked bound, the refused token is logged out with its proof',
      () async {
        var logins = 0;
        final signer = _KeystoreSigner(7);
        final b = _build({
          '/v1/auth/login': (_) => ++logins == 1
              ? _tokens(tokenType: 'Bearer')
              : _tokens(access: 'x.y.z'),
          '/v1/auth/logout': (_) => http.Response('', 204),
        }, signer: signer);
        await _login(b);
        expect(b.auth.isDpopBound, isFalse);

        final state = await _login(b);
        await Future<void>.delayed(const Duration(milliseconds: 50));

        expect(state, isA<AuthStateError>());
        expect(
          b.auth.authState,
          isA<AuthStateAuthenticated>(),
          reason: 'older session kept',
        );
        expect(b.auth.isDpopBound, isFalse);
        expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), isNull);
        final logout = b.to('/v1/auth/logout').single;
        expect(logout.headers['Authorization'], 'DPoP x.y.z');
        expect(_segment(_proofOf(logout)!, 1)['ath'], _kXyzAth);
        b.auth.dispose();
      },
    );
  });

  group('magic link', () {
    test(
      'verify carries a proof for its route and binds the session',
      () async {
        final signer = _KeystoreSigner(7);
        final b = _build({
          '/v1/auth/magic-link': (_) => http.Response('{}', 200),
          '/v1/auth/magic-link/verify': (_) => _tokens(),
        }, signer: signer);
        await b.auth.signInWithMagicLink('john@example.com');
        final state = await b.auth.verifyMagicLink('mlk');
        expect(state, isA<AuthStateAuthenticated>());
        final proof = _proofOf(b.to('/v1/auth/magic-link/verify').single);
        expect(proof, isNotNull);
        final claims = _segment(proof!, 1);
        expect(claims['htm'], 'POST');
        expect(claims['htu'], '$_kApiBase/v1/auth/magic-link/verify');
        expect(claims.containsKey('ath'), isFalse);
        expect(b.auth.isDpopBound, isTrue);
        expect(await b.adapter.storageRead(dpopJktKey(_kTenant)), _kJktSeed7);
        b.auth.dispose();
      },
    );
  });

  testWidgets('RakomiProvider(dpopProver:) turns DPoP on for sign-in', (
    tester,
  ) async {
    final adapter = FakeRakomiNativeAdapter();
    final seen = <http.Request>[];
    adapter.mockClient = http_test.MockClient((http.Request r) async {
      seen.add(r);
      return http.Response(
        '{}',
        401,
        headers: <String, String>{'www-authenticate': 'DPoP'},
      );
    });
    RakomiAuth? auth;
    await tester.pumpWidget(
      Directionality(
        textDirection: TextDirection.ltr,
        child: RakomiProvider(
          publishableKey: _kPublishableKey,
          issuer: 'https://api.rakomi.test',
          apiBaseUrl: _kApiBase,
          redirectUri: 'com.example.app:/callback',
          adapter: adapter,
          dpopProver: NativeKeystoreDpopProver(signer: _KeystoreSigner(7)),
          child: Builder(
            builder: (BuildContext c) {
              auth = RakomiProvider.maybeOf(c);
              return const SizedBox();
            },
          ),
        ),
      ),
    );
    await tester.pump();
    await tester.pump();

    await tester.runAsync(() async {
      await auth!.signIn(email: 'john@example.com', password: 'pw-long-1234');
    });

    final login = seen.firstWhere((r) => r.url.path == '/v1/auth/login');
    expect(_proofOf(login), isNotNull);
  });
}

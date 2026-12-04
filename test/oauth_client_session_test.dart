// A session issued to an OAuth client (browser sign-in, authorization code)
// refreshes and ends at the OAuth endpoints, with its client_id.
//
// The API answers `/v1/auth/refresh` for such a session like an unknown token
// (it authenticates no client there), so the SDK records which client made the
// session, keeps that across a cold start, and refreshes it at `/oauth/token`
// (RFC 6749 §6). Sign-out revokes its refresh token at `/oauth/revoke`
// (RFC 7009). A first-party session keeps `/v1/auth/refresh`, and its sign-out
// calls `/v1/auth/logout` with the access token that route reads.

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';

import 'helpers/fake_adapter.dart';
import 'helpers/test_rsa_key.dart';

const String _kApiBase = 'https://api.rakomi.test';
const String _kTenant = 'acme';
const String _kAudience = 'pk_test_demo';
const String _kClientId = 'client_browser_app';
const String _kRefreshKey = 'rakomi.v1.refresh_token.$_kTenant';
const String _kClientKey = 'rakomi.v1.oauth_client_id.$_kTenant';
const String _kIdTokenKey = 'rakomi.v1.id_token.$_kTenant';
const String _kEndSession = 'https://accounts.rakomi.test/logout';
const String _kPostLogout = 'com.example.app:/signed-out';

class _MemoryJwksStorage implements JwksStorage {
  final Map<String, String> _m = {};
  @override
  Future<String?> readKey(String key) async => _m[key];
  @override
  Future<void> writeKey(String key, String value) async => _m[key] = value;
  @override
  Future<void> deleteKey(String key) async => _m.remove(key);
}

class _StubSigner implements NativeDpopSigner {
  @override
  Future<({String x, String y})> publicCoordinates() async {
    String coord(int salt) {
      final b = Uint8List(32);
      for (var i = 0; i < 32; i++) {
        b[i] = (salt + i) & 0xff;
      }
      return base64UrlNoPad(b);
    }

    return (x: coord(1), y: coord(2));
  }

  @override
  Future<Uint8List> signEs256(Uint8List signingInput) async {
    final d = sha256.convert(signingInput).bytes;
    final out = Uint8List(64);
    for (var i = 0; i < 64; i++) {
      out[i] = d[i % d.length];
    }
    return out;
  }
}

late djw.RSAPrivateKey _privateKey;
late String _jwksBody;

String _accessToken({String aud = _kAudience, String sub = 'usr_001'}) {
  final now = DateTime.now().toUtc();
  return djw
      .JWT(
        <String, Object?>{
          'iss': _kApiBase,
          'aud': aud,
          'sub': sub,
          'iat': now.millisecondsSinceEpoch ~/ 1000,
          'exp':
              now.add(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000,
        },
        header: <String, Object?>{'alg': 'RS256', 'typ': 'JWT', 'kid': 'k1'},
      )
      .sign(_privateKey, algorithm: djw.JWTAlgorithm.RS256);
}

http.Response _json(int status, [Map<String, Object?>? body]) => http.Response(
  jsonEncode(body ?? <String, Object?>{}),
  status,
  headers: <String, String>{'content-type': 'application/json'},
);

http.Response _tokens({String tokenType = 'Bearer'}) =>
    _json(200, <String, Object?>{
      'access_token': _accessToken(),
      'refresh_token': 'rt_rotated',
      'token_type': tokenType,
      'expires_in': 3600,
    });

Map<String, Object?> _signInBody() => <String, Object?>{
  'access_token': _accessToken(),
  'refresh_token': 'rt_signed_in',
  'token_type': 'Bearer',
  'expires_in': 3600,
};

/// The JSON object in segment [index] of a compact JWT.
Map<String, Object?> _segment(String jwt, int index) {
  final part = jwt.split('.')[index];
  final pad = (4 - part.length % 4) % 4;
  return jsonDecode(utf8.decode(base64Url.decode(part + ('=' * pad))))
      as Map<String, Object?>;
}

class _Harness {
  _Harness(this.auth, this.adapter, this.requests);
  final RakomiAuth auth;
  final FakeRakomiNativeAdapter adapter;
  final List<http.Request> requests;

  List<http.Request> to(String path) =>
      requests.where((r) => r.url.path == path).toList();
}

/// An ID token of the client for [sub].
String _idToken({String aud = _kClientId, String sub = 'usr_001'}) =>
    _accessToken(aud: aud, sub: sub);

/// [tokenEndpoint] answers `/oauth/token`, [firstParty] `/v1/auth/refresh`;
/// [revoke] answers `/oauth/revoke` (200 when it runs out), [discovery] the
/// issuer's discovery document (`null` = the discovery host answers 503).
_Harness _build({
  FakeRakomiNativeAdapter? adapter,
  http.Response Function()? tokenEndpoint,
  http.Response Function()? firstParty,
  DpopSession? dpopSession,
  List<http.Response Function()>? revoke,
  Map<String, Object?>? Function()? discovery,
  bool ephemeral = true,
  String? postLogoutRedirectUri = _kPostLogout,
}) {
  final requests = <http.Request>[];
  final revokeAnswers = <http.Response Function()>[...?revoke];
  final a = adapter ?? FakeRakomiNativeAdapter();
  a.mockClient = http_test.MockClient((http.Request r) async {
    requests.add(r);
    switch (r.url.path) {
      case '/.well-known/openid-configuration':
      case '/.well-known/oauth-authorization-server':
        final doc = (discovery ?? _discovery)();
        return doc == null ? _json(503) : _json(200, doc);
      case '/oauth/revoke':
        return revokeAnswers.isEmpty ? _json(200) : revokeAnswers.removeAt(0)();
      case '/logout':
        return _json(200);
      case '/.well-known/jwks.json':
        return http.Response(
          _jwksBody,
          200,
          headers: <String, String>{'content-type': 'application/json'},
        );
      case '/oauth/token':
        return (tokenEndpoint ?? _tokens)();
      case '/v1/auth/refresh':
        return (firstParty ?? _tokens)();
      case '/v1/auth/logout':
        return http.Response('', 204);
      default:
        return _json(200);
    }
  });
  final auth = RakomiAuth(
    tenantId: _kTenant,
    publishableKey: 'pk_test',
    apiBaseUrl: _kApiBase,
    issuer: _kApiBase,
    audience: _kAudience,
    adapter: a,
    clientId: _kClientId,
    preferEphemeralBrowserSession: ephemeral,
    postLogoutRedirectUri: postLogoutRedirectUri,
    jwksCache: JwksCache(
      tenantId: _kTenant,
      jwksUrl: Uri.parse('$_kApiBase/.well-known/jwks.json'),
      storage: _MemoryJwksStorage(),
      httpClient: a.mockClient,
    ),
    dpopSession: dpopSession,
  )..signOutBackoff = const <Duration>[Duration.zero, Duration.zero];
  return _Harness(auth, a, requests);
}

Map<String, Object?>? _discovery() => <String, Object?>{
  'issuer': _kApiBase,
  'revocation_endpoint': '$_kApiBase/oauth/revoke',
  'end_session_endpoint': _kEndSession,
};

Map<String, Object?> _clientSignInBody({String? idToken}) => <String, Object?>{
  ..._signInBody(),
  'id_token': ?idToken,
};

/// The browser returns to [callback] with the `state` it was sent, or with
/// [state] when given.
Future<String> Function(Uri, Uri) _returnsToApp({String? state}) =>
    (Uri url, Uri callback) async => callback
        .replace(
          queryParameters: <String, String>{
            'state': state ?? url.queryParameters['state']!,
          },
        )
        .toString();

Future<DpopSession> _boundSession() async {
  final s = DpopSession(
    prover: NativeKeystoreDpopProver(signer: _StubSigner()),
    baseUrl: _kApiBase,
  );
  await s.observeTokenType('DPoP', attachedProof: true);
  return s;
}

/// Let the unawaited server-side sign-out request run.
Future<void> _drain() async {
  for (var i = 0; i < 10; i++) {
    await Future<void>.delayed(Duration.zero);
  }
}

void main() {
  setUpAll(() {
    _privateKey = testRsaPrivateKey();
    _jwksBody = testJwksBody();
  });

  group('refresh routing', () {
    test(
      'a client session refreshes at /oauth/token with its client_id',
      () async {
        final h = _build();
        await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);
        expect(await h.adapter.storageRead(_kClientKey), _kClientId);

        await h.auth.refreshTokens();

        expect(h.to('/v1/auth/refresh'), isEmpty);
        final calls = h.to('/oauth/token');
        expect(calls, hasLength(1));
        expect(
          calls.single.headers['content-type'],
          startsWith('application/x-www-form-urlencoded'),
        );
        expect(calls.single.bodyFields, <String, String>{
          'grant_type': 'refresh_token',
          'refresh_token': 'rt_signed_in',
          'client_id': _kClientId,
        });
        expect(h.auth.authState, isA<AuthStateAuthenticated>());
        expect(await h.adapter.storageRead(_kRefreshKey), 'rt_rotated');
        h.auth.dispose();
      },
    );

    test('a first-party session refreshes at /v1/auth/refresh', () async {
      final h = _build();
      await h.auth.completeSignIn(_signInBody(), oauthClientId: null);
      expect(await h.adapter.storageRead(_kClientKey), isNull);

      await h.auth.refreshTokens();

      expect(h.to('/oauth/token'), isEmpty);
      final calls = h.to('/v1/auth/refresh');
      expect(calls, hasLength(1));
      expect(jsonDecode(calls.single.body), <String, Object?>{
        'refresh_token': 'rt_signed_in',
      });
      h.auth.dispose();
    });

    test(
      'a first-party sign-in after a client session drops the client',
      () async {
        final h = _build();
        await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);
        await h.auth.completeSignIn(_signInBody(), oauthClientId: null);

        await h.auth.refreshTokens();

        expect(h.to('/oauth/token'), isEmpty);
        expect(h.to('/v1/auth/refresh'), hasLength(1));
        h.auth.dispose();
      },
    );

    test('a cold start keeps the client routing', () async {
      final adapter = FakeRakomiNativeAdapter();
      final first = _build(adapter: adapter);
      await first.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);
      first.auth.dispose();

      // A new launch: a fresh controller over the same storage.
      final second = _build(adapter: adapter);
      await second.auth.hydrate();

      expect(second.auth.authState, isA<AuthStateAuthenticated>());
      expect(second.to('/v1/auth/refresh'), isEmpty);
      final calls = second.to('/oauth/token');
      expect(calls, hasLength(1));
      expect(calls.single.bodyFields['client_id'], _kClientId);
      expect(calls.single.bodyFields['refresh_token'], 'rt_signed_in');
      second.auth.dispose();
    });

    test(
      'a DPoP-bound client session signs its proof for /oauth/token',
      () async {
        final h = _build(
          dpopSession: await _boundSession(),
          tokenEndpoint: () => _tokens(tokenType: 'DPoP'),
        );
        await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

        await h.auth.refreshTokens();

        final call = h.to('/oauth/token').single;
        final proof = call.headers['DPoP'] ?? call.headers['dpop'];
        expect(proof, isNotNull, reason: 'the bound session attached no proof');
        final claims = _segment(proof!, 1);
        expect(claims['htu'], '$_kApiBase/oauth/token');
        expect(claims['htm'], 'POST');
        h.auth.dispose();
      },
    );

    test('a rejected client refresh signs out and clears the client', () async {
      final h = _build(
        tokenEndpoint: () =>
            _json(400, <String, Object?>{'error': 'invalid_grant'}),
      );
      await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

      await h.auth.refreshTokens();

      expect(h.auth.authState, isA<AuthStateUnauthenticated>());
      expect(await h.adapter.storageRead(_kRefreshKey), isNull);
      expect(await h.adapter.storageRead(_kClientKey), isNull);
      h.auth.dispose();
    });
  });

  group('sign-out', () {
    test(
      'a client session revokes its refresh token at /oauth/revoke',
      () async {
        final h = _build();
        await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

        await h.auth.signOut();
        await _drain();

        expect(h.to('/v1/auth/logout'), isEmpty);
        final revoke = h.to('/oauth/revoke');
        expect(revoke, hasLength(1));
        expect(revoke.single.bodyFields, <String, String>{
          'token': 'rt_signed_in',
          'token_type_hint': 'refresh_token',
          'client_id': _kClientId,
        });
        expect(await h.adapter.storageRead(_kRefreshKey), isNull);
        expect(await h.adapter.storageRead(_kClientKey), isNull);
        expect(h.auth.authState, isA<AuthStateUnauthenticated>());
        h.auth.dispose();
      },
    );

    test(
      'a first-party session calls /v1/auth/logout with its access token',
      () async {
        final h = _build();
        final body = _signInBody();
        await h.auth.completeSignIn(body, oauthClientId: null);

        await h.auth.signOut();
        await _drain();

        expect(h.to('/oauth/revoke'), isEmpty);
        final logout = h.to('/v1/auth/logout').single;
        expect(
          logout.headers['Authorization'],
          'Bearer ${body['access_token']}',
        );
        expect(logout.body.contains('rt_signed_in'), isFalse);
        h.auth.dispose();
      },
    );

    test(
      'a DPoP-bound first-party session presents DPoP and a proof to logout',
      () async {
        final h = _build(dpopSession: await _boundSession());
        final body = _signInBody();
        await h.auth.completeSignIn(body, oauthClientId: null);

        await h.auth.signOut();
        await _drain();

        final logout = h.to('/v1/auth/logout').single;
        expect(logout.headers['Authorization'], 'DPoP ${body['access_token']}');
        final proof = logout.headers['DPoP'] ?? logout.headers['dpop'];
        expect(proof, isNotNull);
        expect(_segment(proof!, 1)['htu'], '$_kApiBase/v1/auth/logout');
        h.auth.dispose();
      },
    );
  });

  group('sign-out result — the server end', () {
    test('an ephemeral client sign-out revokes at the discovered endpoint '
        'and reports both ends', () async {
      final h = _build();
      await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

      final result = await h.auth.signOut();

      expect(result.serverSession, ServerSessionEnd.ended);
      expect(result.serverError, isNull);
      expect(result.browserSession, BrowserSessionEnd.notNeeded);
      final revoke = h.to('/oauth/revoke').single;
      expect(revoke.url.toString(), '$_kApiBase/oauth/revoke');
      expect(revoke.bodyFields, <String, String>{
        'token': 'rt_signed_in',
        'token_type_hint': 'refresh_token',
        'client_id': _kClientId,
      });
      expect(h.adapter.launches, isEmpty);
      h.auth.dispose();
    });

    test(
      'the revocation endpoint comes from discovery, not apiBaseUrl',
      () async {
        final h = _build(
          discovery: () => <String, Object?>{
            'issuer': _kApiBase,
            'revocation_endpoint': 'https://revoke.rakomi.test/oauth/revoke',
          },
        );
        await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

        final result = await h.auth.signOut();

        expect(result.serverSession, ServerSessionEnd.ended);
        expect(
          h.requests.where((r) => r.url.host == 'revoke.rakomi.test'),
          hasLength(1),
        );
        expect(h.to('/oauth/revoke').single.url.host, 'revoke.rakomi.test');
        h.auth.dispose();
      },
    );

    for (final statuses in <List<int>>[
      <int>[503, 200],
      <int>[429, 200],
      <int>[500, 502, 200],
    ]) {
      test('a transient revocation failure $statuses is retried', () async {
        final h = _build(
          revoke: <http.Response Function()>[
            for (final s in statuses) () => _json(s),
          ],
        );
        await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

        final result = await h.auth.signOut();

        expect(result.serverSession, ServerSessionEnd.ended);
        expect(h.to('/oauth/revoke'), hasLength(statuses.length));
        h.auth.dispose();
      });
    }

    test('a revocation that keeps failing is reported, the local session '
        'still ends', () async {
      final h = _build(
        revoke: <http.Response Function()>[
          for (var i = 0; i < 4; i++) () => _json(503),
        ],
      );
      await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

      final result = await h.auth.signOut();

      expect(result.serverSession, ServerSessionEnd.notConfirmed);
      expect(result.serverError?.httpStatus, 503);
      expect(result.serverError?.code, SdkErrorCode.networkError);
      expect(h.to('/oauth/revoke'), hasLength(3));
      expect(await h.adapter.storageRead(_kRefreshKey), isNull);
      expect(h.auth.authState, isA<AuthStateUnauthenticated>());
      h.auth.dispose();
    });

    test('a refused revocation is reported without a retry', () async {
      final h = _build(
        revoke: <http.Response Function()>[
          () => _json(400, <String, Object?>{'error': 'invalid_client'}),
        ],
      );
      await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

      final result = await h.auth.signOut();

      expect(result.serverSession, ServerSessionEnd.notConfirmed);
      expect(result.serverError?.httpStatus, 400);
      expect(h.to('/oauth/revoke'), hasLength(1));
      h.auth.dispose();
    });

    test(
      'no published revocation endpoint is reported, never guessed',
      () async {
        final h = _build(
          discovery: () => <String, Object?>{'issuer': _kApiBase},
        );
        await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

        final result = await h.auth.signOut();

        expect(result.serverSession, ServerSessionEnd.notConfirmed);
        expect(result.serverError?.errorMessage, 'revocation_endpoint_missing');
        expect(h.to('/oauth/revoke'), isEmpty);
        h.auth.dispose();
      },
    );

    test(
      'a discovery document of another issuer is a refusal, not retried',
      () async {
        final h = _build(
          discovery: () => <String, Object?>{
            'issuer': 'https://evil.rakomi.test',
            'revocation_endpoint': 'https://evil.rakomi.test/oauth/revoke',
          },
        );
        await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

        final result = await h.auth.signOut();

        expect(result.serverSession, ServerSessionEnd.notConfirmed);
        expect(result.serverError?.errorMessage, 'discovery_untrusted');
        expect(h.to('/oauth/revoke'), isEmpty);
        h.auth.dispose();
      },
    );

    test('unreachable discovery is retried, then reported', () async {
      final h = _build(discovery: () => null);
      await h.auth.completeSignIn(_signInBody(), oauthClientId: _kClientId);

      final result = await h.auth.signOut();

      expect(result.serverSession, ServerSessionEnd.notConfirmed);
      expect(h.to('/oauth/revoke'), isEmpty);
      expect(
        h.to('/.well-known/openid-configuration'),
        hasLength(3),
        reason: 'one attempt and two retries',
      );
      h.auth.dispose();
    });

    test('a first-party logout that keeps failing is reported', () async {
      final requests = <http.Request>[];
      final h = _build();
      h.adapter.mockClient = http_test.MockClient((http.Request r) async {
        requests.add(r);
        if (r.url.path == '/.well-known/jwks.json') {
          return http.Response(_jwksBody, 200);
        }
        if (r.url.path == '/v1/auth/logout') return _json(502);
        return _json(200);
      });
      await h.auth.completeSignIn(_signInBody(), oauthClientId: null);

      final result = await h.auth.signOut();

      expect(result.serverSession, ServerSessionEnd.notConfirmed);
      expect(result.serverError?.httpStatus, 502);
      expect(
        requests.where((r) => r.url.path == '/v1/auth/logout'),
        hasLength(3),
      );
      h.auth.dispose();
    });

    test('signing out with no session ends nothing', () async {
      final h = _build();

      final result = await h.auth.signOut();

      expect(result.serverSession, ServerSessionEnd.none);
      expect(result.browserSession, BrowserSessionEnd.notNeeded);
      expect(h.to('/oauth/revoke'), isEmpty);
      h.auth.dispose();
    });
  });

  group('the ID token of a browser sign-in', () {
    test('a verified ID token is kept for the logout hint', () async {
      final h = _build();
      final idToken = _idToken();
      await h.auth.completeSignIn(
        _clientSignInBody(idToken: idToken),
        oauthClientId: _kClientId,
      );
      expect(h.auth.authState, isA<AuthStateAuthenticated>());
      expect(await h.adapter.storageRead(_kIdTokenKey), idToken);

      await h.auth.signOut(endBrowserSession: false);
      expect(await h.adapter.storageRead(_kIdTokenKey), isNull);
      h.auth.dispose();
    });

    for (final (label, token) in <(String, String Function())>[
      ('of another client', () => _idToken(aud: 'client_other')),
      ('of another user', () => _idToken(sub: 'usr_other')),
      ('with a broken signature', () => '${_idToken()}x'),
    ]) {
      test('an ID token $label fails the sign-in and stores nothing', () async {
        final h = _build();
        await h.auth.completeSignIn(
          _clientSignInBody(idToken: token()),
          oauthClientId: _kClientId,
        );
        await _drain();

        final state = h.auth.authState;
        expect(state, isA<AuthStateError>());
        expect(
          (state as AuthStateError).error.errorMessage,
          'id_token_verify_failed',
        );
        expect(await h.adapter.storageRead(_kRefreshKey), isNull);
        expect(await h.adapter.storageRead(_kIdTokenKey), isNull);
        expect(
          h.to('/oauth/revoke'),
          hasLength(1),
          reason: 'the issued refresh token is revoked',
        );
        h.auth.dispose();
      });
    }

    test('a first-party session keeps no ID token', () async {
      final h = _build();
      await h.auth.completeSignIn(
        _clientSignInBody(idToken: _idToken()),
        oauthClientId: null,
      );
      expect(await h.adapter.storageRead(_kIdTokenKey), isNull);
      h.auth.dispose();
    });
  });

  group('sign-out result — the browser end (persistent browser session)', () {
    Future<_Harness> signedIn({
      String? postLogoutRedirectUri = _kPostLogout,
      Map<String, Object?>? Function()? discovery,
      bool withIdToken = true,
    }) async {
      final h = _build(
        ephemeral: false,
        postLogoutRedirectUri: postLogoutRedirectUri,
        discovery: discovery,
      );
      await h.auth.completeSignIn(
        _clientSignInBody(idToken: withIdToken ? _idToken() : null),
        oauthClientId: _kClientId,
      );
      return h;
    }

    test('opens end_session with the hint, client, return URI and a fresh '
        'state in the shared browser session', () async {
      final h = await signedIn();
      h.adapter.onLaunch = _returnsToApp();

      final result = await h.auth.signOut();

      expect(result.serverSession, ServerSessionEnd.ended);
      expect(result.browserSession, BrowserSessionEnd.ended);
      final launch = h.adapter.launches.single;
      expect(launch.preferEphemeral, isFalse);
      expect(launch.callbackUri.toString(), _kPostLogout);
      expect(launch.url.toString(), startsWith('$_kEndSession?'));
      final q = launch.url.queryParameters;
      expect(q['id_token_hint'], isNotEmpty);
      expect(q['client_id'], _kClientId);
      expect(q['post_logout_redirect_uri'], _kPostLogout);
      expect(q['state']!.length, greaterThanOrEqualTo(43));
      expect(h.to('/oauth/revoke'), hasLength(1));
      h.auth.dispose();
    });

    test('a logout page returning another state is not an end', () async {
      final h = await signedIn();
      h.adapter.onLaunch = _returnsToApp(state: 'forged');

      final result = await h.auth.signOut();

      expect(result.browserSession, BrowserSessionEnd.notEnded);
      expect(result.browserReason, 'callback_mismatch');
      h.auth.dispose();
    });

    test('a cancelled logout page is reported', () async {
      final h = await signedIn();

      final result = await h.auth.signOut();

      expect(result.browserSession, BrowserSessionEnd.notEnded);
      expect(result.browserReason, 'cancelled');
      h.auth.dispose();
    });

    test('every skip is reported, never silent', () async {
      final noIdToken = await signedIn(withIdToken: false);
      expect(
        (await noIdToken.auth.signOut()).browserReason,
        'id_token_missing',
      );
      noIdToken.auth.dispose();

      final noReturn = await signedIn(postLogoutRedirectUri: null);
      expect(
        (await noReturn.auth.signOut()).browserReason,
        'post_logout_redirect_uri_missing',
      );
      noReturn.auth.dispose();

      final noEndpoint = await signedIn(
        discovery: () => <String, Object?>{
          'issuer': _kApiBase,
          'revocation_endpoint': '$_kApiBase/oauth/revoke',
        },
      );
      expect(
        (await noEndpoint.auth.signOut()).browserReason,
        'end_session_endpoint_missing',
      );
      noEndpoint.auth.dispose();

      final notRequested = await signedIn();
      final r = await notRequested.auth.signOut(endBrowserSession: false);
      expect(r.browserSession, BrowserSessionEnd.notRequested);
      expect(notRequested.adapter.launches, isEmpty);
      notRequested.auth.dispose();
    });

    test('Android, where an ephemeral tab is not guaranteed: the browser login '
        'is ended even with preferEphemeralBrowserSession', () async {
      final h = _build();
      h.adapter.ephemeralGuaranteed = false;
      await h.auth.completeSignIn(
        _clientSignInBody(idToken: _idToken()),
        oauthClientId: _kClientId,
      );
      h.adapter.onLaunch = _returnsToApp();

      final result = await h.auth.signOut();

      expect(result.browserSession, BrowserSessionEnd.ended);
      expect(h.adapter.launches.single.preferEphemeral, isFalse);
      h.auth.dispose();
    });

    test(
      'an https return URI on an OS without https callbacks opens nothing',
      () async {
        final h = await signedIn(
          postLogoutRedirectUri: 'https://app.example.com/signed-out',
        );
        h.adapter.httpsCallback = false;

        final result = await h.auth.signOut();

        expect(result.browserReason, 'redirect_uri_https_unsupported_os');
        expect(h.adapter.launches, isEmpty);
        h.auth.dispose();
      },
    );
  });
}

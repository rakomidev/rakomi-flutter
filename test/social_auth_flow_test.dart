// Story flutter-poc-app-authenticates-with-rakomi-flutter-sdk (bundle-80), operator follow-up
// 2026-09-06: the social/browser flow called endpoints that never existed
// (`/v1/auth/oauth/<provider>/start`, `/v1/auth/oauth/callback`) — the same class of door the
// iOS PoC recorded and left unfixed. Rewritten to the standard RFC 8252 browser + RFC 7636 PKCE
// contract `@rakomi/react-native`'s `startSocialSignIn` already uses: an authorization request
// to a discovered/derived `authorization_endpoint`, and a form-urlencoded RFC 6749 §4.1.3
// exchange at `POST {apiBaseUrl}/oauth/token`. These tests assert the wire contract AND the
// fail-closed "not configured" behavior end to end.

import 'dart:async';
import 'dart:convert';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';
import 'package:rakomi_flutter/src/internal/storage_keys.dart';

import 'helpers/fake_adapter.dart';
import 'helpers/test_rsa_key.dart';

const String _kTenant = 'acme';
const String _kRedirectUri = 'com.rakomi.quickstart://callback';
const String _kIssuer = 'https://api.rakomi.test';
const String _kAudience = 'pk_test_demo';

String _signAccessToken() {
  final privateKey = testRsaPrivateKey();
  final now = DateTime.now().toUtc();
  final jwt = djw.JWT(
    <String, Object?>{
      'iss': _kIssuer,
      'aud': _kAudience,
      'sub': 'usr_001',
      'iat': now.millisecondsSinceEpoch ~/ 1000,
      'exp':
          now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
    },
    header: <String, Object?>{'alg': 'RS256', 'typ': 'at+jwt', 'kid': 'k1'},
  );
  return jwt.sign(privateKey, algorithm: djw.JWTAlgorithm.RS256);
}

/// The `nonce` of the last authorization request the fake browser opened; a
/// token response echoes it in its ID token, as the server does.
String? _sentNonce;

class _NullJwksStorage implements JwksStorage {
  final Map<String, String> _m = {};
  @override
  Future<String?> readKey(String key) async => _m[key];
  @override
  Future<void> writeKey(String key, String value) async => _m[key] = value;
  @override
  Future<void> deleteKey(String key) async => _m.remove(key);
}

/// A fake adapter whose `launchSystemBrowser` records the exact authorize URL
/// the SDK built and, unless told to fail, synthesizes a REAL callback that
/// echoes the `state` the SDK generated — exactly what a browser completing
/// a real authorization request would do. This is what lets a test assert
/// the round trip without a live server: the state/PKCE correlation is
/// exercised for real, only the browser and the two HTTP legs are faked.
class _RecordingBrowserAdapter extends FakeRakomiNativeAdapter {
  Uri? capturedAuthorizeUrl;
  Uri? capturedCallbackUri;
  bool? capturedPreferEphemeral;
  String? forcedCallbackQuery;
  String? forcedCallbackBase;
  Object? forcedLaunchError;

  /// The stored state and PKCE verifier while the browser is open.
  Map<String, String> flowStateAtLaunch = const <String, String>{};

  /// Builds the callback query from the `state` sent, when set.
  String Function(String state)? onCallbackQuery;

  @override
  Future<String> launchSystemBrowser(
    Uri url, {
    required Uri callbackUri,
    required bool preferEphemeral,
  }) async {
    capturedAuthorizeUrl = url;
    _sentNonce = url.queryParameters['nonce'];
    capturedCallbackUri = callbackUri;
    capturedPreferEphemeral = preferEphemeral;
    flowStateAtLaunch = <String, String>{
      ...await storageReadByPrefix('rakomi.v1.oauth_state.'),
      ...await storageReadByPrefix('rakomi.v1.pkce_verifier.'),
    };
    if (forcedLaunchError != null) throw forcedLaunchError!;
    final state = url.queryParameters['state']!;
    final query =
        forcedCallbackQuery ??
        onCallbackQuery?.call(state) ??
        'code=auth_code_xyz&state=$state';
    return '${forcedCallbackBase ?? callbackUri}?$query';
  }
}

({
  RakomiAuth auth,
  _RecordingBrowserAdapter adapter,
  List<http.Request> requests,
})
_buildAuth({
  required String apiBaseUrl,
  String? clientId,
  bool? preferEphemeralBrowserSession,
  bool httpsCallback = true,
  Map<String, http.Response Function(http.Request)> handlers = const {},
  Map<String, Future<http.Response> Function(http.Request)> asyncHandlers =
      const {},
}) {
  final requests = <http.Request>[];
  final adapter = _RecordingBrowserAdapter()..httpsCallback = httpsCallback;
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
    if (r.url.path == '/v1/auth/me') {
      return http.Response('{}', 200);
    }
    final handler = handlers[r.url.path];
    if (handler != null) return handler(r);
    final asyncHandler = asyncHandlers[r.url.path];
    if (asyncHandler != null) return asyncHandler(r);
    return http.Response('{}', 404);
  });
  final jwks = JwksCache(
    tenantId: _kTenant,
    jwksUrl: Uri.parse('$apiBaseUrl/.well-known/jwks.json'),
    storage: _NullJwksStorage(),
    httpClient: adapter.mockClient,
  );
  final auth = preferEphemeralBrowserSession == null
      ? RakomiAuth(
          tenantId: _kTenant,
          publishableKey: 'pk_test',
          apiBaseUrl: apiBaseUrl,
          issuer: _kIssuer,
          audience: _kAudience,
          clientId: clientId,
          adapter: adapter,
          jwksCache: jwks,
        )
      : RakomiAuth(
          tenantId: _kTenant,
          publishableKey: 'pk_test',
          apiBaseUrl: apiBaseUrl,
          issuer: _kIssuer,
          audience: _kAudience,
          clientId: clientId,
          preferEphemeralBrowserSession: preferEphemeralBrowserSession,
          adapter: adapter,
          jwksCache: jwks,
        );
  return (auth: auth, adapter: adapter, requests: requests);
}

// A trusted document names the configured issuer; without it the RFC 9207
// check fails closed (a callback then needs its `iss`).
http.Response _discoveryOk(String authorizationEndpoint) => http.Response(
  jsonEncode(<String, Object?>{
    'issuer': _kIssuer,
    'authorization_endpoint': authorizationEndpoint,
    'token_endpoint': '$_kIssuer/oauth/token',
  }),
  200,
  headers: <String, String>{'content-type': 'application/json'},
);

http.Response _tokenOk() => http.Response(
  jsonEncode(<String, Object?>{
    'access_token': _signAccessToken(),
    'refresh_token': 'v1.refresh.oauth',
    'expires_in': 900,
    'token_type': 'Bearer',
    'id_token': _signIdToken('oauth_client_test', nonce: _sentNonce),
  }),
  200,
  headers: <String, String>{'content-type': 'application/json'},
);

/// An ID token for the client [clientId], signed like the access token, with
/// `auth_time` [authTimeAgo] seconds ago (none when `null`) and [nonce]
/// (none when `null`).
String _signIdToken(
  String clientId, {
  int? authTimeAgo,
  Object? authTime,
  Object? nonce,
}) {
  final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
  final jwt = djw.JWT(
    <String, Object?>{
      'iss': _kIssuer,
      'aud': clientId,
      'sub': 'usr_001',
      'iat': now,
      'exp': now + 900,
      if (authTimeAgo != null) 'auth_time': now - authTimeAgo,
      'auth_time': ?authTime,
      'nonce': ?nonce,
    },
    header: <String, Object?>{'alg': 'RS256', 'typ': 'JWT', 'kid': 'k1'},
  );
  return jwt.sign(testRsaPrivateKey(), algorithm: djw.JWTAlgorithm.RS256);
}

/// [idToken] re-signed with the `nonce` the authorization request sent,
/// unless it names one already.
String _withSentNonce(String idToken) {
  final parts = idToken.split('.');
  final payload =
      jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))))
          as Map<String, Object?>;
  if (payload.containsKey('nonce')) return idToken;
  return djw
      .JWT(
        <String, Object?>{...payload, 'nonce': _sentNonce},
        header: <String, Object?>{'alg': 'RS256', 'typ': 'JWT', 'kid': 'k1'},
      )
      .sign(testRsaPrivateKey(), algorithm: djw.JWTAlgorithm.RS256);
}

/// A token response with [idToken], stamped with the `nonce` sent unless
/// [stampNonce] is `false`.
http.Response _tokenWithIdToken(String? idToken, {bool stampNonce = true}) =>
    http.Response(
      jsonEncode(<String, Object?>{
        'access_token': _signAccessToken(),
        'refresh_token': 'v1.refresh.oauth',
        'expires_in': 900,
        'token_type': 'Bearer',
        'id_token': ?(idToken != null && stampNonce
            ? _withSentNonce(idToken)
            : idToken),
      }),
      200,
      headers: <String, String>{'content-type': 'application/json'},
    );

/// RFC 7009: a refused sign-in revokes the refresh token, then the access
/// token, each with its `token_type_hint` and the client's `client_id`.
void _expectBothRevoked(List<Map<String, String>> revoked, String clientId) {
  expect(revoked, hasLength(2));
  expect(revoked[0]['token'], 'v1.refresh.oauth');
  expect(revoked[0]['token_type_hint'], 'refresh_token');
  expect(revoked[0]['client_id'], clientId);
  expect(revoked[1]['token'], isNot('v1.refresh.oauth'));
  expect(revoked[1]['token']!.split('.'), hasLength(3));
  expect(revoked[1]['token_type_hint'], 'access_token');
  expect(revoked[1]['client_id'], clientId);
}

/// A refused sign-in stores nothing: no refresh token, ID token, client
/// marker or user snapshot.
Future<void> _expectNothingStored(RakomiNativeAdapter adapter) async {
  expect(await adapter.storageRead(refreshTokenKey(_kTenant)), isNull);
  expect(await adapter.storageRead(idTokenKey(_kTenant)), isNull);
  expect(await adapter.storageRead(oauthClientIdKey(_kTenant)), isNull);
  expect(await adapter.storageRead(userKey(_kTenant)), isNull);
}

void main() {
  group('fail-closed — no configured clientId', () {
    test(
      'signInWithProviderImpl returns invalidConfig, opens no browser, makes no network call',
      () async {
        final built = _buildAuth(apiBaseUrl: 'https://api.example.com');
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
        );
        expect(state, isA<AuthStateError>());
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.invalidConfig);
        expect(error.reason, SdkErrorReason.notConfigured);
        expect(error.errorMessage, 'oauth_client_id_missing');
        // No browser was launched: the fake adapter's default (no forced
        // result) would throw a DIFFERENT error (oauthCallbackError /
        // oauthUserCancelled) if the flow had reached that call — getting
        // invalidConfig instead proves it never did.
        expect(built.adapter.capturedAuthorizeUrl, isNull);
        expect(built.requests, isEmpty);
      },
    );
  });

  group('acr_values, prompt and max_age', () {
    ({
      RakomiAuth auth,
      _RecordingBrowserAdapter adapter,
      List<http.Request> requests,
    })
    build() => _buildAuth(
      apiBaseUrl: 'https://api.example.com',
      clientId: 'oauth_client_test',
      handlers: {
        '/.well-known/openid-configuration': (r) =>
            _discoveryOk('https://accounts.example.com/authorize'),
        '/oauth/token': (r) => _tokenOk(),
      },
    );

    test(
      'the authorization request carries acrValues space-separated, prompt and maxAge',
      () async {
        final built = build();
        await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
          authentication: const AuthenticationRequest(
            acrValues: <String>['aal2', 'aal1'],
            prompt: 'login',
            maxAge: 0,
          ),
        );
        final url = built.adapter.capturedAuthorizeUrl!;
        expect(url.queryParameters['acr_values'], 'aal2 aal1');
        expect(
          url.query,
          anyOf(
            contains('acr_values=aal2+aal1'),
            contains('acr_values=aal2%20aal1'),
          ),
        );
        expect(url.queryParameters['prompt'], 'login');
        expect(url.queryParameters['max_age'], '0');
      },
    );

    test('unset or empty values are not sent', () async {
      for (final authentication in <AuthenticationRequest?>[
        null,
        const AuthenticationRequest(),
        const AuthenticationRequest(acrValues: <String>[' '], prompt: ''),
      ]) {
        final built = build();
        await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
          authentication: authentication,
        );
        final params = built.adapter.capturedAuthorizeUrl!.queryParameters;
        expect(params.containsKey('acr_values'), isFalse);
        expect(params.containsKey('prompt'), isFalse);
        expect(params.containsKey('max_age'), isFalse);
      }
    });

    test(
      'a negative maxAge is invalidConfig, opens no browser, makes no network call',
      () async {
        final built = build();
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
          authentication: const AuthenticationRequest(maxAge: -1),
        );
        expect(state, isA<AuthStateError>());
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.invalidConfig);
        expect(error.reason, SdkErrorReason.notConfigured);
        expect(error.reason.wire, 'not_configured');
        expect(error.errorMessage, 'max_age_invalid');
        expect(built.adapter.capturedAuthorizeUrl, isNull);
        expect(built.requests, isEmpty);
      },
    );
  });

  group('resource indicator (RFC 8707)', () {
    test(
      'is sent on the authorization request and repeated in the code exchange',
      () async {
        final exchanged = <Map<String, String>>[];
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) {
              exchanged.add(r.bodyFields);
              return _tokenOk();
            },
          },
        );
        await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
          authentication: const AuthenticationRequest(
            resource: 'https://API.example.com/v1/',
          ),
        );
        final url = built.adapter.capturedAuthorizeUrl!;
        expect(url.queryParametersAll['resource'], [
          'https://api.example.com/v1',
        ]);
        expect(exchanged, hasLength(1));
        expect(exchanged.single['resource'], 'https://api.example.com/v1');
      },
    );

    test('is not sent when unset', () async {
      final exchanged = <Map<String, String>>[];
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        handlers: {
          '/.well-known/openid-configuration': (r) =>
              _discoveryOk('https://accounts.example.com/authorize'),
          '/oauth/token': (r) {
            exchanged.add(r.bodyFields);
            return _tokenOk();
          },
        },
      );
      await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      expect(
        built.adapter.capturedAuthorizeUrl!.queryParameters.containsKey(
          'resource',
        ),
        isFalse,
      );
      expect(exchanged.single.containsKey('resource'), isFalse);
    });

    test(
      'a resource that is not an https URI is invalidConfig, opens no browser, makes no network call',
      () async {
        for (final resource in <String>[
          'http://api.example.com',
          'https://api.example.com/#x',
          'https://api.example.com/?a=1',
          'api.example.com',
        ]) {
          final built = _buildAuth(
            apiBaseUrl: 'https://api.example.com',
            clientId: 'oauth_client_test',
            handlers: {
              '/.well-known/openid-configuration': (r) =>
                  _discoveryOk('https://accounts.example.com/authorize'),
              '/oauth/token': (r) => _tokenOk(),
            },
          );
          final state = await performSocialSignIn(
            built.auth,
            SocialProvider.google,
            redirectUri: _kRedirectUri,
            authentication: AuthenticationRequest(resource: resource),
          );
          expect(state, isA<AuthStateError>(), reason: resource);
          final error = (state as AuthStateError).error;
          expect(error.code, SdkErrorCode.invalidConfig, reason: resource);
          expect(error.errorMessage, 'resource_invalid', reason: resource);
          expect(built.adapter.capturedAuthorizeUrl, isNull, reason: resource);
          expect(built.requests, isEmpty, reason: resource);
        }
      },
    );
  });

  group('prompt none', () {
    test('cannot be combined with another value: invalidConfig, no browser, '
        'no network call', () async {
      for (final prompt in <String>[
        'none login',
        'consent none',
        ' none  select_account ',
      ]) {
        expect(
          AuthenticationRequest(prompt: prompt).invalidReason,
          'prompt_invalid',
        );
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
        );
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
          authentication: AuthenticationRequest(prompt: prompt),
        );
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.invalidConfig);
        expect(error.errorMessage, 'prompt_invalid');
        expect(built.adapter.capturedAuthorizeUrl, isNull);
        expect(built.requests, isEmpty);
      }
    });

    test('alone, and several other values, are sent space-separated', () {
      expect(const AuthenticationRequest(prompt: 'none').toParameters(), {
        'prompt': 'none',
      });
      expect(
        const AuthenticationRequest(prompt: ' login   consent ').toParameters(),
        {'prompt': 'login consent'},
      );
    });
  });

  group('max_age and the ID token auth_time', () {
    const clientId = 'oauth_client_test';

    Future<AuthState> signIn(int? maxAge, String? idToken) {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: clientId,
        handlers: {
          '/.well-known/openid-configuration': (r) =>
              _discoveryOk('https://accounts.example.com/authorize'),
          '/oauth/token': (r) => _tokenWithIdToken(idToken),
        },
      );
      return performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
        authentication: AuthenticationRequest(maxAge: maxAge),
      );
    }

    String? refusal(AuthState state) =>
        state is AuthStateError ? state.error.errorMessage : null;

    test('an auth_time within maxAge plus the tolerance signs in', () async {
      final state = await signIn(60, _signIdToken(clientId, authTimeAgo: 100));
      expect(state, isA<AuthStateAuthenticated>());
    });

    test('an older auth_time is refused', () async {
      final state = await signIn(60, _signIdToken(clientId, authTimeAgo: 130));
      expect(refusal(state), 'id_token_auth_time_too_old');
    });

    test('an ID token without auth_time is refused', () async {
      final state = await signIn(60, _signIdToken(clientId));
      expect(refusal(state), 'id_token_auth_time_missing');
    });

    test('a token response without an ID token is refused', () async {
      final state = await signIn(60, null);
      expect(refusal(state), 'id_token_missing');
    });

    test('maxAge 0 is read literally: only the one-minute tolerance, counted '
        'from the start of the request', () async {
      expect(
        await signIn(0, _signIdToken(clientId, authTimeAgo: 30)),
        isA<AuthStateAuthenticated>(),
      );
      expect(
        refusal(await signIn(0, _signIdToken(clientId, authTimeAgo: 70))),
        'id_token_auth_time_too_old',
      );
      expect(
        refusal(await signIn(0, _signIdToken(clientId, authTimeAgo: 400))),
        'id_token_auth_time_too_old',
      );
    });

    test(
      'an auth_time in the future beyond the tolerance is refused',
      () async {
        expect(
          await signIn(60, _signIdToken(clientId, authTimeAgo: -30)),
          isA<AuthStateAuthenticated>(),
        );
        final state = await signIn(
          60,
          _signIdToken(clientId, authTimeAgo: -600),
        );
        expect(refusal(state), 'id_token_auth_time_future');
        expect((state as AuthStateError).error.code, SdkErrorCode.signInFailed);
      },
    );

    test('an extreme auth_time is refused without overflowing', () async {
      expect(
        refusal(
          await signIn(
            60,
            _signIdToken(clientId, authTime: -9223372036854775808),
          ),
        ),
        'id_token_auth_time_too_old',
      );
      expect(
        refusal(
          await signIn(
            60,
            _signIdToken(clientId, authTime: 9223372036854775807),
          ),
        ),
        'id_token_auth_time_future',
      );
      expect(
        refusal(await signIn(60, _signIdToken(clientId, authTime: 1e300))),
        'id_token_auth_time_future',
      );
    });

    test('maxAge must be a non-negative safe integer', () {
      expect(
        const AuthenticationRequest(maxAge: 9007199254740992).toParameters(),
        isNull,
      );
      expect(
        const AuthenticationRequest(maxAge: 9007199254740991).toParameters(),
        <String, String>{'max_age': '9007199254740991'},
      );
    });

    test('a refused auth_time revokes the issued refresh and access tokens '
        "at the issuer's revocation_endpoint and stores nothing", () async {
      final revoked = <Map<String, String>>[];
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: clientId,
        handlers: {
          '/.well-known/openid-configuration': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'issuer': _kIssuer,
              'authorization_endpoint':
                  'https://accounts.example.com/authorize',
              'token_endpoint': '$_kIssuer/oauth/token',
              'revocation_endpoint': '$_kIssuer/oauth/revoke',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
          '/oauth/token': (r) =>
              _tokenWithIdToken(_signIdToken(clientId, authTimeAgo: 3600)),
          '/oauth/revoke': (r) {
            revoked.add(r.bodyFields);
            return http.Response('', 200);
          },
        },
      );
      final state = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
        authentication: const AuthenticationRequest(maxAge: 60),
      );
      expect(refusal(state), 'id_token_auth_time_too_old');
      _expectBothRevoked(revoked, clientId);
      await _expectNothingStored(built.adapter);
    });

    /// A sign-in refused after the code exchange whose revocation answers
    /// only when [revocation] completes.
    ({RakomiAuth auth, Future<AuthState> outcome, Future<void> revoking})
    refusedWithGatedRevocation(
      String idToken,
      Completer<http.Response> revocation,
    ) {
      final revoking = Completer<void>();
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: clientId,
        handlers: {
          '/.well-known/openid-configuration': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'issuer': _kIssuer,
              'authorization_endpoint':
                  'https://accounts.example.com/authorize',
              'token_endpoint': '$_kIssuer/oauth/token',
              'revocation_endpoint': '$_kIssuer/oauth/revoke',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
          '/oauth/token': (r) => _tokenWithIdToken(idToken),
        },
        asyncHandlers: {
          '/oauth/revoke': (r) {
            // The refresh token's revocation is gated; the access token's
            // that follows answers at once.
            if (revoking.isCompleted) {
              return Future.value(http.Response('', 200));
            }
            revoking.complete();
            return revocation.future;
          },
        },
      );
      final outcome = performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
        authentication: const AuthenticationRequest(maxAge: 60),
      );
      return (auth: built.auth, outcome: outcome, revoking: revoking.future);
    }

    for (final (name, idToken, reason) in <(String, String Function(), String)>[
      (
        'an ID token that fails verification',
        () => _signIdToken('another_client', authTimeAgo: 5),
        'id_token_verify_failed',
      ),
      (
        'an auth_time outside maxAge',
        () => _signIdToken(clientId, authTimeAgo: 3600),
        'id_token_auth_time_too_old',
      ),
    ]) {
      test('$name: the refusal is returned only once the revocations '
          'answered', () async {
        final revocation = Completer<http.Response>();
        final flow = refusedWithGatedRevocation(idToken(), revocation);
        var returned = false;
        unawaited(flow.outcome.then((_) => returned = true));
        await flow.revoking;
        await pumpEventQueue();
        expect(returned, isFalse);
        final events = <AuthEvent>[];
        flow.auth.events.listen(events.add);
        revocation.complete(http.Response('', 200));
        final state = await flow.outcome;
        expect(refusal(state), reason);
        expect(flow.auth.authState, same(state));
        await pumpEventQueue();
        expect(
          events
              .singleWhere((e) => e.type == AuthEventType.signInFailed)
              .metadata?['issuedTokens'],
          'ended',
        );
      });

      test('$name: a revocation that never answers holds the refusal for '
          'refusedSignInRevokeWait at most', () async {
        final flow = refusedWithGatedRevocation(
          idToken(),
          Completer<http.Response>(),
        );
        flow.auth.refusedSignInRevokeWait = const Duration(milliseconds: 20);
        final events = <AuthEvent>[];
        flow.auth.events.listen(events.add);
        expect(refusal(await flow.outcome), reason);
        await pumpEventQueue();
        expect(
          events
              .singleWhere((e) => e.type == AuthEventType.signInFailed)
              .metadata?['issuedTokens'],
          'pending',
        );
      });

      test('$name: a refusal a newer sign-in overtook does not replace the '
          'signed-in state', () async {
        final revocation = Completer<http.Response>();
        final flow = refusedWithGatedRevocation(idToken(), revocation);
        final events = <AuthEvent>[];
        flow.auth.events.listen(events.add);
        await flow.revoking;
        final newer = await flow.auth.completeSignIn(<String, Object?>{
          'access_token': _signAccessToken(),
          'refresh_token': 'v1.refresh.newer',
          'expires_in': 900,
          'token_type': 'Bearer',
        }, oauthClientId: clientId);
        expect(newer, isA<AuthStateAuthenticated>());
        revocation.complete(http.Response('', 200));
        final state = await flow.outcome;
        expect(refusal(state), reason);
        expect(flow.auth.authState, same(newer));
        await pumpEventQueue();
        expect(
          events.where(
            (e) =>
                e.type == AuthEventType.signInFailed &&
                (e.errorMessage ?? '').contains(reason),
          ),
          hasLength(1),
        );
      });

      test('$name: a refusal a newer, itself refused sign-in overtook does '
          "not replace the newer sign-in's error", () async {
        final revocation = Completer<http.Response>();
        final flow = refusedWithGatedRevocation(idToken(), revocation);
        await flow.revoking;
        final newer = await flow.auth.completeSignIn(<String, Object?>{
          'access_token': 'not-a-jwt',
          'refresh_token': 'v1.refresh.newer',
          'expires_in': 900,
          'token_type': 'Bearer',
        }, oauthClientId: clientId);
        expect(refusal(newer), 'access_token_verify_failed');
        revocation.complete(http.Response('', 200));
        final state = await flow.outcome;
        expect(refusal(state), reason);
        // The older attempt's refusal is returned to its caller only; the
        // state stays the newer attempt's.
        expect(flow.auth.authState, same(newer));
        expect(refusal(flow.auth.authState), 'access_token_verify_failed');
      });

      test('$name: a refusal a sign-out overtook does not replace the '
          'signed-out state', () async {
        final revocation = Completer<http.Response>();
        final flow = refusedWithGatedRevocation(idToken(), revocation);
        final events = <AuthEvent>[];
        flow.auth.events.listen(events.add);
        await flow.revoking;
        await flow.auth.signOut(endBrowserSession: false);
        final afterSignOut = flow.auth.authState;
        expect(afterSignOut, isNot(isA<AuthStateError>()));
        revocation.complete(http.Response('', 200));
        final state = await flow.outcome;
        expect(refusal(state), reason);
        expect(flow.auth.authState, same(afterSignOut));
        await pumpEventQueue();
        expect(
          events.where(
            (e) =>
                e.type == AuthEventType.signInFailed &&
                (e.errorMessage ?? '').contains(reason),
          ),
          hasLength(1),
        );
      });
    }

    test('a revocation the endpoint refuses does not replace the auth_time '
        'refusal, and a refused refresh token revocation still revokes the '
        'access token', () async {
      final hints = <String?>[];
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: clientId,
        handlers: {
          '/.well-known/openid-configuration': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'issuer': _kIssuer,
              'authorization_endpoint':
                  'https://accounts.example.com/authorize',
              'token_endpoint': '$_kIssuer/oauth/token',
              'revocation_endpoint': '$_kIssuer/oauth/revoke',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
          '/oauth/token': (r) =>
              _tokenWithIdToken(_signIdToken(clientId, authTimeAgo: 3600)),
          '/oauth/revoke': (r) {
            hints.add(r.bodyFields['token_type_hint']);
            return http.Response('{"error":"invalid_request"}', 400);
          },
        },
      );
      final events = <AuthEvent>[];
      built.auth.events.listen(events.add);
      final state = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
        authentication: const AuthenticationRequest(maxAge: 60),
      );
      expect(hints, <String>['refresh_token', 'access_token']);
      expect(refusal(state), 'id_token_auth_time_too_old');
      expect((state as AuthStateError).error.code, SdkErrorCode.signInFailed);
      // The refusal's event says the end of the issued tokens was not confirmed.
      await pumpEventQueue();
      final failed = events.where((e) => e.type == AuthEventType.signInFailed);
      expect(failed, hasLength(1));
      expect(failed.single.metadata?['issuedTokens'], 'notConfirmed');
      expect(failed.single.metadata?['issuedTokensError'], isNotNull);
    });

    test(
      'tokens issued without a refresh token to an OAuth client are ended by '
      'revoking the access token',
      () async {
        final revoked = <Map<String, String>>[];
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: clientId,
          handlers: {
            '/.well-known/openid-configuration': (r) => http.Response(
              jsonEncode(<String, Object?>{
                'issuer': _kIssuer,
                'authorization_endpoint':
                    'https://accounts.example.com/authorize',
                'token_endpoint': '$_kIssuer/oauth/token',
                'revocation_endpoint': '$_kIssuer/oauth/revoke',
              }),
              200,
              headers: <String, String>{'content-type': 'application/json'},
            ),
            '/oauth/revoke': (r) {
              revoked.add(r.bodyFields);
              return http.Response('', 200);
            },
          },
        );
        final access = _signAccessToken();
        final state = await built.auth.completeSignIn(<String, Object?>{
          'access_token': access,
          'expires_in': 900,
          'token_type': 'Bearer',
        }, oauthClientId: clientId);
        expect(refusal(state), 'token_missing');
        for (var i = 0; i < 50 && revoked.isEmpty; i++) {
          await pumpEventQueue();
        }
        expect(revoked, hasLength(1));
        expect(revoked.single['token'], access);
        expect(revoked.single['token_type_hint'], 'access_token');
        expect(revoked.single['client_id'], clientId);
      },
    );

    test('without maxAge auth_time is not checked', () async {
      final state = await signIn(
        null,
        _signIdToken(clientId, authTimeAgo: 86400),
      );
      expect(state, isA<AuthStateAuthenticated>());
    });
  });

  group('nonce (OpenID Connect Core §3.1.2.1, §3.1.3.7 step 11)', () {
    const clientId = 'oauth_client_test';

    ({
      RakomiAuth auth,
      _RecordingBrowserAdapter adapter,
      List<Map<String, String>> revoked,
      Uri? Function() url,
    })
    build(http.Response Function() token) {
      final revoked = <Map<String, String>>[];
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: clientId,
        handlers: {
          '/.well-known/openid-configuration': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'issuer': _kIssuer,
              'authorization_endpoint':
                  'https://accounts.example.com/authorize',
              'token_endpoint': '$_kIssuer/oauth/token',
              'revocation_endpoint': '$_kIssuer/oauth/revoke',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
          '/oauth/token': (r) => token(),
          '/oauth/revoke': (r) {
            revoked.add(r.bodyFields);
            return http.Response('', 200);
          },
        },
      );
      return (
        auth: built.auth,
        adapter: built.adapter,
        revoked: revoked,
        url: () => built.adapter.capturedAuthorizeUrl,
      );
    }

    Future<AuthState> signIn(RakomiAuth auth) => performSocialSignIn(
      auth,
      SocialProvider.google,
      redirectUri: _kRedirectUri,
    );

    String? refusal(AuthState state) =>
        state is AuthStateError ? state.error.errorMessage : null;

    test(
      'every authorization request carries a new 43-character nonce',
      () async {
        final b = build(_tokenOk);
        await signIn(b.auth);
        final first = b.url()!.queryParameters['nonce'];
        await signIn(b.auth);
        final second = b.url()!.queryParameters['nonce'];
        expect(first, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
        expect(second, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
        expect(second, isNot(first));
      },
    );

    test('an ID token carrying the nonce sent signs in', () async {
      final b = build(() => _tokenWithIdToken(_signIdToken(clientId)));
      expect(await signIn(b.auth), isA<AuthStateAuthenticated>());
      expect(b.revoked, isEmpty);
    });

    test('should-FAIL: another nonce is refused, the refresh and access '
        'tokens revoked and nothing stored', () async {
      final b = build(
        () => _tokenWithIdToken(_signIdToken(clientId, nonce: 'another-nonce')),
      );
      final state = await signIn(b.auth);
      expect(refusal(state), 'id_token_nonce_mismatch');
      expect((state as AuthStateError).error.code, SdkErrorCode.signInFailed);
      _expectBothRevoked(b.revoked, clientId);
      await _expectNothingStored(b.adapter);
    });

    test('should-FAIL: an ID token without a nonce is refused', () async {
      final b = build(
        () => _tokenWithIdToken(_signIdToken(clientId), stampNonce: false),
      );
      expect(refusal(await signIn(b.auth)), 'id_token_nonce_mismatch');
      _expectBothRevoked(b.revoked, clientId);
      await _expectNothingStored(b.adapter);
    });

    test('should-FAIL: a non-string nonce is refused', () async {
      final b = build(
        () => _tokenWithIdToken(_signIdToken(clientId, nonce: 42)),
      );
      expect(refusal(await signIn(b.auth)), 'id_token_nonce_mismatch');
    });

    test('should-FAIL: a token response without an ID token is refused, '
        'without maxAge too', () async {
      final b = build(() => _tokenWithIdToken(null));
      expect(refusal(await signIn(b.auth)), 'id_token_missing');
      _expectBothRevoked(b.revoked, clientId);
      await _expectNothingStored(b.adapter);
    });
  });

  group('redirect URI shape — the server registration rules', () {
    for (final redirectUri in <String>[
      'myapp://callback',
      'myapp:',
      'com.example.app://',
      'com.example.app:/cb#x',
    ]) {
      test(
        '$redirectUri throws ArgumentError before any request or browser',
        () async {
          final built = _buildAuth(
            apiBaseUrl: 'https://api.example.com',
            clientId: 'oauth_client_test',
          );
          await expectLater(
            performSocialSignIn(
              built.auth,
              SocialProvider.google,
              redirectUri: redirectUri,
            ),
            throwsA(
              isA<ArgumentError>().having(
                (e) => '${e.message}',
                'message',
                contains('Cannot be registered on an OAuth client'),
              ),
            ),
          );
          expect(built.adapter.capturedAuthorizeUrl, isNull);
          expect(built.requests, isEmpty);
        },
      );
    }
  });

  group('authorization_endpoint resolution', () {
    test(
      'live discovery success — the browser is opened at the DISCOVERED endpoint',
      () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) => _tokenOk(),
          },
        );
        await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
        );
        final url = built.adapter.capturedAuthorizeUrl;
        expect(url, isNotNull);
        expect(url!.origin, 'https://accounts.example.com');
        expect(url.path, '/authorize');
      },
    );

    test(
      "the code is exchanged at the discovery document's token_endpoint",
      () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/oauth-authorization-server': (r) => http.Response(
              jsonEncode(<String, Object?>{
                'issuer': _kIssuer,
                'authorization_endpoint':
                    'https://accounts.example.com/authorize',
                'token_endpoint': '$_kIssuer/as/token',
              }),
              200,
              headers: <String, String>{'content-type': 'application/json'},
            ),
            '/as/token': (r) => _tokenOk(),
          },
        );
        await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
        );
        final exchanged = built.requests.where(
          (r) => r.method == 'POST' && r.url.path == '/as/token',
        );
        expect(exchanged, hasLength(1));
        expect(exchanged.single.url.origin, _kIssuer);
        expect(
          built.requests.where((r) => r.url.path == '/oauth/token'),
          isEmpty,
        );
      },
    );

    test('discovery that does not answer: no URL is guessed, the sign-in '
        'fails before the browser opens', () async {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        handlers: {
          '/.well-known/oauth-authorization-server': (r) =>
              http.Response('', 503),
          '/.well-known/openid-configuration': (r) => http.Response('', 503),
          '/oauth/token': (r) => _tokenOk(),
        },
      );
      final state = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      expect(state, isA<AuthStateError>());
      expect(
        (state as AuthStateError).error.errorMessage,
        'discovery_unavailable',
      );
      expect(built.adapter.capturedAuthorizeUrl, isNull);
      expect(
        built.requests.where((r) => r.url.path == '/oauth/token'),
        isEmpty,
      );
    });

    test('a discovery document of another issuer is refused: no browser, '
        'no code exchange', () async {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        handlers: {
          '/.well-known/oauth-authorization-server': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'issuer': 'https://evil.example.com',
              'authorization_endpoint': 'https://evil.example.com/authorize',
              'token_endpoint': 'https://evil.example.com/oauth/token',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
          '/oauth/token': (r) => _tokenOk(),
        },
      );
      final state = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      expect(state, isA<AuthStateError>());
      expect(
        (state as AuthStateError).error.errorMessage,
        'discovery_untrusted',
      );
      expect(built.adapter.capturedAuthorizeUrl, isNull);
      expect(
        built.requests.where((r) => r.url.path == '/oauth/token'),
        isEmpty,
      );
    });

    test(
      'an insecure token_endpoint makes the whole document untrusted',
      () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/oauth-authorization-server': (r) => http.Response(
              jsonEncode(<String, Object?>{
                'issuer': _kIssuer,
                'authorization_endpoint':
                    'https://accounts.example.com/authorize',
                'token_endpoint': 'http://api.example.com/oauth/token',
              }),
              200,
              headers: <String, String>{'content-type': 'application/json'},
            ),
          },
        );
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
        );
        expect(
          (state as AuthStateError).error.errorMessage,
          'discovery_untrusted',
        );
        expect(built.adapter.capturedAuthorizeUrl, isNull);
      },
    );

    test('no discovery document at all (local dev without one) fails closed '
        'with a typed error, opens no browser', () async {
      final built = _buildAuth(
        apiBaseUrl: 'http://localhost:3001',
        clientId: 'oauth_client_test',
      );
      final state = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      expect(state, isA<AuthStateError>());
      expect((state as AuthStateError).error.code, SdkErrorCode.invalidConfig);
      expect(built.adapter.capturedAuthorizeUrl, isNull);
    });
  });

  group('authorize request shape', () {
    test(
      'carries response_type, client_id, redirect_uri, PKCE, and a provider hint',
      () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) => _tokenOk(),
          },
        );
        await performSocialSignIn(
          built.auth,
          SocialProvider.github,
          redirectUri: _kRedirectUri,
        );
        final params = built.adapter.capturedAuthorizeUrl!.queryParameters;
        expect(params['response_type'], 'code');
        expect(params['client_id'], 'oauth_client_test');
        expect(params['redirect_uri'], _kRedirectUri);
        expect(params['code_challenge_method'], 'S256');
        expect(params['code_challenge'], isNotEmpty);
        expect(params['state'], isNotEmpty);
        expect(params['provider'], 'github');
        // `openid` brings the ID token a later RP-initiated logout needs.
        expect(params['scope'], 'openid profile email');
      },
    );
  });

  group('the callback must be the redirect URI the flow sent', () {
    for (final base in <String>[
      'com.example.app:/elsewhere',
      'com.example.app://evil/callback',
      'https://app.example.com/oauth/other',
    ]) {
      test('a callback at $base is refused before the code exchange', () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) => _tokenOk(),
          },
        );
        built.adapter.forcedCallbackBase = base;
        final redirect = base.startsWith('https')
            ? 'https://app.example.com/oauth/callback'
            : 'com.example.app:/callback';
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: redirect,
        );
        expect(state, isA<AuthStateError>());
        final error = (state as AuthStateError).error;
        expect(error.errorMessage, 'callback_redirect_mismatch');
        expect(error.reason, SdkErrorReason.oauthRedirectMismatch);
        expect(
          built.requests.where((r) => r.url.path == '/oauth/token'),
          isEmpty,
        );
      });
    }
  });

  // RFC 9207: the authorization response names its issuer.
  group('the iss of the authorization response', () {
    http.Response discovery({bool? announcesIss}) => http.Response(
      jsonEncode(<String, Object?>{
        'issuer': _kIssuer,
        'authorization_endpoint': 'https://accounts.example.com/authorize',
        'token_endpoint': '$_kIssuer/oauth/token',
        'authorization_response_iss_parameter_supported': ?announcesIss,
      }),
      200,
      headers: <String, String>{'content-type': 'application/json'},
    );

    Future<(AuthState, List<http.Request>)> signIn({
      String? iss,
      bool? announcesIss,
      bool errorResponse = false,
    }) async {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        handlers: {
          '/.well-known/openid-configuration': (r) =>
              discovery(announcesIss: announcesIss),
          '/oauth/token': (r) => _tokenOk(),
        },
      );
      built.adapter.onCallbackQuery = (state) => <String>[
        if (errorResponse) 'error=access_denied' else 'code=auth_code_xyz',
        'state=$state',
        if (iss != null) 'iss=${Uri.encodeQueryComponent(iss)}',
      ].join('&');
      final result = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      return (result, built.requests);
    }

    List<http.Request> exchanges(List<http.Request> requests) =>
        requests.where((r) => r.url.path == '/oauth/token').toList();

    test('another issuer is refused before the code exchange', () async {
      final (state, requests) = await signIn(iss: 'https://evil.example');
      expect((state as AuthStateError).error.errorMessage, 'iss_mismatch');
      expect(exchanges(requests), isEmpty);
    });

    test('the configured issuer is accepted', () async {
      final (state, _) = await signIn(iss: _kIssuer, announcesIss: true);
      expect(state, isA<AuthStateAuthenticated>());
    });

    test('should-FAIL: the issuer with a trailing slash is another issuer '
        '(RFC 9207 §2.4 simple string comparison)', () async {
      final (state, requests) = await signIn(
        iss: '$_kIssuer/',
        announcesIss: true,
      );
      expect((state as AuthStateError).error.errorMessage, 'iss_mismatch');
      expect(exchanges(requests), isEmpty);
    });

    test('an error response from another issuer is refused as such', () async {
      final (state, _) = await signIn(
        iss: 'https://evil.example',
        errorResponse: true,
      );
      expect((state as AuthStateError).error.errorMessage, 'iss_mismatch');
    });

    test('two iss values are refused, whichever comes first', () async {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        handlers: {
          '/.well-known/openid-configuration': (r) => discovery(),
          '/oauth/token': (r) => _tokenOk(),
        },
      );
      built.adapter.onCallbackQuery = (state) => <String>[
        'code=auth_code_xyz',
        'state=$state',
        'iss=${Uri.encodeQueryComponent(_kIssuer)}',
        'iss=${Uri.encodeQueryComponent('https://evil.example')}',
      ].join('&');
      final state = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      expect((state as AuthStateError).error.errorMessage, 'iss_duplicate');
      expect(exchanges(built.requests), isEmpty);
    });

    for (final name in ['code', 'state']) {
      test('two $name values are refused (RFC 6749 §3.1)', () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/openid-configuration': (r) => discovery(),
            '/oauth/token': (r) => _tokenOk(),
          },
        );
        built.adapter.onCallbackQuery = (state) => <String>[
          'code=auth_code_xyz',
          'state=$state',
          'iss=${Uri.encodeQueryComponent(_kIssuer)}',
          '$name=other',
        ].join('&');
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
        );
        expect(
          (state as AuthStateError).error.errorMessage,
          '${name}_duplicate',
        );
        expect(exchanges(built.requests), isEmpty);
      });
    }

    test('a missing iss is refused when the issuer announces it', () async {
      final (state, requests) = await signIn(announcesIss: true);
      expect((state as AuthStateError).error.errorMessage, 'iss_missing');
      expect(exchanges(requests), isEmpty);
    });

    test(
      'a missing iss is accepted when the issuer does not announce it',
      () async {
        final (state, _) = await signIn(announcesIss: false);
        expect(state, isA<AuthStateAuthenticated>());
      },
    );
  });

  // RFC 6749 §4.1.2.1: an error response carries the request's state too.
  group('the state of an error response', () {
    Future<(AuthState, _RecordingBrowserAdapter, List<http.Request>)> signIn(
      String Function(String state) query,
    ) async {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        handlers: {
          '/.well-known/openid-configuration': (r) =>
              _discoveryOk('https://accounts.example.com/authorize'),
          '/oauth/token': (r) => _tokenOk(),
        },
      );
      built.adapter.onCallbackQuery = query;
      final result = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      return (result, built.adapter, built.requests);
    }

    Future<Map<String, String>> storedFlowState(
      _RecordingBrowserAdapter adapter,
    ) async => <String, String>{
      ...await adapter.storageReadByPrefix('rakomi.v1.oauth_state.'),
      ...await adapter.storageReadByPrefix('rakomi.v1.pkce_verifier.'),
    };

    Future<void> expectStateMismatch(String Function(String state) q) async {
      final (state, adapter, requests) = await signIn(q);
      final error = (state as AuthStateError).error;
      expect(error.code, SdkErrorCode.csrfMismatch);
      expect(error.reason, SdkErrorReason.oauthStateMismatch);
      expect(error.providerError, isNull);
      // The stored state and PKCE verifier are consumed all the same.
      expect(adapter.flowStateAtLaunch, hasLength(2));
      expect(await storedFlowState(adapter), isEmpty);
      expect(requests.where((r) => r.url.path == '/oauth/token'), isEmpty);
    }

    test('should-FAIL: an error response with another state is a state '
        'mismatch, not the error it carries', () async {
      await expectStateMismatch((_) => 'error=access_denied&state=other');
    });

    test('should-FAIL: an error response without a state is a state '
        'mismatch', () async {
      await expectStateMismatch((_) => 'error=access_denied');
    });

    test('should-PASS: the error response to this request is its error, '
        'its state consumed', () async {
      final (state, adapter, _) = await signIn(
        (s) => 'error=access_denied&state=$s',
      );
      final error = (state as AuthStateError).error;
      expect(error.code, SdkErrorCode.oauthCallbackError);
      expect(error.providerError, 'access_denied');
      expect(adapter.flowStateAtLaunch, hasLength(2));
      expect(await storedFlowState(adapter), isEmpty);
    });
  });

  // A flow that ends before its callback's state is checked spends its stored
  // state and PKCE verifier all the same (the React and React Native rule).
  group('a flow that ends before the state check spends it', () {
    Future<(AuthState, _RecordingBrowserAdapter)> signIn(
      void Function(_RecordingBrowserAdapter adapter) arrange,
    ) async {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        handlers: {
          '/.well-known/openid-configuration': (r) =>
              _discoveryOk('https://accounts.example.com/authorize'),
          '/oauth/token': (r) => _tokenOk(),
        },
      );
      arrange(built.adapter);
      final result = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      return (result, built.adapter);
    }

    Future<void> expectSpent(_RecordingBrowserAdapter adapter) async {
      expect(adapter.flowStateAtLaunch, hasLength(2));
      expect(<String, String>{
        ...await adapter.storageReadByPrefix('rakomi.v1.oauth_state.'),
        ...await adapter.storageReadByPrefix('rakomi.v1.pkce_verifier.'),
      }, isEmpty);
    }

    test('an iss refusal', () async {
      final (state, adapter) = await signIn(
        (a) =>
            a.onCallbackQuery = (s) =>
                'code=auth_code_xyz&state=$s&iss=https%3A%2F%2Fevil.example',
      );
      expect((state as AuthStateError).error.errorMessage, 'iss_mismatch');
      await expectSpent(adapter);
    });

    test('a callback at another redirect URI', () async {
      final (state, adapter) = await signIn(
        (a) => a.forcedCallbackBase = 'com.example.app://evil/callback',
      );
      expect(
        (state as AuthStateError).error.errorMessage,
        'callback_redirect_mismatch',
      );
      await expectSpent(adapter);
    });

    test('a cancelled browser', () async {
      final (state, adapter) = await signIn(
        (a) => a.forcedLaunchError = Exception('CANCELLED'),
      );
      expect(
        (state as AuthStateError).error.reason,
        SdkErrorReason.oauthUserCancelled,
      );
      await expectSpent(adapter);
    });

    // A storage that cannot delete the spent flow must not replace the
    // sign-in's own error with its exception.
    void deleteThrows(_RecordingBrowserAdapter a) {
      a.beforeDelete = (key) async {
        if (key.contains('oauth_state') || key.contains('pkce_verifier')) {
          throw StateError('keystore unavailable');
        }
      };
    }

    test(
      'a cancelled browser reports the cancel when the delete throws',
      () async {
        final (state, _) = await signIn((a) {
          a.forcedLaunchError = Exception('CANCELLED');
          deleteThrows(a);
        });
        expect(
          (state as AuthStateError).error.reason,
          SdkErrorReason.oauthUserCancelled,
        );
      },
    );

    test(
      'a refused callback reports its own error when the delete throws',
      () async {
        final (state, _) = await signIn((a) {
          a.forcedCallbackBase = 'com.example.app://evil/callback';
          deleteThrows(a);
        });
        expect(
          (state as AuthStateError).error.errorMessage,
          'callback_redirect_mismatch',
        );
      },
    );
  });

  // A sign-in that fails while a session is signed in (a step-up cancelled,
  // refused, or answered with an error) leaves that session as it was.
  group('a failed sign-in and the session that is there', () {
    Future<
      ({
        RakomiAuth auth,
        AuthState before,
        AuthState outcome,
        List<AuthEvent> events,
      })
    >
    stepUp(
      String Function(String state) query, {
      http.Response Function(http.Request)? token,
      bool signedIn = true,
      AuthenticationRequest? authentication,
    }) async {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        handlers: {
          '/.well-known/openid-configuration': (r) => http.Response(
            jsonEncode(<String, Object?>{
              'issuer': _kIssuer,
              'authorization_endpoint':
                  'https://accounts.example.com/authorize',
              'token_endpoint': '$_kIssuer/oauth/token',
              'revocation_endpoint': '$_kIssuer/oauth/revoke',
            }),
            200,
            headers: <String, String>{'content-type': 'application/json'},
          ),
          '/oauth/token': token ?? (r) => _tokenOk(),
          '/oauth/revoke': (r) => http.Response('', 200),
        },
      );
      if (signedIn) {
        final first = await built.auth.completeSignIn(<String, Object?>{
          'access_token': _signAccessToken(),
          'refresh_token': 'v1.refresh.first',
          'expires_in': 900,
          'token_type': 'Bearer',
        }, oauthClientId: 'oauth_client_test');
        expect(first, isA<AuthStateAuthenticated>());
      }
      final before = built.auth.authState;
      final events = <AuthEvent>[];
      built.auth.events.listen(events.add);
      built.adapter.onCallbackQuery = query;
      final outcome = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
        authentication: authentication,
      );
      await pumpEventQueue();
      return (
        auth: built.auth,
        before: before,
        outcome: outcome,
        events: events,
      );
    }

    int failures(List<AuthEvent> events) =>
        events.where((e) => e.type == AuthEventType.signInFailed).length;

    test('should-FAIL: an error answer to a step-up does not sign the session '
        'out; the error is returned and on events', () async {
      final run = await stepUp((s) => 'error=login_required&state=$s');
      expect(
        (run.outcome as AuthStateError).error.providerError,
        'login_required',
      );
      expect(run.auth.authState, same(run.before));
      expect(failures(run.events), 1);
    });

    test('should-FAIL: a step-up refused after the code exchange does not sign '
        'the session out', () async {
      final run = await stepUp(
        (s) => 'code=auth_code_xyz&state=$s',
        token: (r) => _tokenWithIdToken(
          _signIdToken('oauth_client_test', authTimeAgo: 3600),
        ),
        authentication: const AuthenticationRequest(maxAge: 60),
      );
      expect(
        (run.outcome as AuthStateError).error.errorMessage,
        'id_token_auth_time_too_old',
      );
      expect(run.auth.authState, same(run.before));
      expect(failures(run.events), 1);
    });

    test('should-PASS: a refused first sign-in leaves the state as the error, '
        'there being no session to keep', () async {
      final run = await stepUp(
        (s) => 'error=access_denied&state=$s',
        signedIn: false,
      );
      expect(run.auth.authState, same(run.outcome));
      expect(run.auth.authState, isA<AuthStateError>());
    });
  });

  group('claimed https redirect (RFC 8252 §7.2)', () {
    test(
      'is the redirect_uri, the browser callback and the exchange redirect_uri',
      () async {
        const claimed = 'https://app.example.com/oauth/callback';
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) => _tokenOk(),
          },
        );
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: claimed,
        );
        expect(
          built.adapter.capturedAuthorizeUrl!.queryParameters['redirect_uri'],
          claimed,
        );
        expect(built.adapter.capturedCallbackUri, Uri.parse(claimed));
        final call = built.requests.firstWhere(
          (r) => r.url.path == '/oauth/token',
        );
        expect(Uri(query: call.body).queryParameters['redirect_uri'], claimed);
        expect(state, isA<AuthStateAuthenticated>());
      },
    );
  });

  // iOS before 17.4 / macOS before 14.4: no `https` callback for
  // ASWebAuthenticationSession; flutter_web_auth_2 would pass `https` as a
  // custom scheme and the sheet would never return. Same refusal as Swift.
  group('claimed https redirect on an OS without https callbacks', () {
    test(
      'fails closed with redirect_uri_https_unsupported_os, opens no browser, '
      'makes no network call',
      () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          httpsCallback: false,
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) => _tokenOk(),
          },
        );
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: 'https://app.example.com/oauth/callback',
        );
        expect(state, isA<AuthStateError>());
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.invalidConfig);
        expect(error.reason, SdkErrorReason.oauthRedirectMismatch);
        expect(error.errorMessage, 'redirect_uri_https_unsupported_os');
        expect(built.adapter.capturedAuthorizeUrl, isNull);
        expect(built.requests, isEmpty);
      },
    );

    test('a private-use scheme still signs in there', () async {
      final built = _buildAuth(
        apiBaseUrl: 'https://api.example.com',
        clientId: 'oauth_client_test',
        httpsCallback: false,
        handlers: {
          '/.well-known/openid-configuration': (r) =>
              _discoveryOk('https://accounts.example.com/authorize'),
          '/oauth/token': (r) => _tokenOk(),
        },
      );
      final state = await performSocialSignIn(
        built.auth,
        SocialProvider.google,
        redirectUri: _kRedirectUri,
      );
      expect(state, isA<AuthStateAuthenticated>());
    });
  });

  group('ephemeral browser session', () {
    for (final ephemeral in <bool?>[null, true, false]) {
      test('preferEphemeralBrowserSession=$ephemeral reaches the browser '
          '(default true)', () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          preferEphemeralBrowserSession: ephemeral,
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) => _tokenOk(),
          },
        );
        await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
        );
        expect(built.adapter.capturedPreferEphemeral, ephemeral ?? true);
      });
    }
  });

  group('code exchange — POST /oauth/token', () {
    test(
      'form-urlencoded RFC 6749 §4.1.3 body, no X-API-Key, no tenant_id',
      () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) => _tokenOk(),
          },
        );
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
        );
        final call = built.requests.firstWhere(
          (r) => r.url.path == '/oauth/token',
        );
        expect(
          call.headers['content-type'],
          startsWith('application/x-www-form-urlencoded'),
        );
        expect(call.headers.containsKey('X-API-Key'), isFalse);
        final body = Uri(query: call.body).queryParameters;
        expect(body['grant_type'], 'authorization_code');
        expect(body['code'], 'auth_code_xyz');
        expect(body['redirect_uri'], _kRedirectUri);
        expect(body['client_id'], 'oauth_client_test');
        expect(body.containsKey('code_verifier'), isTrue);
        expect(body.containsKey('tenant_id'), isFalse);
        expect(state, isA<AuthStateAuthenticated>());
      },
    );

    test(
      'an RFC 6749 §5.2 error body maps to codeExchangeFailed with providerError',
      () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            '/.well-known/openid-configuration': (r) =>
                _discoveryOk('https://accounts.example.com/authorize'),
            '/oauth/token': (r) => http.Response(
              jsonEncode(<String, Object?>{
                'error': 'invalid_grant',
                'error_description': 'code expired',
              }),
              400,
            ),
          },
        );
        final state = await performSocialSignIn(
          built.auth,
          SocialProvider.google,
          redirectUri: _kRedirectUri,
        );
        expect(state, isA<AuthStateError>());
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.codeExchangeFailed);
        expect(error.providerError, 'invalid_grant');
      },
    );
  });
}

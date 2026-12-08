// Story flutter-poc-app-authenticates-with-rakomi-flutter-sdk (bundle-80), operator follow-up
// 2026-09-06: the social/browser flow called endpoints that never existed
// (`/v1/auth/oauth/<provider>/start`, `/v1/auth/oauth/callback`) — the same class of door the
// iOS PoC recorded and left unfixed. Rewritten to the standard RFC 8252 browser + RFC 7636 PKCE
// contract `@rakomi/react-native`'s `startSocialSignIn` already uses: an authorization request
// to a discovered/derived `authorization_endpoint`, and a form-urlencoded RFC 6749 §4.1.3
// exchange at `POST {apiBaseUrl}/oauth/token`. These tests assert the wire contract AND the
// fail-closed "not configured" behavior end to end.

import 'dart:convert';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';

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
    header: <String, Object?>{'alg': 'RS256', 'typ': 'JWT', 'kid': 'k1'},
  );
  return jwt.sign(privateKey, algorithm: djw.JWTAlgorithm.RS256);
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

  /// Builds the callback query from the `state` sent, when set.
  String Function(String state)? onCallbackQuery;

  @override
  Future<String> launchSystemBrowser(
    Uri url, {
    required Uri callbackUri,
    required bool preferEphemeral,
  }) async {
    capturedAuthorizeUrl = url;
    capturedCallbackUri = callbackUri;
    capturedPreferEphemeral = preferEphemeral;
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
  }),
  200,
  headers: <String, String>{'content-type': 'application/json'},
);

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
      'discovery unreachable — falls back to the api.->accounts. host convention',
      () async {
        final built = _buildAuth(
          apiBaseUrl: 'https://api.example.com',
          clientId: 'oauth_client_test',
          handlers: {
            // discovery 404s — no handler registered for it, default 404.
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
      'discovery unreachable AND no api./accounts. convention (e.g. local dev) '
      '— fails closed with a typed error, opens no browser',
      () async {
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
        expect(
          (state as AuthStateError).error.code,
          SdkErrorCode.invalidConfig,
        );
        expect(built.adapter.capturedAuthorizeUrl, isNull);
      },
    );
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

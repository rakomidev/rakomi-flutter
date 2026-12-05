import 'dart:async';

import 'package:flutter/foundation.dart' show kIsWeb, visibleForTesting;
import 'package:http/http.dart' as http;

import '../auth/auth_controller.dart';
import '../auth/auth_event.dart';
import '../auth/auth_state.dart';
import '../auth/errors.dart';
import '../auth/social_provider.dart';
import '../internal/http_client.dart';
import '../internal/jwt_verify.dart' show stripTrailingSlash;
import '../internal/version.dart';
import 'oauth_state.dart';
import 'redirect_uri_shape.dart';

/// OAuth/PKCE flow orchestration — standard RFC 8252 browser-based
/// Authorization Code + PKCE (RFC 7636 S256), the SAME contract
/// `@rakomi/react-native`'s `startSocialSignIn` uses:
///
/// 1. Resolve the hosted-login `authorization_endpoint` — live OIDC
///    discovery (`GET {apiBaseUrl}/.well-known/openid-configuration`) first,
///    falling back to the platform's `api.` → `accounts.` host-naming
///    convention (frozen path `/authorize`) only when discovery is
///    unreachable. The routing host that answers `/v1/auth/*` is NOT always
///    the host that renders a login page — sending the system browser to
///    the wrong one lands on a JSON API response instead of a login form.
/// 2. Open the system browser (`RakomiNativeAdapter.launchSystemBrowser`) at
///    `{authorization_endpoint}?response_type=code&client_id=…&redirect_uri=
///    …&state=…&code_challenge=…&code_challenge_method=S256&provider=…`.
/// 3. On the redirect callback, validate `state` (persisted, single-use,
///    constant-time) and the optional `iss` (RFC 9700 §4.4 mix-up defense).
/// 4. Exchange the code at `POST {apiBaseUrl}/oauth/token`
///    (`application/x-www-form-urlencoded`, RFC 6749 §4.1.3) —
///    `grant_type=authorization_code`, `code`, `code_verifier`,
///    `redirect_uri`, `client_id`. No `X-API-Key`: a PUBLIC OAuth client
///    proves itself with PKCE alone (RFC 6749 §2.1 + OAuth 2.1 §4.1.1), the
///    same as every other Rakomi SDK's browser flow.
///
/// **Fails closed** when `RakomiAuth.clientId` is not configured — no
/// browser is opened and no network call is made; the caller gets a typed
/// `SdkError(code: invalidConfig)` instead of a browser session that can
/// never complete. `RakomiSignInForm`/`RakomiSignInButton` check the same
/// condition to avoid rendering a button that would only hit this path.
/// The scope a browser sign-in requests.
const String kBrowserSignInScope = 'openid profile email';

extension RakomiOAuthFlow on RakomiAuth {
  Future<AuthState> signInWithProviderImpl(
    SocialProvider provider, {
    required String redirectUri,
  }) async {
    final id = clientId;
    if (id == null || id.isEmpty) {
      return _failClosed('oauth_client_id_missing');
    }
    // A claimed `https` redirect needs an `https` callback of the system
    // browser (iOS 17.4, macOS 14.4); before it the sheet never intercepts the
    // redirect and sign-in would never return. Same refusal as the Swift SDK.
    if (Uri.tryParse(redirectUri)?.scheme.toLowerCase() == 'https' &&
        !adapter.supportsHttpsCallback) {
      return _failClosed(
        'redirect_uri_https_unsupported_os',
        reason: SdkErrorReason.oauthRedirectMismatch,
      );
    }

    emitAppState(
      AuthEventType.signInAttempted,
      AuthEventSeverity.info,
      metadata: <String, Object?>{'provider': provider.wire},
    );

    final inner = adapter.httpClient;
    if (inner is! http.Client) {
      throw StateError('Adapter httpClient must be a package:http Client');
    }
    final httpClient = RakomiHttpClient(
      inner,
      userAgent: rakomiFlutterUserAgent,
    );

    final resolved = await _resolveAuthorizationEndpoint(
      httpClient,
      apiBaseUrl,
    );
    final endpoint = resolved.endpoint;
    if (endpoint == null) {
      return _failClosed(
        resolved.error ?? 'oauth_authorization_endpoint_unresolved',
      );
    }

    final persisted = PersistedOAuthState(tenantId: tenantId, adapter: adapter);
    final bundle = await persisted.begin();

    // RFC 6749 §4.1.1 authorization request + RFC 7636 PKCE. `provider` is an
    // OPTIONAL hint (mirrors `@rakomi/sdk-core`'s `buildAuthorizationUrl`) —
    // the hosted login page renders its own picker regardless.
    final base = Uri.parse(endpoint);
    final authorizeUrl = base.replace(
      queryParameters: <String, String>{
        ...base.queryParameters,
        'response_type': 'code',
        'client_id': id,
        'redirect_uri': redirectUri,
        'state': bundle.state,
        'code_challenge': bundle.challenge,
        'code_challenge_method': 'S256',
        // `openid` brings the ID token a later RP-initiated logout names as
        // its `id_token_hint`; the same default as the Swift SDK.
        'scope': kBrowserSignInScope,
        'provider': provider.wire,
      },
    );

    final String callbackUrl;
    try {
      callbackUrl = await adapter.launchSystemBrowser(
        authorizeUrl,
        callbackUri: Uri.parse(redirectUri),
        preferEphemeral: preferEphemeralBrowserSession,
      );
    } on Exception catch (e) {
      final msg = '$e';
      final reason =
          msg.contains('CANCELED') ||
              msg.contains('CANCELLED') ||
              msg.contains('cancel')
          ? SdkErrorReason.oauthUserCancelled
          : SdkErrorReason.oauthProviderError;
      final state = AuthStateError(
        SdkError(
          code: SdkErrorCode.oauthCallbackError,
          reason: reason,
          errorMessage: reason == SdkErrorReason.oauthUserCancelled
              ? null
              : 'system_browser_unavailable',
        ),
      );
      setState(state);
      emitAppState(
        AuthEventType.signInFailed,
        AuthEventSeverity.security,
        errorMessage: state.error.toString(),
      );
      return state;
    }

    return _consumeCallback(
      callbackUrl: callbackUrl,
      persisted: persisted,
      oneTimeId: bundle.oneTimeId,
      redirectUri: redirectUri,
      clientId: id,
    );
  }

  /// Fail closed: no browser opened, no network call made. Typed, emitted,
  /// audited — never a thrown exception (`errors.dart`'s own contract).
  AuthState _failClosed(
    String errorMessage, {
    SdkErrorReason reason = SdkErrorReason.unknown,
  }) {
    final state = AuthStateError(
      SdkError(
        code: SdkErrorCode.invalidConfig,
        reason: reason,
        errorMessage: errorMessage,
      ),
    );
    setState(state);
    emitAppState(
      AuthEventType.signInFailed,
      AuthEventSeverity.warning,
      errorMessage: errorMessage,
    );
    return state;
  }

  Future<AuthState> _consumeCallback({
    required String callbackUrl,
    required PersistedOAuthState persisted,
    required String oneTimeId,
    required String redirectUri,
    required String clientId,
  }) async {
    // The answer must arrive at the redirect URI this flow sent: same scheme,
    // host, port and path (the browser matches a private-use callback on its
    // scheme alone).
    final callback = Uri.tryParse(callbackUrl);
    if (callback == null ||
        !callbackMatches(callbackUrl, Uri.parse(redirectUri))) {
      const state = AuthStateError(
        SdkError(
          code: SdkErrorCode.oauthCallbackError,
          reason: SdkErrorReason.oauthRedirectMismatch,
          errorMessage: 'callback_redirect_mismatch',
        ),
      );
      setState(state);
      return state;
    }
    final params = callback.queryParameters;
    // RFC 9700 §4.4 / RFC 9207 mix-up defense, on an error response too (an
    // error from another issuer is not this flow's): an `iss` that is present
    // must be the configured issuer; a server that announces `iss` on every
    // authorization response gets no answer without it.
    final iss = params['iss'];
    final String? issError;
    if ((callback.queryParametersAll['iss']?.length ?? 0) > 1) {
      // Two `iss` values: which one the response means is not decidable.
      issError = 'iss_duplicate';
    } else if (iss != null) {
      issError = stripTrailingSlash(iss) == stripTrailingSlash(issuer)
          ? null
          : 'iss_mismatch';
    } else {
      issError = await issuerAnnouncesIssParameter() ? 'iss_missing' : null;
    }
    if (issError != null) {
      final state = AuthStateError(
        SdkError(
          code: SdkErrorCode.oauthCallbackError,
          reason: SdkErrorReason.oauthStateMismatch,
          errorMessage: issError,
        ),
      );
      setState(state);
      return state;
    }

    final providerError = params['error'];
    if (providerError != null) {
      final state = AuthStateError(
        SdkError(
          code: SdkErrorCode.oauthCallbackError,
          reason: SdkErrorReason.oauthProviderError,
          providerError: providerError,
          errorMessage: params['error_description'],
        ),
      );
      setState(state);
      return state;
    }

    final code = params['code'];
    final returnedState = params['state'];
    // The callback carries `code`/`state` per RFC 6749 §4.1.2 — never a
    // `one_time_id` (that was this SDK's own, since-removed bespoke
    // endpoint's invention). The in-flight `oneTimeId` this method was
    // called with is the correlation key; it is a local variable, never
    // read off the (attacker-influenced) callback URL.
    if (code == null || returnedState == null) {
      const state = AuthStateError(
        SdkError(
          code: SdkErrorCode.oauthCallbackError,
          reason: SdkErrorReason.oauthMissingParams,
        ),
      );
      setState(state);
      return state;
    }

    final validation = await persisted.validateAndConsume(
      oneTimeId: oneTimeId,
      callbackState: returnedState,
    );
    if (!validation.ok) {
      const state = AuthStateError(
        SdkError(
          code: SdkErrorCode.csrfMismatch,
          reason: SdkErrorReason.oauthStateMismatch,
        ),
      );
      setState(state);
      return state;
    }

    // Exchange the code at the standard RFC 6749 §4.1.3 token endpoint —
    // form-urlencoded, PKCE `code_verifier` in place of a client secret.
    try {
      final inner = adapter.httpClient;
      if (inner is! http.Client) {
        throw StateError('Adapter httpClient must be a package:http Client');
      }
      final r = await RakomiHttpClient(inner, userAgent: rakomiFlutterUserAgent)
          .postForm(Uri.parse('$apiBaseUrl/oauth/token'), <String, String>{
            'grant_type': 'authorization_code',
            'code': code,
            'code_verifier': validation.verifier!,
            'redirect_uri': redirectUri,
            'client_id': clientId,
          });
      if (r.statusCode != 200) {
        String? oauthError;
        String? oauthErrorDescription;
        try {
          final body = decodeJsonBody(r);
          oauthError = body['error'] as String?;
          oauthErrorDescription = body['error_description'] as String?;
        } catch (_) {
          /* non-JSON error body */
        }
        final state = AuthStateError(
          SdkError(
            code: SdkErrorCode.codeExchangeFailed,
            reason: SdkErrorReason.network,
            providerError: oauthError,
            errorMessage: oauthErrorDescription ?? 'http_${r.statusCode}',
          ),
        );
        setState(state);
        return state;
      }
      // The session is this client's: it refreshes at /oauth/token with it.
      return completeSignIn(decodeJsonBody(r), oauthClientId: clientId);
    } catch (e) {
      final state = AuthStateError(
        SdkError(
          code: SdkErrorCode.codeExchangeFailed,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
      setState(state);
      return state;
    }
  }
}

/// Resolve the `authorization_endpoint` a browser navigation must target.
/// Never throws; a resolution failure comes back as `error`, never a guess.
Future<({String? endpoint, String? error})> _resolveAuthorizationEndpoint(
  RakomiHttpClient http,
  String apiBaseUrl,
) async {
  try {
    final r = await http.getJson(
      Uri.parse('$apiBaseUrl/.well-known/openid-configuration'),
    );
    if (r.statusCode == 200) {
      final doc = decodeJsonBody(r);
      final endpoint = doc['authorization_endpoint'];
      if (endpoint is String && endpoint.isNotEmpty) {
        return (endpoint: endpoint, error: null);
      }
    }
  } catch (_) {
    // Live discovery unreachable/malformed — fall through to the
    // deterministic fallback below.
  }
  final fallback = _deriveAccountsAuthorizeFallback(apiBaseUrl);
  if (fallback != null) return (endpoint: fallback, error: null);
  return (
    endpoint: null,
    error: 'oauth_authorization_endpoint_unresolved: $apiBaseUrl',
  );
}

/// Deterministic `api.` → `accounts.` host-naming fallback (frozen path
/// `/authorize`), used ONLY when live discovery is unreachable. Never
/// invents a mapping — a host whose leading label is not `api` has no
/// documented convention to fall back to.
String? _deriveAccountsAuthorizeFallback(String apiBaseUrl) {
  final uri = Uri.tryParse(apiBaseUrl);
  if (uri == null || uri.host.isEmpty) return null;
  if (!RegExp(r'^api([.-]|$)').hasMatch(uri.host)) return null;
  final accountsHost = uri.host.replaceFirst(RegExp('^api'), 'accounts');
  final portSuffix = uri.hasPort ? ':${uri.port}' : '';
  return 'https://$accountsHost$portSuffix/authorize';
}

/// Public facade for `RakomiAuth.signInWithProvider`. Resolves the redirect
/// URI from the configured provider, validates the platform-conditional
/// scheme guard, and delegates to [RakomiOAuthFlow.signInWithProviderImpl].
Future<AuthState> performSocialSignIn(
  RakomiAuth auth,
  SocialProvider provider, {
  required String redirectUri,
}) async {
  final nativeError = nativeRedirectUriError(redirectUri, isWeb: kIsWeb);
  if (nativeError != null) {
    throw ArgumentError.value(redirectUri, 'redirectUri', nativeError);
  }
  // The shape the server requires to register the URI on the client: a
  // reverse-DNS private-use scheme (RFC 8252 §7.1) with a host or a path,
  // https, or http on a loopback host; no fragment, no wildcard.
  final shapeError = redirectUriShapeError(redirectUri);
  if (shapeError != null) {
    throw ArgumentError.value(
      redirectUri,
      'redirectUri',
      'Cannot be registered on an OAuth client: $shapeError',
    );
  }
  return auth.signInWithProviderImpl(provider, redirectUri: redirectUri);
}

/// Platform-conditional redirect URI guard, applied before the server's
/// registration shape (`redirectUriShapeError`). `null` when [redirectUri]
/// is acceptable.
///
/// - All platforms: javascript/data/file/vbscript/about are refused.
/// - Mobile/desktop: a claimed `https` URI (RFC 8252 §7.2; App Links on
///   Android, Universal Links on iOS 17.4+) on a host that is a dotted DNS
///   name the app can claim (not `localhost` or a name below it, not an IP
///   literal), with no port and no user information, or a private-use
///   scheme. Plain `http` is refused: a native app never receives it.
/// - Web: `http`/`https` are left to the registration shape (popup flow).
String? nativeRedirectUriError(String redirectUri, {required bool isWeb}) {
  final uri = Uri.tryParse(redirectUri);
  if (uri == null || uri.scheme.isEmpty) return 'Not a valid URI';
  final scheme = uri.scheme.toLowerCase();
  const banned = <String>{'javascript', 'data', 'file', 'vbscript', 'about'};
  if (banned.contains(scheme)) return 'Banned scheme: $scheme';
  if (isWeb) return null;
  if (scheme == 'http') {
    return 'On mobile/desktop, redirectUri MUST be a claimed https URI or a '
        'private-use scheme — got http';
  }
  if (scheme == 'https') {
    if (redirectUri.contains(r'\')) {
      return 'A claimed https redirectUri carries no backslash';
    }
    // The raw authority, before `Uri` normalises it (it drops an explicit
    // `:443` and an empty user information, and decodes the host).
    final authority = _rawHttpsAuthority(redirectUri);
    if (authority == null || authority.isEmpty) {
      return 'A claimed https redirectUri is written https://<host>/…';
    }
    if (uri.userInfo.isNotEmpty || authority.contains('@')) {
      return 'A claimed https redirectUri carries no user information';
    }
    if (uri.hasPort || authority.contains(':')) {
      return 'A claimed https redirectUri carries no port: App Links and '
          'Universal Links are associated with a domain on the default port';
    }
    // The host as written must itself be the DNS name: an internationalised
    // name is written in its `xn--` form, never decoded by a parser here.
    if (!isClaimableDnsName(authority) || !isClaimableDnsName(uri.host)) {
      return 'A claimed https redirectUri needs a domain the app owns: a '
          'dotted DNS name, not a loopback host, an IP literal or a single '
          'label';
    }
  }
  return null;
}

/// The authority of [raw] as written, between `https://` (any case) and the
/// first `/`, `?` or `#`; `null` when [raw] does not start with `https://`.
String? _rawHttpsAuthority(String raw) {
  const prefix = 'https://';
  if (raw.length < prefix.length ||
      raw.substring(0, prefix.length).toLowerCase() != prefix) {
    return null;
  }
  final rest = raw.substring(prefix.length);
  var end = rest.length;
  for (final c in const ['/', '?', '#']) {
    final i = rest.indexOf(c);
    if (i >= 0 && i < end) end = i;
  }
  return rest.substring(0, end);
}

bool _isDnsLabel(String label) {
  if (label.isEmpty || label.length > 63) return false;
  if (label.startsWith('-') || label.endsWith('-')) return false;
  return label.codeUnits.every(
    (c) => (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c == 0x2d,
  );
}

bool _isAllDigits(String label) =>
    label.codeUnits.every((c) => c >= 0x30 && c <= 0x39);

/// True iff [host] is a DNS name of at least two labels (one trailing root
/// dot dropped) of ASCII letters, digits and inner hyphens, whose last label
/// is not all digits (an IPv4 literal) and that is not `localhost` or below
/// it. An IPv6 literal, a single label and an empty host are refused: no app
/// can claim them.
@visibleForTesting
bool isClaimableDnsName(String host) {
  var name = host.toLowerCase();
  if (name.endsWith('.')) name = name.substring(0, name.length - 1);
  final labels = name.split('.');
  if (labels.length < 2 || !labels.every(_isDnsLabel)) return false;
  if (_isAllDigits(labels.last)) return false;
  return labels.last != 'localhost';
}

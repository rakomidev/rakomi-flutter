import 'dart:async';

import 'package:flutter/foundation.dart' show kIsWeb, visibleForTesting;
import 'package:http/http.dart' as http;

import '../auth/auth_controller.dart';
import '../auth/auth_event.dart';
import '../auth/auth_state.dart';
import '../auth/errors.dart';
import '../auth/social_provider.dart';
import '../internal/http_client.dart';
import 'authentication_request.dart';
import 'oauth_state.dart';
import 'pkce.dart' show randomNonce;
import 'redirect_uri_shape.dart';

/// OAuth/PKCE flow orchestration — standard RFC 8252 browser-based
/// Authorization Code + PKCE (RFC 7636 S256), the SAME contract
/// `@rakomi/react-native`'s `startSocialSignIn` uses:
///
/// 1. Read the hosted-login `authorization_endpoint` from the issuer's
///    discovery document, whose `issuer` must equal the configured issuer
///    (RFC 8414 §3.3). No URL is guessed: a document that cannot be read or
///    trusted, or that names no endpoint, fails the sign-in before the
///    browser opens.
/// 2. Open the system browser (`RakomiNativeAdapter.launchSystemBrowser`) at
///    `{authorization_endpoint}?response_type=code&client_id=…&redirect_uri=
///    …&state=…&nonce=…&code_challenge=…&code_challenge_method=S256&provider=…`.
/// 3. On the redirect callback, validate `state` (persisted, single-use,
///    constant-time) and the optional `iss` (RFC 9700 §4.4 mix-up defense).
/// 4. Exchange the code at the same document's `token_endpoint`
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
    AuthenticationRequest? authentication,
  }) async {
    final id = clientId;
    if (id == null || id.isEmpty) {
      return _failClosed(
        'oauth_client_id_missing',
        reason: SdkErrorReason.notConfigured,
      );
    }
    final requested = authentication ?? const AuthenticationRequest();
    final authenticationParameters = requested.toParameters();
    if (authenticationParameters == null) {
      return _failClosed(
        requested.invalidReason ?? 'max_age_invalid',
        reason: SdkErrorReason.notConfigured,
      );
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
    final Uri base;
    try {
      base = await issuerEndpoint('authorization_endpoint');
    } on SdkError catch (e) {
      return _failClosed(e.errorMessage ?? 'authorization_endpoint_missing');
    }

    // The authorization request starts here: the ID token's `auth_time` is
    // counted from this moment (OIDC Core §3.1.3.7), however long the user
    // takes in the browser. It stays in this call, which runs the whole flow.
    final requestStartedAtSeconds = correctedNowSeconds();
    final persisted = PersistedOAuthState(tenantId: tenantId, adapter: adapter);
    final bundle = await persisted.begin();
    // OpenID Connect Core §3.1.2.1 `nonce`: the ID token of this sign-in must
    // carry it back (§3.1.3.7 step 11), checked in `completeSignIn`.
    final nonce = randomNonce();

    // RFC 6749 §4.1.1 authorization request + RFC 7636 PKCE. `provider` is an
    // OPTIONAL hint (mirrors `@rakomi/sdk-core`'s `buildAuthorizationUrl`) —
    // the hosted login page renders its own picker regardless.
    final authorizeUrl = base.replace(
      queryParameters: <String, String>{
        ...base.queryParameters,
        'response_type': 'code',
        'client_id': id,
        'redirect_uri': redirectUri,
        'state': bundle.state,
        'nonce': nonce,
        'code_challenge': bundle.challenge,
        'code_challenge_method': 'S256',
        // `openid` brings the ID token a later RP-initiated logout names as
        // its `id_token_hint`; the same default as the Swift SDK.
        'scope': kBrowserSignInScope,
        'provider': provider.wire,
        ...authenticationParameters,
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
      await _discardBestEffort(persisted, bundle.oneTimeId);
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
      failSignIn(state, reported: true);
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
      nonce: nonce,
      maxAge: authentication?.maxAge,
      resource: requested.resource == null
          ? null
          : AuthenticationRequest.canonicalResource(requested.resource!),
      requestStartedAtSeconds: requestStartedAtSeconds,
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
    failSignIn(state, reported: true);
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
    required String nonce,
    int? maxAge,
    String? resource,
    required int requestStartedAtSeconds,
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
      await _discardBestEffort(persisted, oneTimeId);
      failSignIn(state);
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
    } else if ((callback.queryParametersAll['state']?.length ?? 0) > 1) {
      // RFC 6749 §3.1: a response parameter comes once.
      issError = 'state_duplicate';
    } else if ((callback.queryParametersAll['code']?.length ?? 0) > 1) {
      issError = 'code_duplicate';
    } else if (iss != null) {
      // RFC 9207 §2.4: simple string comparison, no normalisation.
      issError = iss == issuer ? null : 'iss_mismatch';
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
      await _discardBestEffort(persisted, oneTimeId);
      failSignIn(state);
      return state;
    }

    // The state is checked, and the stored state and PKCE verifier consumed,
    // before anything else the answer says, an error included (RFC 6749
    // §4.1.2.1 returns it on an error too): an answer to another request, or
    // to none, is refused as a state mismatch. The in-flight `oneTimeId` this
    // method was called with is the correlation key; it is a local variable,
    // never read off the (attacker-influenced) callback URL.
    final validation = await persisted.validateAndConsume(
      oneTimeId: oneTimeId,
      callbackState: params['state'],
    );
    if (!validation.ok) {
      const state = AuthStateError(
        SdkError(
          code: SdkErrorCode.csrfMismatch,
          reason: SdkErrorReason.oauthStateMismatch,
        ),
      );
      failSignIn(state);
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
      failSignIn(state);
      return state;
    }

    final code = params['code'];
    if (code == null) {
      const state = AuthStateError(
        SdkError(
          code: SdkErrorCode.oauthCallbackError,
          reason: SdkErrorReason.oauthMissingParams,
        ),
      );
      failSignIn(state);
      return state;
    }

    // Exchange the code at the standard RFC 6749 §4.1.3 token endpoint —
    // form-urlencoded, PKCE `code_verifier` in place of a client secret.
    try {
      final inner = adapter.httpClient;
      if (inner is! http.Client) {
        throw StateError('Adapter httpClient must be a package:http Client');
      }
      final exchange = await exchangeAuthorizationCode(<String, String>{
        'grant_type': 'authorization_code',
        'code': code,
        'code_verifier': validation.verifier!,
        'redirect_uri': redirectUri,
        'client_id': clientId,
        'resource': ?resource,
      });
      final exchangeError = exchange.error;
      if (exchangeError != null) {
        final state = AuthStateError(exchangeError);
        failSignIn(state);
        return state;
      }
      final r = exchange.response!;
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
        failSignIn(state);
        return state;
      }
      // The session is this client's: it refreshes at /oauth/token with it.
      return completeSignIn(
        decodeJsonBody(r),
        oauthClientId: clientId,
        nonce: nonce,
        maxAge: maxAge,
        requestStartedAtSeconds: requestStartedAtSeconds,
        dpopProofSent: exchange.dpopProof,
      );
    } catch (e) {
      final state = AuthStateError(
        SdkError(
          code: SdkErrorCode.codeExchangeFailed,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
      failSignIn(state);
      return state;
    }
  }
}

/// Spends the flow's stored state; a failing delete never replaces the error
/// the sign-in is ending with (a leftover is swept on the next cold start).
Future<void> _discardBestEffort(
  PersistedOAuthState persisted,
  String oneTimeId,
) async {
  try {
    await persisted.discard(oneTimeId: oneTimeId);
  } catch (_) {
    // The caller reports the sign-in's own error.
  }
}

/// Public facade for `RakomiAuth.signInWithProvider`. Resolves the redirect
/// URI from the configured provider, validates the platform-conditional
/// scheme guard, and delegates to [RakomiOAuthFlow.signInWithProviderImpl].
///
/// [authentication] adds `acr_values`, `prompt` and `max_age` to the
/// authorization request, for example
/// `AuthenticationRequest(acrValues: ['aal2'])` to ask for a second factor.
Future<AuthState> performSocialSignIn(
  RakomiAuth auth,
  SocialProvider provider, {
  required String redirectUri,
  AuthenticationRequest? authentication,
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
  return auth.signInWithProviderImpl(
    provider,
    redirectUri: redirectUri,
    authentication: authentication,
  );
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

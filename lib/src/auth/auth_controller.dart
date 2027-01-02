import 'dart:async';
import 'dart:convert' show base64Url, jsonDecode, jsonEncode, utf8;

import 'package:flutter/foundation.dart' show ChangeNotifier, visibleForTesting;
import 'package:http/http.dart' as http;
import 'package:http_parser/http_parser.dart' show parseHttpDate;
import 'package:meta/meta.dart' show internal;

import '../internal/auth_time.dart';
import '../internal/http_client.dart';
import '../internal/issuer_jwks.dart'
    show IssuerMismatchException, discoveryOriginFor, resolveIssuerMetadata;
import '../internal/jwks_cache.dart';
import '../internal/jwt_verify.dart';
import '../internal/magic_link_device_secrets.dart';
import '../internal/storage_keys.dart';
import '../internal/version.dart';
import '../native/adapter.dart';
import '../oauth/pkce.dart'
    show constantTimeStringEquals, generateVerifier, randomState, s256Challenge;
import '../oauth/redirect_uri_shape.dart' show callbackMatches;
import 'auth_event.dart';
import 'auth_state.dart';
import 'bot_challenge.dart';
import 'dpop_refresh.dart';
import 'dpop_session.dart';
import 'email_verification.dart';
import 'errors.dart';
import 'organizations.dart';
import 'refresh_failure.dart';
import 'sign_out_result.dart';
import 'social_provider.dart';
import 'user.dart';

/// Refresh lead-time. The controller proactively refreshes a session when the
/// access-token's `exp` claim is within this window.
const Duration kDefaultRefreshLeadtime = Duration(seconds: 60);

/// Delays between attempts at ending the server session at sign-out after a
/// transient failure (offline, 429, 5xx): two retries, short enough that a
/// sign-out button does not hang. Same as the Swift and React Native SDKs.
const List<Duration> kSignOutBackoff = <Duration>[
  Duration(milliseconds: 500),
  Duration(seconds: 2),
];

/// Upper bound on a server-supplied `Retry-After` honoured during sign-out.
const Duration kSignOutMaxRetryAfter = Duration(seconds: 5);

/// How long a sign-in refused after the code exchange (its ID token or
/// `auth_time`) waits for the revocation of the refresh token the server
/// issued before the refusal is returned. Same as the React SDK.
const Duration kRefusedSignInRevokeWait = Duration(seconds: 2);

/// Default reason shown in the system biometric dialog when
/// [RakomiAuth.requireBiometricUnlock] is on.
const String kDefaultBiometricPromptReason = 'Unlock to continue';

/// Per-`RakomiProvider`-tree auth accessor exposing the public async API +
/// state Stream + events Stream.
///
/// **Per-provider-tree semantics**: NOT a process-global singleton.
/// `RakomiProvider.of(context).auth` resolves to the nearest enclosing
/// `RakomiProvider`. Multiple providers in the same widget tree
/// (multi-tenant test harnesses) yield independent instances.
class RakomiAuth extends ChangeNotifier {
  RakomiAuth({
    required this.tenantId,
    required this.publishableKey,
    required this.apiBaseUrl,
    required this.issuer,
    required this.audience,
    required this.adapter,
    required this.jwksCache,
    this.clientId,
    this.preferEphemeralBrowserSession = true,
    this.postLogoutRedirectUri,
    this.endSessionTimeout = const Duration(seconds: 30),
    this.requestTimeout,
    Duration refreshLeadtime = kDefaultRefreshLeadtime,
    Duration freshAuthWindow = const Duration(seconds: 30),
    this.requireBiometricUnlock = false,
    this.biometricPromptReason = kDefaultBiometricPromptReason,
    DpopSession? dpopSession,
  }) : _refreshLeadtime = refreshLeadtime,
       _freshAuthWindow = freshAuthWindow,
       _dpopSession = dpopSession {
    assertValidIssuer(issuer);
    _statesController = StreamController<AuthState>.broadcast();
    _eventsController = StreamController<AuthEvent>.broadcast();
    _statesController.add(_state);
    _emit(AuthEventType.initialized, AuthEventSeverity.info);
  }

  final String tenantId;
  final String publishableKey;
  final String apiBaseUrl;
  final String issuer;
  final String audience;

  /// The OAuth 2.1 `client_id` of a PUBLIC client registered for the browser/
  /// PKCE hosted-login flow (`RakomiAuth.signInWithProvider`,
  /// `performSocialSignIn`) — a distinct credential from [publishableKey],
  /// which authenticates the native `/v1/auth/*` password/passwordless/MFA
  /// endpoints and carries no authority for `/oauth/authorize` +
  /// `/oauth/token`. `null`/empty means the browser flow is not configured:
  /// the SDK fails closed (see `oauth/social_auth.dart`) rather than opening
  /// a browser session that can never complete.
  final String? clientId;

  /// Whether the sign-in browser runs as an ephemeral session
  /// (`preferEphemeral` of `flutter_web_auth_2`: an ephemeral
  /// `ASWebAuthenticationSession` on iOS/macOS, an ephemeral Custom/Auth Tab on
  /// Android where the browser supports it). Defaults to `true`, like
  /// `browserPreferEphemeralSession` of the React Native SDK and
  /// `prefersEphemeralWebBrowserSession` of the Swift SDK: no cookies shared
  /// with the system browser and no iOS "wants to use … to sign in" prompt,
  /// but the hosted login does not remember the user between sign-ins.
  final bool preferEphemeralBrowserSession;

  /// Where the issuer's `end_session_endpoint` returns the browser after an
  /// RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): a
  /// `post_logout_redirect_uri` registered on the OAuth client, with the
  /// same shape rules as a redirect URI. `RakomiProvider` passes its
  /// `postLogoutRedirectUri`, else its `redirectUri`. Used only when
  /// [preferEphemeralBrowserSession] is `false` (see [signOut]).
  final String? postLogoutRedirectUri;

  /// How long [signOut] waits for the answer of a refresh it found in flight
  /// (the token was sent). Past it the end of the session the server may have
  /// rotated to is reported [ServerSessionEnd.notConfirmed]
  /// (`refresh_outcome_unknown`): a hung connection never holds a sign-out.
  Duration signOutRefreshWait = const Duration(seconds: 10);

  /// How long [signOut] waits for the logout page to return to the app.
  final Duration endSessionTimeout;

  /// Total time one request to the issuer's token, revocation or discovery
  /// endpoint, or to the API, may take (connect, response and body). Past it
  /// the call fails like any transport error. `null`: 10 seconds, and 6
  /// seconds for a refresh-token grant. A value set here applies to every
  /// request as given, except that a refresh-token grant never waits longer
  /// than 6 seconds (the SDK retries a refresh only inside an 8 second window,
  /// and the server accepts a lost-response retry only shortly after the
  /// rotation).
  final Duration? requestTimeout;

  Duration get _issuerTimeout => requestTimeout ?? kDefaultRequestTimeout;
  Duration get _refreshTimeout {
    final t = requestTimeout;
    return t == null || t > kDefaultRefreshTimeout ? kDefaultRefreshTimeout : t;
  }

  /// Delays between sign-out attempts after a transient failure (tests
  /// shorten them).
  @visibleForTesting
  List<Duration> signOutBackoff = kSignOutBackoff;

  /// Times a refresh for its one immediate retry (tests replace the clocks).
  @visibleForTesting
  Duration Function() Function() refreshTimer = startRefreshTimer;

  /// How long a sign-in refused after the code exchange waits for the
  /// revocation of its refresh token before the refusal is returned (tests
  /// shorten it). The revocation goes on past it.
  @visibleForTesting
  Duration refusedSignInRevokeWait = kRefusedSignInRevokeWait;

  /// The issuer's discovery document, read once per instance.
  Map<String, Object?>? _metadata;
  final RakomiNativeAdapter adapter;
  final JwksCache jwksCache;
  final Duration _refreshLeadtime;
  final Duration _freshAuthWindow;

  /// Opt-in biometric lock; see `RakomiProvider.requireBiometricUnlock`. When
  /// `true`, the stored refresh credential is read or used only after a
  /// biometric prompt has succeeded within the fresh-auth window; a denied
  /// prompt yields no token and an `AuthStateError` with
  /// `SdkErrorCode.biometricError`. Defaults to `false`.
  final bool requireBiometricUnlock;

  /// Reason shown in the system biometric dialog when the lock prompts.
  final String biometricPromptReason;

  /// Optional DPoP binding handle. When a
  /// session is DPoP-bound, the refresh call attaches a fresh RFC 9449 proof. When
  /// absent / not bound, refresh is a plain Bearer call (no proof). The SAME
  /// handle (one native keypair) is observed at issuance and on every refresh —
  /// see [DpopSession]. The JS/Dart layer never holds the private key.
  final DpopSession? _dpopSession;

  /// The committed RFC 7638 thumbprint of the DPoP session keypair once the server
  /// has confirmed the binding (`null` for a Bearer/cold-start session). Read-only
  /// surface for diagnostics + the bound-state cross-check.
  String? get dpopBoundJkt => _dpopSession?.boundJkt;

  /// Whether the current session is DPoP sender-bound (server-confirmed).
  bool get isDpopBound => _dpopSession?.isBound ?? false;

  late final StreamController<AuthState> _statesController;
  late final StreamController<AuthEvent> _eventsController;

  AuthState _state = const AuthStateLoading();
  String? _accessToken;
  Session? _session;
  User? _user;

  /// Single in-flight refresh, and the session epoch it is for. A refresh of
  /// an ended session (one a sign-out stopped waiting for) is never shared with
  /// a later session.
  Completer<Session>? _refreshInFlight;
  int? _refreshInFlightEpoch;

  /// Advanced whenever the stored session ends or is replaced (sign-out, a
  /// local clear, a new sign-in). A refresh captures it when it starts; one
  /// that finds it moved on does not send the stored token, or, when the
  /// server has already answered, stores and publishes nothing and ends the
  /// tokens it got.
  int _sessionEpoch = 0;

  /// Advanced by an explicit end only ([signOut]), never by a refresh that
  /// ended the previous session. A sign-in that sees it move while it
  /// verifies is refused; one that sees only the epoch move (the previous
  /// session's refresh failed meanwhile) goes on.
  int _explicitEnds = 0;

  /// Advanced when a sign-in starts completing (its tokens arrived): a refusal
  /// that finds it moved on does not replace the newer sign-in's state.
  int _signInAttempts = 0;

  /// The local clear running, if any: a sign-in writes its session only after
  /// it, so the clear of the previous session deletes nothing of the new one.
  Future<void>? _localSignOutRunning;

  /// Sign-outs running: no refresh starts meanwhile (it could still read the
  /// token the sign-out is about to end).
  int _signOutsInProgress = 0;

  /// Completes when the refresh exchange in flight (the token sent) has been
  /// settled: with the outcome of ending the tokens it got when its session
  /// ended meanwhile, otherwise with `null`. Sign-out waits for it, so its
  /// report covers the session the server rotated to. [_refreshExchangeEpoch]
  /// is the session epoch it belongs to: only a sign-out of that session waits.
  Future<({ServerSessionEnd end, SdkError? error})?>? _refreshExchangeSettled;
  int? _refreshExchangeEpoch;

  /// No refresh is sent before this instant: set from a transient failure's
  /// `Retry-After` (capped at [maxRefreshRetryAfter]). Until then a refresh
  /// attempt reports [_refreshHeldError] without touching the network.
  DateTime? _refreshHeldUntil;
  SdkError? _refreshHeldError;

  /// A cold-start restore whose refresh failed transiently. The stored
  /// credential was kept; the next successful refresh completes the restore.
  bool _restorePending = false;

  /// When the biometric lock last succeeded (read only while
  /// [requireBiometricUnlock] is on). A [Stopwatch], NOT [DateTime] — review
  /// finding #1254 (Medium): `DateTime.now().difference(last) < window` is
  /// also true when the difference is NEGATIVE, so setting the SYSTEM clock
  /// back after a real unlock keeps the "still fresh" window open
  /// indefinitely (until the wall clock catches back up), for as long as
  /// this controller instance stays alive. `Stopwatch` ticks are monotonic —
  /// immune to the device clock being changed underneath the app.
  Stopwatch? _lastBiometricUnlockStopwatch;

  /// When the biometric lock was last DENIED (cancelled/failed/lockout) — a
  /// short cooldown on the LIFECYCLE-driven auto-refresh only (never on an
  /// explicit `unlockWithBiometric()` call, which always re-prompts). Review
  /// finding #1254 (HIGH): on iOS the local_auth Face ID / Touch ID sheet
  /// itself drives an `inactive`→`resumed` transition, so wiring
  /// `AppLifecycleState.resumed` straight to an unconditional re-auth
  /// re-triggers the very prompt that just closed — a denial becomes an
  /// undismissable loop. This is a UX-cooldown, not a security boundary
  /// (denying access is still the safe default throughout), so a plain wall
  /// clock is acceptable here — the failure mode of a clock rollback is
  /// "prompts again sooner", never "skips the prompt".
  DateTime? _lastBiometricDenialAt;
  static const Duration _kBiometricDenialCooldown = Duration(seconds: 2);

  int _clockSkewMs = 0;
  bool _clockSkewLoaded = false;

  /// Organizations of the signed-in user (list, create, switch, invitations,
  /// members), plus the public invitation lookup.
  late final RakomiOrganizations organizations = RakomiOrganizations(
    apiBaseUrl: apiBaseUrl,
    httpClient: () => _http.inner,
    userAgent: rakomiFlutterUserAgent,
    accessToken: getToken,
    authHeaders: _accessTokenHeaders,
    requestTimeout: _issuerTimeout,
  );

  RakomiHttpClient get _http {
    final inner = adapter.httpClient;
    if (inner is! http.Client) {
      throw StateError('Adapter httpClient must be a package:http Client');
    }
    return RakomiHttpClient(
      inner,
      userAgent: rakomiFlutterUserAgent,
      requestTimeout: _issuerTimeout,
    );
  }

  /// Headers for an `apiKeyAuth()`-protected endpoint (login, register,
  /// refresh, magic-link/email-OTP send, MFA verify-login). The publishable
  /// key travels as `X-API-Key` — the header the API's `apiKeyAuth()`
  /// middleware actually reads (`extractApiKey`, `middleware/auth.ts`), not
  /// a bespoke `X-Rakomi-*` name. [extra] is merged in (e.g. a `DPoP` proof
  /// on refresh) and wins on key collision.
  Map<String, String> _apiKeyHeaders([Map<String, String>? extra]) {
    return <String, String>{'X-API-Key': publishableKey, ...?extra};
  }

  /// Internal seam — exposed to extensions (oauth, mfa). NOT part of the
  /// public surface. The headers of a sign-in request that can create a
  /// session at [url]: the publishable key and, when DPoP is enabled, a fresh
  /// RFC 9449 proof for `POST [url]` (no `ath`: no access token is presented
  /// yet). A proof that cannot be built is an [SdkError] and nothing is sent:
  /// a sign-in never goes out without the proof the app asked for.
  @internal
  Future<({Map<String, String> headers, bool dpopProof, SdkError? error})>
  signInHeaders(String url) async {
    final session = _dpopSession;
    if (session == null) {
      return (headers: _apiKeyHeaders(), dpopProof: false, error: null);
    }
    String? proof;
    try {
      proof = await session.resolveProof('POST', url);
    } catch (_) {
      proof = null;
    }
    if (proof == null || proof.isEmpty) {
      return (
        headers: _apiKeyHeaders(),
        dpopProof: false,
        error: const SdkError(
          code: SdkErrorCode.signInFailed,
          reason: SdkErrorReason.unknown,
          errorMessage: 'dpop_prover_unavailable',
        ),
      );
    }
    return (
      headers: _apiKeyHeaders(<String, String>{'DPoP': proof}),
      dpopProof: true,
      error: null,
    );
  }

  /// Internal seam — the authorization-code exchange at the issuer's
  /// `token_endpoint` ([issuerEndpoint]; an endpoint that cannot be resolved
  /// is the returned error and nothing is sent). With DPoP enabled it carries a proof (RFC 9449 §4.1); a `use_dpop_nonce`
  /// answer with a `DPoP-Nonce` header is retried once with a new proof that
  /// carries the nonce (RFC 9449 §8). A proof that cannot be built is an
  /// [SdkError] and nothing is sent.
  @internal
  Future<({http.Response? response, bool dpopProof, SdkError? error})>
  exchangeAuthorizationCode(Map<String, String> form) async {
    final String url;
    try {
      url = (await issuerEndpoint('token_endpoint')).toString();
    } on SdkError catch (e) {
      return (response: null, dpopProof: false, error: e);
    }
    final session = _dpopSession;
    if (session == null) {
      final r = await _http.postForm(Uri.parse(url), form);
      return (response: r, dpopProof: false, error: null);
    }
    const unavailable = SdkError(
      code: SdkErrorCode.codeExchangeFailed,
      reason: SdkErrorReason.unknown,
      errorMessage: 'dpop_prover_unavailable',
    );
    Future<String?> proofFor({String? nonce}) async {
      try {
        final proof = await session.resolveProof('POST', url, nonce: nonce);
        return proof.isEmpty ? null : proof;
      } catch (_) {
        return null;
      }
    }

    final first = await proofFor();
    if (first == null) {
      return (response: null, dpopProof: false, error: unavailable);
    }
    var r = await _http.postForm(
      Uri.parse(url),
      form,
      headers: {'DPoP': first},
    );
    final nonce = r.headers['dpop-nonce'];
    if (r.statusCode == 400 && nonce != null && nonce.isNotEmpty) {
      String? error;
      try {
        error = decodeJsonBody(r)['error'] as String?;
      } catch (_) {
        error = null;
      }
      if (error == 'use_dpop_nonce') {
        final retry = await proofFor(nonce: nonce);
        if (retry == null) {
          return (response: null, dpopProof: false, error: unavailable);
        }
        r = await _http.postForm(
          Uri.parse(url),
          form,
          headers: {'DPoP': retry},
        );
      }
    }
    return (response: r, dpopProof: true, error: null);
  }

  /// Internal seam. Whether [r] refuses the DPoP proof of a sign-in request:
  /// a 401 whose `WWW-Authenticate` challenge is the `DPoP` scheme (RFC 9449
  /// §7.1), not a wrong credential.
  @internal
  bool dpopProofRejected(http.Response r) =>
      r.statusCode == 401 &&
      (r.headers['www-authenticate'] ?? '').trimLeft().toLowerCase().startsWith(
        'dpop',
      );

  /// Internal seam. The error of a sign-in whose DPoP proof the server refused.
  @internal
  static const SdkError dpopProofRejectedError = SdkError(
    code: SdkErrorCode.signInFailed,
    reason: SdkErrorReason.unknown,
    errorMessage: 'invalid_dpop_proof',
    httpStatus: 401,
  );

  /// Registering-device bindings of the running sign-up flow (memory only).
  final SignupBindings _signupBindings = SignupBindings();

  AuthState get authState => _state;
  Stream<AuthState> get authStateChanges => _statesController.stream;
  Stream<AuthEvent> get events => _eventsController.stream;

  User? get user => _user;
  Session? get session => _session;

  Future<void> hydrate() => _hydrate(biometricChecked: false);

  Future<void> _hydrate({required bool biometricChecked}) async {
    try {
      final String? userJson;
      final String? hasRefresh;
      try {
        userJson = await _readStored(userKey(tenantId));
        hasRefresh = await _readRefreshToken();
      } on _StorageUnavailable {
        // Says nothing about the session: it stays, and the next getToken()
        // reads again.
        _restorePending = true;
        _emit(
          AuthEventType.restoreFailed,
          AuthEventSeverity.warning,
          errorMessage: _storageUnavailable.errorMessage,
        );
        _setState(const AuthStateError(_storageUnavailable));
        return;
      }
      if (hasRefresh == null) {
        _setState(const AuthStateUnauthenticated());
        _emit(AuthEventType.restoreFailed, AuthEventSeverity.info);
        return;
      }
      // Biometric lock: prompt before the stored credential is used. A denied
      // prompt keeps the credential and settles on a typed error.
      if (!biometricChecked) {
        final denied = await _requireBiometricUnlockIfConfigured();
        if (denied != null) {
          _emit(AuthEventType.restoreFailed, AuthEventSeverity.security);
          _setState(AuthStateError(denied));
          return;
        }
      }
      // Try to restore in-memory snapshot from cached user. Session is
      // re-derived from the next refresh — we do NOT trust persisted session
      // metadata for `exp` enforcement.
      if (userJson != null) {
        _user = User.fromJson(jsonDecode(userJson) as Map<String, Object?>);
      }
      // Force a refresh to validate the persisted refresh token end-to-end.
      try {
        _restorePending = true;
        await _refresh(biometricChecked: true);
        // A successful refresh emitted `restoreSucceeded` and cleared the
        // flag. A transient failure kept the stored credential and left the
        // flag set, so a later successful refresh completes this restore. A
        // definitive rejection signed out, which cleared it.
      } catch (e) {
        // `_refresh` reports its failures through state, not by throwing; an
        // unexpected throw says nothing about the credential, so keep it.
        _setState(
          AuthStateError(
            SdkError(
              code: SdkErrorCode.networkError,
              reason: SdkErrorReason.network,
              errorMessage: '$e',
              cause: e,
            ),
          ),
        );
      }
    } catch (e) {
      _emit(
        AuthEventType.restoreFailed,
        AuthEventSeverity.warning,
        errorMessage: '$e',
      );
      _setState(const AuthStateUnauthenticated());
    }
  }

  /// Returns `true` iff an in-memory access token exists, has not passed
  /// `exp`, and verifies against cached JWKS (offline-tolerant).
  Future<bool> hasValidSession() async {
    final token = _accessToken;
    final session = _session;
    if (token == null || session == null) return false;
    if (session.isExpired()) return false;
    return _verifyToken(token);
  }

  /// Get a current access token, refreshing if within [_refreshLeadtime] of
  /// expiry. JWT signature verification fires only on refresh-completion +
  /// [hasValidSession].
  ///
  /// Review finding #1254 (Medium): a denied/failed biometric prompt now
  /// resolves to `null` here, matching the documented contract (provider.dart
  /// / configuration.mdx / authentication.mdx / CHANGELOG). Before this fix,
  /// `_refresh()` failing on the biometric-lock branch left `_accessToken`
  /// untouched, so a token already inside `_refreshLeadtime` of `exp` — the
  /// ONLY case that reaches this branch — was handed back to the caller
  /// possibly-expired, silently, while `authState` had already moved to
  /// `AuthStateError(biometricError)`. Scoped to the biometric-error state
  /// specifically (not every `_refresh()` failure) so an unrelated transient
  /// network error keeps its existing, separately-covered behaviour.
  Future<String?> getToken() async {
    final token = _accessToken;
    final session = _session;
    if (token != null &&
        session != null &&
        !session.isExpiringSoon(leadtime: _refreshLeadtime)) {
      return token;
    }
    await _refresh();
    final state = _state;
    if (state is AuthStateError &&
        state.error.code == SdkErrorCode.biometricError) {
      return null;
    }
    return _accessToken;
  }

  /// Force a refresh — useful for a caller that must guarantee a round trip
  /// (e.g. right after a server-side revoke). Always re-prompts for
  /// biometric unlock when the lock is on and the fresh-auth window has
  /// lapsed — do NOT wire this to a lifecycle event; see
  /// [refreshIfNeededOnResume] for that.
  Future<Session?> refreshTokens() => _refresh();

  /// Called by the lifecycle observer on `AppLifecycleState.resumed`.
  ///
  /// Review finding #1254 (HIGH). Unlike [refreshTokens], this does NOT force
  /// a refresh: it defers to [getToken], which only talks to the network (and
  /// so only prompts for biometric unlock) when the in-memory token is
  /// actually within [_refreshLeadtime] of expiry — restoring the documented
  /// "an access token already held in memory is returned without prompting"
  /// contract across the `resumed` edge. Two additional guards close the
  /// loop the finding describes, because on iOS the local_auth Face ID /
  /// Touch ID sheet itself drives an `inactive`→`resumed` transition:
  /// - a refresh already in flight (its own biometric prompt may be the very
  ///   thing that just caused this `resumed` event) is never duplicated —
  ///   `getToken()`/`_refresh()`'s existing single-flight guard handles this;
  /// - a prompt denied within the last [_kBiometricDenialCooldown] is not
  ///   immediately retried, so cancelling once does not become undismissable.
  /// An explicit [unlockWithBiometric] call always re-prompts regardless.
  Future<void> refreshIfNeededOnResume() async {
    final deniedAt = _lastBiometricDenialAt;
    if (deniedAt != null &&
        DateTime.now().difference(deniedAt) < _kBiometricDenialCooldown) {
      return;
    }
    await getToken();
  }

  /// Signs in with an email address and a password.
  ///
  /// [turnstileToken]: a Cloudflare Turnstile token solved for the `login`
  /// action, required when [botChallenge] returns a configuration. It is
  /// single-use, so solve a new one for each attempt. A refusal is
  /// [SdkErrorCode.botChallengeFailed].
  Future<AuthState> signIn({
    required String email,
    required String password,
    String? turnstileToken,
  }) {
    _emit(AuthEventType.signInAttempted, AuthEventSeverity.info);
    return _signInPasswordFlow(
      email: email,
      password: password,
      turnstileToken: turnstileToken,
    );
  }

  /// Registers an account. [turnstileToken] is as in [signIn], solved for the
  /// `register` action.
  Future<AuthState> signUp({
    required String email,
    required String password,
    required bool consent,
    String? turnstileToken,
  }) {
    _emit(AuthEventType.signInAttempted, AuthEventSeverity.info);
    return _signUpFlow(
      email: email,
      password: password,
      consent: consent,
      turnstileToken: turnstileToken,
    );
  }

  ({BotChallengeConfig? config, DateTime until})? _botChallenge;

  /// The Turnstile widget configuration when this environment requires a bot
  /// challenge on [signIn] and [signUp] (`GET /v1/auth/config`), else `null`.
  ///
  /// Kept for five minutes; [refresh] asks the server again. Also `null` when
  /// the server cannot be asked now: a call that needed a token then fails with
  /// [SdkErrorCode.botChallengeFailed]. Never throws.
  Future<BotChallengeConfig?> botChallenge({bool refresh = false}) async {
    final known = _botChallenge;
    if (!refresh && known != null && DateTime.now().isBefore(known.until)) {
      return known.config;
    }
    try {
      final r = await _http.getJson(
        Uri.parse('$apiBaseUrl/v1/auth/config'),
        headers: _apiKeyHeaders(),
      );
      if (r.statusCode != 200) return null;
      final config = parseBotChallengeConfig(decodeJsonBody(r));
      _botChallenge = (
        config: config,
        until: DateTime.now().add(const Duration(minutes: 5)),
      );
      return config;
    } catch (_) {
      return null;
    }
  }

  /// Verify the email address with the token from the verification link.
  ///
  /// Sends the sign-up flow's whole binding list as `signup_binding` (omitted
  /// when empty) and forgets it after a successful answer. Does not sign anyone
  /// in. On failure the result carries [EmailVerificationResult.error] (also
  /// emitted as the auth state). When [EmailVerificationResult.credentialsReset]
  /// is true, tell the user to set a new password.
  Future<EmailVerificationResult> verifyEmail(String token) async {
    try {
      final r = await _http.postJson(
        Uri.parse('$apiBaseUrl/v1/auth/verify-email'),
        <String, Object?>{
          'token': token,
          if (_signupBindings.requestValue != null)
            'signup_binding': _signupBindings.requestValue,
        },
        headers: _apiKeyHeaders(),
      );
      _captureClockSkew(r);
      if (r.statusCode < 200 || r.statusCode >= 300) {
        final state = _emitErrorState(
          const SdkError(
            code: SdkErrorCode.signInFailed,
            reason: SdkErrorReason.network,
          ),
        );
        return EmailVerificationResult(error: state.error);
      }
      Map<String, Object?> body = const <String, Object?>{};
      try {
        body = decodeJsonBody(r);
      } catch (_) {}
      _signupBindings.clear();
      final email = body['email'];
      return EmailVerificationResult(
        email: email is String ? email : null,
        alreadyVerified: body['already_verified'] == true,
        credentialsReset: body['credentials_reset'] == true,
      );
    } catch (e) {
      final state = _emitErrorState(
        SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
      return EmailVerificationResult(error: state.error);
    }
  }

  /// Ask for a new verification link. Sends the binding list kept since
  /// [signUp] and APPENDS the binding the answer carries (never replaces: a
  /// decoy cannot be told from a real one, and a resend that mailed no link
  /// must not lose the binding of the earlier, still valid link). Keeps the
  /// five newest. Returns the auth state (an error state on failure).
  Future<AuthState> resendVerification(String email) async {
    try {
      final r = await _http.postJson(
        Uri.parse('$apiBaseUrl/v1/auth/resend-verification'),
        <String, Object?>{
          'email': email,
          if (_signupBindings.requestValue != null)
            'signup_binding': _signupBindings.requestValue,
        },
        headers: _apiKeyHeaders(),
      );
      _captureClockSkew(r);
      if (r.statusCode < 200 || r.statusCode >= 300) {
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.networkError,
            reason: SdkErrorReason.network,
          ),
        );
      }
      try {
        _signupBindings.append(decodeJsonBody(r)['signup_binding']);
      } catch (_) {}
      return _state;
    } catch (e) {
      return _emitErrorState(
        SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
    }
  }

  /// Sign out: clear the session locally, then end it on the server, then end
  /// the browser login, and report what ended.
  ///
  /// The local session (storage and state) is cleared first, so it is gone
  /// whatever the network does; the server calls use the values read before.
  ///
  /// A session issued to an OAuth client revokes its refresh token at the
  /// RFC 7009 `revocation_endpoint` of the issuer's discovery document, with
  /// its `client_id`, which needs no access token. A first-party session calls
  /// `/v1/auth/logout` with its access token (`DPoP` and a proof when the
  /// session is bound). A transport failure, a 429 or a 5xx is retried twice
  /// (a `Retry-After` up to five seconds is honoured); when the end is still
  /// not confirmed, [SignOutResult.serverSession] is
  /// [ServerSessionEnd.notConfirmed] with the error, and the server session
  /// lives until it expires. A first-party session signed out without an
  /// access token in memory is not ended on the server either. A refresh in
  /// flight when the sign-out starts stores and publishes nothing; the tokens
  /// the server rotated to are ended as well, and that end counts in
  /// [SignOutResult.serverSession]. No refresh starts while a sign-out runs.
  ///
  /// With [endBrowserSession] (the default) and
  /// [preferEphemeralBrowserSession] off, a browser sign-in session then opens
  /// the issuer's `end_session_endpoint` (OpenID Connect RP-Initiated Logout
  /// 1.0) in the same browser session the sign-in used, with `client_id`,
  /// `id_token_hint` (when the session holds an ID token),
  /// `post_logout_redirect_uri` ([postLogoutRedirectUri]) and a
  /// fresh `state`, so the hosted login no longer remembers the user. The URI
  /// must be registered on the client as a post-logout redirect URI;
  /// otherwise the page does not return to the app and the wait ends after
  /// [endSessionTimeout]. With the ephemeral browser (the default) no page
  /// opens where the adapter guarantees it kept no login cookie
  /// (`RakomiNativeAdapter.ephemeralBrowserSessionGuaranteed`: iOS, macOS);
  /// on Android, where an ephemeral tab depends on the browser, the logout
  /// page opens as for a persistent browser. When the browser login could
  /// not be ended, [SignOutResult.browserSession] is
  /// [BrowserSessionEnd.notEnded] with the reason.
  Future<SignOutResult> signOut({bool endBrowserSession = true}) async {
    // First, before any suspension: a refresh in flight must not store or
    // publish its rotated token once the values below are read, and none may
    // start until this sign-out has ended the session.
    final endedEpoch = _sessionEpoch++;
    _explicitEnds++;
    _signOutsInProgress++;
    try {
      return await _signOut(endBrowserSession, endedEpoch);
    } finally {
      _signOutsInProgress--;
    }
  }

  Future<SignOutResult> _signOut(bool endBrowserSession, int endedEpoch) async {
    // A refresh of this session whose token the server may already have
    // rotated: its answer is awaited below, so the report covers the session
    // rotated to. One of an earlier session (a sign-out already stopped
    // waiting for it) is not this sign-out's.
    final lateRefresh = _refreshExchangeEpoch == endedEpoch
        ? _refreshExchangeSettled
        : null;
    // A storage that does not answer never holds up the local sign-out.
    final unreadable = <String>{};
    Future<String?> read(String key) async {
      try {
        return await _readStored(key);
      } on _StorageUnavailable {
        unreadable.add(key);
        return null;
      }
    }

    final refresh = await read(refreshTokenKey(tenantId));
    final clientId = await read(oauthClientIdKey(tenantId));
    final idToken = await read(idTokenKey(tenantId));
    // Capture the access token BEFORE `_localSignOut()` clears it —
    // `/v1/auth/logout` is `jwtAuth()`-guarded (Bearer access token).
    final accessToken = _accessToken;
    // The DPoP key stays until the server session is ended: a bound logout
    // needs a proof from it.
    final clearedEpoch = await _localSignOut(endDpopKey: false);
    _emit(AuthEventType.signedOut, AuthEventSeverity.info);

    final client = (clientId == null || clientId.isEmpty) ? null : clientId;
    ({ServerSessionEnd end, SdkError? error}) server;
    if (unreadable.contains(oauthClientIdKey(tenantId)) ||
        (unreadable.contains(refreshTokenKey(tenantId)) &&
            (client != null || accessToken == null))) {
      // Which kind of session it was, or its token, is not known here.
      server = (end: ServerSessionEnd.notConfirmed, error: _storageUnavailable);
    } else if (refresh != null && client != null) {
      server = await _revokeClientRefreshToken(refresh, client);
    } else if (client == null && accessToken != null) {
      server = await _logoutFirstParty(accessToken);
    } else if (refresh != null) {
      server = (
        end: ServerSessionEnd.notConfirmed,
        error: const SdkError(
          code: SdkErrorCode.invalidConfig,
          reason: SdkErrorReason.unknown,
          errorMessage: 'sign_out_access_token_missing',
        ),
      );
    } else {
      server = (end: ServerSessionEnd.none, error: null);
    }
    final lateEnd = lateRefresh == null
        ? null
        : await lateRefresh.timeout(
            signOutRefreshWait,
            onTimeout: () => (
              end: ServerSessionEnd.notConfirmed,
              error: const SdkError(
                code: SdkErrorCode.refreshFailed,
                reason: SdkErrorReason.unknown,
                errorMessage: 'refresh_outcome_unknown',
              ),
            ),
          );
    if (lateEnd != null && server.end != ServerSessionEnd.notConfirmed) {
      // The session the refresh rotated to was ended (or not) by the refresh
      // itself; a not confirmed end of either is the outcome.
      if (lateEnd.end != ServerSessionEnd.none) server = lateEnd;
    }

    await _endDpopKey(clearedEpoch);

    final BrowserSessionEnd browser;
    String? browserReason;
    if (!endBrowserSession) {
      browser = BrowserSessionEnd.notRequested;
    } else if (preferEphemeralBrowserSession &&
        adapter.ephemeralBrowserSessionGuaranteed) {
      // An ephemeral browser that kept no cookie. On Android an ephemeral tab
      // is not guaranteed, so the login is ended there as for a persistent
      // browser.
      browser = BrowserSessionEnd.notNeeded;
    } else if (unreadable.contains(oauthClientIdKey(tenantId))) {
      // Whether the session came from the browser is not known here.
      browser = BrowserSessionEnd.notEnded;
      browserReason = _storageUnavailable.errorMessage;
    } else if (client == null) {
      // No browser sign-in.
      browser = BrowserSessionEnd.notNeeded;
    } else {
      // Without an ID token (a refresh that returned none, a session stored
      // before one was kept) `client_id` alone names the client whose
      // registered post-logout URI the server returns to (OpenID Connect
      // RP-Initiated Logout 1.0 §2).
      browserReason = await _endBrowserLogin(
        client,
        idToken == null || idToken.isEmpty ? null : idToken,
      );
      browser = browserReason == null
          ? BrowserSessionEnd.ended
          : BrowserSessionEnd.notEnded;
    }
    return SignOutResult(
      serverSession: server.end,
      serverError: server.error,
      browserSession: browser,
      browserReason: browserReason,
    );
  }

  /// The issuer's discovery document (cached).
  Future<Map<String, Object?>> _issuerMetadata() async {
    final cached = _metadata;
    if (cached != null) return cached;
    final inner = adapter.httpClient;
    if (inner is! http.Client) {
      throw StateError('Adapter httpClient must be a package:http Client');
    }
    final doc = await resolveIssuerMetadata(
      issuer,
      inner,
      discoveryOrigin: discoveryOriginFor(issuer, apiBaseUrl),
      timeout: _issuerTimeout,
    );
    _metadata = doc;
    return doc;
  }

  /// Internal seam — exposed to the oauth extension. NOT part of the public
  /// surface. The endpoint [name] (`authorization_endpoint`,
  /// `token_endpoint`, `revocation_endpoint`) of the issuer's discovery
  /// document, never a URL built or guessed from [apiBaseUrl]. Throws an
  /// [SdkError]: `discovery_unavailable` (network) when no document could be
  /// read; `discovery_untrusted` for a document of another issuer or with an
  /// insecure endpoint, and `<name>_missing` when it names no such endpoint
  /// (both invalid configuration).
  @internal
  Future<Uri> issuerEndpoint(String name) async {
    final Map<String, Object?> metadata;
    try {
      metadata = await _issuerMetadata();
    } on IssuerMismatchException catch (e) {
      // A document of another issuer is a refusal, not an outage.
      throw SdkError(
        code: SdkErrorCode.invalidConfig,
        reason: SdkErrorReason.unknown,
        errorMessage: 'discovery_untrusted',
        cause: e,
      );
    } on FormatException catch (e) {
      throw SdkError(
        code: SdkErrorCode.invalidConfig,
        reason: SdkErrorReason.unknown,
        errorMessage: 'discovery_untrusted',
        cause: e,
      );
    } catch (e) {
      throw SdkError(
        code: SdkErrorCode.networkError,
        reason: SdkErrorReason.network,
        errorMessage: 'discovery_unavailable',
        cause: e,
      );
    }
    final endpoint = metadata[name];
    if (endpoint is! String || endpoint.isEmpty) {
      throw SdkError(
        code: SdkErrorCode.invalidConfig,
        reason: SdkErrorReason.unknown,
        errorMessage: '${name}_missing',
      );
    }
    return Uri.parse(endpoint);
  }

  /// RP-initiated logout in the system browser. `null` when the logout page
  /// returned to the app with the `state` sent; otherwise the reason it did
  /// not end the browser login. Nothing to undo either way: the local session
  /// is already gone.
  Future<String?> _endBrowserLogin(String clientId, String? idToken) async {
    final returnUri = postLogoutRedirectUri;
    if (returnUri == null || returnUri.isEmpty) {
      return 'post_logout_redirect_uri_missing';
    }
    final parsedReturn = Uri.tryParse(returnUri);
    if (parsedReturn == null) return 'post_logout_redirect_uri_missing';
    if (parsedReturn.scheme.toLowerCase() == 'https' &&
        !adapter.supportsHttpsCallback) {
      return 'redirect_uri_https_unsupported_os';
    }
    final Map<String, Object?> metadata;
    try {
      metadata = await _issuerMetadata();
    } catch (_) {
      return 'discovery_unavailable';
    }
    final endpoint = metadata['end_session_endpoint'];
    if (endpoint is! String || endpoint.isEmpty) {
      return 'end_session_endpoint_missing';
    }
    final state = randomState();
    final base = Uri.parse(endpoint);
    final url = base.replace(
      queryParameters: <String, String>{
        ...base.queryParameters,
        'id_token_hint': ?idToken,
        'client_id': clientId,
        'post_logout_redirect_uri': returnUri,
        'state': state,
      },
    );
    final String callback;
    try {
      callback = await adapter
          .launchSystemBrowser(
            url,
            callbackUri: parsedReturn,
            // The cookie to clear lives in the shared browser session.
            preferEphemeral: false,
          )
          .timeout(endSessionTimeout);
    } on TimeoutException {
      // The logout page never returned (an unregistered post-logout URI, the
      // user left it open): close it rather than leave it over the app.
      try {
        await adapter.dismissSystemBrowser();
      } catch (_) {
        // Nothing more to do: the outcome is reported either way.
      }
      return 'timed_out';
    } catch (_) {
      return 'cancelled';
    }
    final returned = Uri.tryParse(callback);
    if (returned == null ||
        !callbackMatches(callback, parsedReturn) ||
        !constantTimeStringEquals(
          returned.queryParameters['state'] ?? '',
          state,
        )) {
      return 'callback_mismatch';
    }
    return null;
  }

  /// Run [attempt] until the server answers 2xx, retrying a transport
  /// failure, a 429 or a 5xx after [signOutBackoff] (or the server's
  /// `Retry-After`, capped at [kSignOutMaxRetryAfter]).
  Future<({ServerSessionEnd end, SdkError? error})> _endServerSessionWithRetry(
    Future<http.Response> Function() attempt,
  ) async {
    var index = 0;
    while (true) {
      SdkError error;
      Duration? wait;
      var retryable = false;
      try {
        final r = await attempt();
        final status = r.statusCode;
        if (status >= 200 && status < 300) {
          return (end: ServerSessionEnd.ended, error: null);
        }
        final transient = isTransientHttpStatus(status);
        final retryAfter = parseRetryAfter(
          r.headers['retry-after'],
          DateTime.now(),
        );
        error = SdkError(
          code: transient ? SdkErrorCode.networkError : SdkErrorCode.unknown,
          reason: transient ? SdkErrorReason.network : SdkErrorReason.unknown,
          errorMessage: 'sign_out_http_$status',
          httpStatus: status,
          retryAfter: retryAfter,
        );
        retryable = transient;
        wait = retryAfter;
      } on SdkError catch (e) {
        error = e;
        retryable = e.code == SdkErrorCode.networkError;
      } catch (e) {
        error = SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: 'sign_out_network_failure',
          cause: e,
        );
        retryable = true;
      }
      if (!retryable || index >= signOutBackoff.length) {
        return (end: ServerSessionEnd.notConfirmed, error: error);
      }
      var delay = wait ?? signOutBackoff[index];
      if (delay > kSignOutMaxRetryAfter) delay = kSignOutMaxRetryAfter;
      index++;
      await Future<void>.delayed(delay);
    }
  }

  /// Programmatic social sign-in entry point.
  ///
  /// This stub is intentionally unimplemented because the OAuth flow needs a
  /// `redirectUri` (platform-conditional scheme guard, RFC 8252). Use the
  /// top-level [performSocialSignIn] function from `package:rakomi_flutter`
  /// instead — it accepts `redirectUri` and applies the scheme guard. Or
  /// embed [RakomiSignInButton] / [RakomiSignInForm] which read the
  /// `redirectUri` configured on the enclosing [RakomiProvider].
  Future<AuthState> signInWithProvider(SocialProvider provider) async {
    throw UnsupportedError(
      'RakomiAuth.signInWithProvider() requires a redirectUri. '
      'Call performSocialSignIn(auth, provider, redirectUri: ...) instead, '
      'or use RakomiSignInButton/RakomiSignInForm widgets.',
    );
  }

  /// Wired by `oauth/mfa.dart` extension.
  Future<AuthState> verifyMfa(String code) async {
    throw UnsupportedError(
      'RakomiAuth.verifyMfa() requires a challengeId. '
      'Call auth.verifyMfaImpl(code, challengeId: ...) — the extension method '
      'from `package:rakomi_flutter` (RakomiMfaFlow).',
    );
  }

  /// Send a sign-in link to [email] (`POST /v1/auth/magic-link`). Complete it
  /// with [verifyMagicLink] when the link opens the app.
  ///
  /// Resolves to the current state once the server accepted the request (an
  /// error state left by an earlier attempt becomes
  /// [AuthStateUnauthenticated]: this request succeeded). A 429 is
  /// [SdkErrorCode.rateLimited] with [SdkError.retryAfter]; a 403 is
  /// [SdkErrorCode.signInFailed] with the server's problem code as
  /// `errorMessage` (for example `sso/login_enforced`); a transport failure
  /// or any other status is [SdkErrorCode.networkError]. Never throws.
  ///
  /// An accepted request is remembered in secure storage, per tenant (the
  /// address, the time and the request's device secret on iOS and Android;
  /// on the web the address, the time and a nonce, never the secret — see
  /// below; never a token):
  /// [verifyMagicLink] completes only a link this device asked for, for that
  /// address, within [magicLinkRequestLifetime]. Secure storage rather than
  /// memory, so a link that cold-starts the app can still be completed.
  ///
  /// The link is also bound on the server (register row
  /// magic-link-server-side-device-binding): the request sends
  /// `device_binding`, the base64url SHA-256 of a fresh device secret (32
  /// bytes from `Random.secure`), and [verifyMagicLink] presents the secret as
  /// `device_secret`; the server completes the link only for that secret. On
  /// the web the secret is never stored: it is the HMAC-SHA-256 of a fresh
  /// nonce under a non-extractable Web Crypto key kept in IndexedDB (one per
  /// publishable key), derived again at verify, so a link still opens in a new
  /// tab of the same browser; without IndexedDB or Web Crypto the request
  /// fails closed with [SdkErrorCode.invalidConfig]
  /// (`magic_link_device_key_unavailable`) and nothing is sent. A
  /// new request replaces the pending one. The environment needs its own
  /// magic-link landing URL (a link that opens this app); without one the
  /// request answers 400 `auth/magic_link_landing_required`, reported as
  /// [SdkErrorCode.networkError] with `httpStatus` 400.
  Future<AuthState> signInWithMagicLink(String email) async {
    _emit(AuthEventType.signInAttempted, AuthEventSeverity.info);
    final derived = magicLinkDeviceSecrets();
    final String secret;
    String? nonce;
    if (derived == null) {
      secret = generateVerifier();
    } else {
      // Web: the secret is derived under this browser's device key and never
      // stored; without a usable key no request is sent.
      try {
        final d = await derived.create(publishableKey);
        secret = d.secret;
        nonce = d.nonce;
      } on MagicLinkDeviceKeyUnavailable {
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.invalidConfig,
            reason: SdkErrorReason.unknown,
            errorMessage: 'magic_link_device_key_unavailable',
          ),
        );
      }
    }
    // Path is `/v1/auth/magic-link` — the API has no `/send` suffix (that
    // shape belongs to the dashboard-only `/v1/auth/dashboard/magic-link`,
    // a different, noAuth()-guarded route this SDK never calls).
    final state = await _requestSignInMail(
      '/v1/auth/magic-link',
      email,
      extra: <String, Object?>{'device_binding': s256Challenge(secret)},
    );
    if (state is! AuthStateError) {
      await _keepMagicLinkRequest(email, secret, nonce: nonce);
    }
    return state;
  }

  /// Keeps the request record: with [nonce] (web) the nonce instead of the
  /// secret, which is derived again from it at verify.
  Future<void> _keepMagicLinkRequest(
    String email,
    String secret, {
    String? nonce,
  }) async {
    try {
      await adapter.storageWrite(
        magicLinkPendingKey(tenantId),
        jsonEncode(<String, Object?>{
          'email': _normalizeEmail(email),
          'at': DateTime.now().millisecondsSinceEpoch,
          if (nonce != null) 'nonce': nonce else 'secret': secret,
        }),
      );
    } catch (_) {
      // Not remembered: the link cannot be completed on this device, which
      // fails closed (verifyMagicLink refuses it as not_requested).
    }
  }

  /// How long after [signInWithMagicLink] a link may still be completed on
  /// this device (the JS SDKs' `MAGIC_LINK_PENDING_MAX_AGE_MS`). The
  /// server's own link lifetime (10 minutes by default) still applies.
  static const Duration magicLinkRequestLifetime = Duration(minutes: 15);

  static String _normalizeEmail(String email) => email.trim().toLowerCase();

  /// base64url of 32 bytes, no padding: the shape of a device secret.
  static final RegExp _deviceSecretShape = RegExp(r'^[A-Za-z0-9_-]{43}$');

  /// The sign-in link request this device made: its address, its device
  /// secret, and whether it is older than [magicLinkRequestLifetime]; `null`
  /// when there is none (a record without a well-formed secret is none).
  /// On the web the secret is derived again from the record's nonce under
  /// this browser's device key; a record that holds a secret there (written
  /// before the secret was derived) is removed and is none.
  Future<({String email, String secret, String? nonce, bool expired})?>
  _magicLinkRequest() async {
    try {
      final raw = await adapter.storageRead(magicLinkPendingKey(tenantId));
      if (raw == null) return null;
      final record = jsonDecode(raw);
      if (record is Map) {
        final email = record['email'];
        final at = record['at'];
        final derived = magicLinkDeviceSecrets();
        final nonce = derived == null ? null : record['nonce'];
        if (derived != null && record.containsKey('secret')) {
          await _forgetMagicLinkRequest();
          return null;
        }
        final secret = derived == null
            ? record['secret']
            : nonce is String
            ? await derived.recompute(publishableKey, nonce)
            : null;
        if (email is String &&
            email.isNotEmpty &&
            at is int &&
            secret is String &&
            _deviceSecretShape.hasMatch(secret)) {
          final age = DateTime.now().difference(
            DateTime.fromMillisecondsSinceEpoch(at),
          );
          return (
            email: email,
            secret: secret,
            nonce: nonce is String ? nonce : null,
            expired: age.isNegative || age > magicLinkRequestLifetime,
          );
        }
      }
    } catch (_) {
      // Unreadable: no request.
    }
    return null;
  }

  static SdkError _magicLinkRefused(SdkErrorReason reason) => SdkError(
    code: SdkErrorCode.magicLinkRefused,
    reason: reason,
    errorMessage: reason.wire,
  );

  /// The request record of a magic link answered with a second-factor
  /// challenge, keyed by that challenge (memory only).
  ({String challenge, String email})? _magicLinkMfaBinding;

  /// Internal seam for the MFA extension — NOT part of the public surface.
  /// The address a magic link was requested for when [challengeId] is that
  /// link's second-factor challenge, else `null`.
  String? magicLinkEmailForChallenge(String challengeId) {
    final b = _magicLinkMfaBinding;
    return b != null && constantTimeStringEquals(b.challenge, challengeId)
        ? b.email
        : null;
  }

  /// Internal seam for the MFA extension — NOT part of the public surface.
  void forgetMagicLinkChallenge() => _magicLinkMfaBinding = null;

  /// The id of the account signed in on this device: the live session's
  /// user, else a stored session (one whose restore failed or has not
  /// finished still counts; an unreadable one is an unknown account, `''`),
  /// else `null`.
  Future<String?> _signedInUserId() async {
    if (_state is AuthStateAuthenticated && _user != null) return _user!.id;
    try {
      if (await _readRefreshToken() == null) return null;
      final snapshot = await adapter.storageRead(userKey(tenantId));
      if (snapshot == null) return '';
      return User.fromJson(jsonDecode(snapshot) as Map<String, Object?>).id;
    } catch (_) {
      return '';
    }
  }

  Future<void> _forgetMagicLinkRequest() async {
    try {
      await adapter.storageDelete(magicLinkPendingKey(tenantId));
    } catch (_) {
      // Expires on its own.
    }
  }

  /// A refusal made on this device before or instead of a session: reported
  /// to the caller and on `events`, without touching the current state (a
  /// link nobody asked for must not disturb the session that is there).
  AuthStateError _refuse(SdkError error, {Map<String, Object?>? metadata}) {
    _emit(
      AuthEventType.signInFailed,
      AuthEventSeverity.security,
      errorMessage: error.toString(),
      metadata: metadata,
    );
    return AuthStateError(error);
  }

  /// Send a six-digit sign-in code to [email] (`POST /v1/auth/email-otp`).
  /// Complete it with [verifyEmailOtp].
  ///
  /// Answers like [signInWithMagicLink]. A 429 with the server code
  /// `ratelimit/resend_cooldown` carries [SdkErrorReason.resendCooldown]: a
  /// code was sent to that address moments ago and is still valid. This app
  /// can check that code only when it asked for it ([hasPendingEmailOtp]).
  ///
  /// The handle of the request is kept in memory until the code is used: a
  /// code is checked only together with it, so only the app instance that
  /// asked can use the code.
  Future<AuthState> signInWithEmailOtp(String email) {
    _emit(AuthEventType.signInAttempted, AuthEventSeverity.info);
    // Path is `/v1/auth/email-otp` — no `/send` suffix.
    return _requestSignInMail(
      '/v1/auth/email-otp',
      email,
      onAnswer: (body) {
        final challenge = body['challenge'];
        if (challenge is! String || challenge.isEmpty) return false;
        _emailOtpAsked = (
          email: _normalizedEmailOtpAddress(email),
          challenge: challenge,
        );
        return true;
      },
    );
  }

  /// The last code request of this app instance; never stored.
  ({String email, String challenge})? _emailOtpAsked;

  static String _normalizedEmailOtpAddress(String email) =>
      email.trim().toLowerCase();

  /// Whether this app instance asked for the last code sent to [email] and
  /// [verifyEmailOtp] can therefore check it. `false` after an app restart.
  bool hasPendingEmailOtp(String email) =>
      _emailOtpAsked?.email == _normalizedEmailOtpAddress(email);

  Future<AuthState> _requestSignInMail(
    String path,
    String email, {
    Map<String, Object?> extra = const <String, Object?>{},
    bool Function(Map<String, Object?> body)? onAnswer,
  }) async {
    try {
      final r = await _http.postJson(
        Uri.parse('$apiBaseUrl$path'),
        <String, Object?>{'email': email, ...extra},
        headers: _apiKeyHeaders(),
      );
      _captureClockSkew(r);
      if (r.statusCode == 429) return _emitErrorState(_rateLimitedError(r));
      if (r.statusCode == 403) {
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.signInFailed,
            reason: SdkErrorReason.unknown,
            errorMessage: _problemCodeOf(r),
            httpStatus: 403,
          ),
        );
      }
      if (r.statusCode != 200 && r.statusCode != 202) {
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.networkError,
            reason: SdkErrorReason.network,
            httpStatus: r.statusCode,
          ),
        );
      }
      if (onAnswer != null && !onAnswer(decodeJsonBody(r))) {
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.networkError,
            reason: SdkErrorReason.network,
            errorMessage: 'malformed_answer',
          ),
        );
      }
    } catch (e) {
      return _emitErrorState(
        SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
    }
    // The request succeeded, so an error left by an earlier attempt no
    // longer describes the flow; a live session stays as it is.
    if (_state is AuthStateError) _setState(const AuthStateUnauthenticated());
    return _state;
  }

  /// Sign in with the token of a link [signInWithMagicLink] sent
  /// (`POST /v1/auth/magic-link/verify`).
  ///
  /// The link opens `{magic_link_landing_url}?token=…` (the environment's
  /// magic-link landing URL). An app that claims that `https` URL as a
  /// Universal Link / App Link and names it as
  /// `RakomiProvider(magicLinkLandingUrl:)` gets this call made for it when
  /// the link opens the app; call it yourself with the `token` query
  /// parameter otherwise.
  ///
  /// Answers like [verifyEmailOtp]: [AuthStateAuthenticated] once the tokens
  /// verified and were stored (also `mfa_setup_required`, which carries
  /// tokens for the grace period); an account with a second factor resolves
  /// to [SdkErrorCode.mfaStepUpRequired] whose `errorMessage` is the
  /// challenge id for `verifyMfaImpl`.
  ///
  /// **Bound to this device's request (login CSRF / session swap)**, as in
  /// the JS SDKs. Refusals are [SdkErrorCode.magicLinkRefused] and leave the
  /// current state as it is:
  /// - before any request: [SdkErrorReason.notRequested] when this device did
  ///   not ask for a link with [signInWithMagicLink];
  ///   [SdkErrorReason.requestExpired] when it asked more than
  ///   [magicLinkRequestLifetime] ago;
  /// - after the server answered with tokens: [SdkErrorReason.otherAccount]
  ///   when the access token's email is not the requested address;
  ///   [SdkErrorReason.accountSwitchDeclined] when a different user is signed
  ///   in and [confirmAccountSwitch] did not return `true`. The session the
  ///   server created is then ended (`POST /v1/auth/logout`), never stored.
  ///
  /// A second-factor answer moves the request to that challenge:
  /// `verifyMfaImpl` applies the same checks to the session after the second
  /// factor (with its own `confirmAccountSwitch`). The request is used once —
  /// by a stored session, or by a refusal after the second factor; a failed
  /// second factor keeps it for another try. A `link_resent` answer restarts
  /// its clock. An `oauth_code` answer is
  /// refused as [SdkErrorReason.notRequested] (this SDK never sends OAuth
  /// parameters).
  ///
  /// Errors: an empty token is refused before any request, and an invalid,
  /// expired or already used link answers 401 — both
  /// [SdkErrorCode.invalidCredentials] with `magic_link_invalid`; when a mail
  /// scanner opened the link first, the server sends a new link and this
  /// resolves to [SdkErrorCode.signInFailed] with `magic_link_resent` (ask
  /// the user to open the newest mail); a 429 is [SdkErrorCode.rateLimited]
  /// with [SdkError.retryAfter]; a 403 is [SdkErrorCode.signInFailed] with
  /// the server's problem code (for example `auth/user_blocked`). Never
  /// throws.
  Future<AuthState> verifyMagicLink(
    String token, {
    Future<bool> Function(User to)? confirmAccountSwitch,
  }) async {
    _emit(AuthEventType.signInAttempted, AuthEventSeverity.info);
    if (token.isEmpty) {
      return _refuse(
        const SdkError(
          code: SdkErrorCode.invalidCredentials,
          reason: SdkErrorReason.unknown,
          errorMessage: 'magic_link_invalid',
        ),
      );
    }
    final request = await _magicLinkRequest();
    if (request == null) {
      return _refuse(_magicLinkRefused(SdkErrorReason.notRequested));
    }
    if (request.expired) {
      return _refuse(_magicLinkRefused(SdkErrorReason.requestExpired));
    }
    final requested = request.email;
    try {
      final dpop = await signInHeaders('$apiBaseUrl/v1/auth/magic-link/verify');
      if (dpop.error != null) return _emitErrorState(dpop.error!);
      final r = await _http.postJson(
        Uri.parse('$apiBaseUrl/v1/auth/magic-link/verify'),
        // The secret of the request: the server completes the link only for it.
        <String, Object?>{'token': token, 'device_secret': request.secret},
        headers: dpop.headers,
      );
      _captureClockSkew(r);
      if (dpopProofRejected(r)) return _emitErrorState(dpopProofRejectedError);
      if (r.statusCode == 401) {
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.invalidCredentials,
            reason: SdkErrorReason.unknown,
            errorMessage: 'magic_link_invalid',
            httpStatus: 401,
          ),
        );
      }
      if (r.statusCode == 429) return _emitErrorState(_rateLimitedError(r));
      if (r.statusCode == 403) {
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.signInFailed,
            reason: SdkErrorReason.unknown,
            errorMessage: _problemCodeOf(r),
            httpStatus: 403,
          ),
        );
      }
      if (r.statusCode != 200) {
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.networkError,
            reason: SdkErrorReason.network,
            httpStatus: r.statusCode,
          ),
        );
      }
      final body = decodeJsonBody(r);
      final nextStep = body['next_step'];
      if (nextStep == 'mfa_verify') {
        // The second factor comes first: the request record moves to the
        // challenge (memory only), and verifyMfaImpl applies the same address
        // and account-switch checks to the session it produces.
        final challenge = body['mfa_challenge_token'];
        _magicLinkMfaBinding = challenge is String
            ? (challenge: challenge, email: requested)
            : null;
        await _forgetMagicLinkRequest();
        _emit(AuthEventType.componentStepChanged, AuthEventSeverity.info);
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.mfaStepUpRequired,
            reason: SdkErrorReason.unknown,
            errorMessage: body['mfa_challenge_token'] as String?,
          ),
        );
      }
      if (nextStep == 'authenticated' || nextStep == 'mfa_setup_required') {
        final state = await _completeSignIn(
          body,
          expectedEmail: requested,
          confirmAccountSwitch: confirmAccountSwitch ?? (_) async => false,
          dpopProofSent: dpop.dpopProof,
        );
        if (state is AuthStateAuthenticated) await _forgetMagicLinkRequest();
        return state;
      }
      if (nextStep == 'oauth_code' || nextStep == 'oauth_resume') {
        return _refuse(_magicLinkRefused(SdkErrorReason.notRequested));
      }
      if (nextStep == 'link_resent') {
        // A new link was mailed to the same address, bound to the same secret:
        // a new wait begins.
        await _keepMagicLinkRequest(
          requested,
          request.secret,
          nonce: request.nonce,
        );
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.signInFailed,
            reason: SdkErrorReason.unknown,
            errorMessage: 'magic_link_resent',
          ),
        );
      }
      // `oauth_code` / `oauth_resume` answer only a link requested with
      // OAuth parameters, which this SDK never sends.
      return _emitErrorState(
        const SdkError(
          code: SdkErrorCode.signInFailed,
          reason: SdkErrorReason.unknown,
          errorMessage: 'unsupported_next_step',
        ),
      );
    } catch (e) {
      return _emitErrorState(
        SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
    }
  }

  /// Sign in with the one-time code [signInWithEmailOtp] sent to [email]
  /// (`POST /v1/auth/email-otp/verify`).
  ///
  /// Resolves to [AuthStateAuthenticated] once the tokens verified and were
  /// stored (also when the tenant requires a second factor the account has not
  /// set up yet: the answer carries tokens for the grace period). An account
  /// with a second factor resolves to an error state with
  /// [SdkErrorCode.mfaStepUpRequired] whose `errorMessage` is the challenge id
  /// for `verifyMfaImpl`, the same as [signIn].
  ///
  /// [code] is the 6-digit code from the email, or a 10-digit code.
  ///
  /// Errors: a code that is not 6 or 10 digits is refused before any request
  /// ([SdkErrorCode.invalidCredentials], `otp_format`), and so is a code for
  /// an address this app instance asked no code for (`otp_not_requested`,
  /// see [hasPendingEmailOtp]); a wrong, expired or
  /// spent code, and an address locked after too many wrong codes, answer the
  /// same 401 ([SdkErrorCode.invalidCredentials], `otp_invalid`); a 429 is
  /// [SdkErrorCode.rateLimited] with [SdkError.retryAfter]; a 403 is
  /// [SdkErrorCode.signInFailed] with the server's problem code as
  /// `errorMessage` (for example `sso/login_enforced`).
  Future<AuthState> verifyEmailOtp({
    required String email,
    required String code,
  }) async {
    _emit(AuthEventType.signInAttempted, AuthEventSeverity.info);
    if (!RegExp(r'^\d{6}(\d{4})?$').hasMatch(code)) {
      return _emitErrorState(
        const SdkError(
          code: SdkErrorCode.invalidCredentials,
          reason: SdkErrorReason.unknown,
          errorMessage: 'otp_format',
        ),
      );
    }
    final asked = _emailOtpAsked;
    if (asked == null || !hasPendingEmailOtp(email)) {
      return _emitErrorState(
        const SdkError(
          code: SdkErrorCode.invalidCredentials,
          reason: SdkErrorReason.unknown,
          errorMessage: 'otp_not_requested',
        ),
      );
    }
    try {
      final dpop = await signInHeaders('$apiBaseUrl/v1/auth/email-otp/verify');
      if (dpop.error != null) return _emitErrorState(dpop.error!);
      final r = await _http.postJson(
        Uri.parse('$apiBaseUrl/v1/auth/email-otp/verify'),
        <String, Object?>{
          'email': email,
          'code': code,
          'challenge': asked.challenge,
        },
        headers: dpop.headers,
      );
      _captureClockSkew(r);
      if (dpopProofRejected(r)) return _emitErrorState(dpopProofRejectedError);
      if (r.statusCode == 401) {
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.invalidCredentials,
            reason: SdkErrorReason.unknown,
            errorMessage: 'otp_invalid',
            httpStatus: 401,
          ),
        );
      }
      if (r.statusCode == 429) return _emitErrorState(_rateLimitedError(r));
      if (r.statusCode == 403) {
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.signInFailed,
            reason: SdkErrorReason.unknown,
            errorMessage: _problemCodeOf(r),
            httpStatus: 403,
          ),
        );
      }
      if (r.statusCode != 200) {
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.networkError,
            reason: SdkErrorReason.network,
            httpStatus: r.statusCode,
          ),
        );
      }
      final body = decodeJsonBody(r);
      final nextStep = body['next_step'];
      if (nextStep == 'mfa_verify') {
        _emit(AuthEventType.componentStepChanged, AuthEventSeverity.info);
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.mfaStepUpRequired,
            reason: SdkErrorReason.unknown,
            errorMessage: body['mfa_challenge_token'] as String?,
          ),
        );
      }
      if (nextStep == 'authenticated' || nextStep == 'mfa_setup_required') {
        return _completeSignIn(body, dpopProofSent: dpop.dpopProof);
      }
      // `oauth_code` / `oauth_resume` answer only a code requested with
      // OAuth parameters, which this SDK never sends.
      return _emitErrorState(
        const SdkError(
          code: SdkErrorCode.signInFailed,
          reason: SdkErrorReason.unknown,
          errorMessage: 'unsupported_next_step',
        ),
      );
    } catch (e) {
      return _emitErrorState(
        SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
    }
  }

  Future<bool> unlockWithBiometric({String reason = 'Unlock'}) async {
    final result = await adapter.requestBiometric(reason: reason);
    if (result is BiometricSuccess) {
      _lastBiometricUnlockStopwatch = Stopwatch()..start();
      await _hydrate(biometricChecked: true);
      return _state is AuthStateAuthenticated;
    }
    final reasonEnum = switch (result) {
      BiometricCancelled() => SdkErrorReason.biometricCancelled,
      BiometricLockout() => SdkErrorReason.biometricLockout,
      BiometricNotEnrolled() => SdkErrorReason.biometricNotEnrolled,
      BiometricUnavailable() => SdkErrorReason.biometricUnavailable,
      BiometricSuccess() => SdkErrorReason.unknown,
    };
    _lastBiometricDenialAt = DateTime.now();
    _emit(AuthEventType.biometricFailed, AuthEventSeverity.security);
    _setState(
      AuthStateError(
        SdkError(code: SdkErrorCode.biometricError, reason: reasonEnum),
      ),
    );
    return false;
  }

  // ─── Internals ──────────────────────────────────────────────────────── //

  /// When [requireBiometricUnlock] is on, require a biometric success within
  /// the fresh-auth window before the stored credential is read or used.
  /// Returns `null` to proceed, or the typed error that stops the operation.
  ///
  /// Review finding #1254 (Medium): the "still fresh" check runs on a
  /// [Stopwatch] (monotonic), not [DateTime.now()] (wall clock) — see
  /// [_lastBiometricUnlockStopwatch]'s own doc comment for the clock-rollback
  /// scenario this closes.
  Future<SdkError?> _requireBiometricUnlockIfConfigured() async {
    if (!requireBiometricUnlock) return null;
    final sw = _lastBiometricUnlockStopwatch;
    if (sw != null && sw.elapsed < _freshAuthWindow) {
      return null;
    }
    final result = await adapter.requestBiometric(
      reason: biometricPromptReason,
    );
    if (result is BiometricSuccess) {
      _lastBiometricUnlockStopwatch = Stopwatch()..start();
      return null;
    }
    _lastBiometricDenialAt = DateTime.now();
    _emit(AuthEventType.biometricFailed, AuthEventSeverity.security);
    return SdkError(
      code: SdkErrorCode.biometricError,
      reason: switch (result) {
        BiometricCancelled() => SdkErrorReason.biometricCancelled,
        BiometricLockout() => SdkErrorReason.biometricLockout,
        BiometricNotEnrolled() => SdkErrorReason.biometricNotEnrolled,
        BiometricUnavailable() => SdkErrorReason.biometricUnavailable,
        BiometricSuccess() => SdkErrorReason.unknown,
      },
    );
  }

  /// [biometricChecked] is true only when the caller has just passed the
  /// biometric lock itself (hydration), so one cold start prompts once.
  Future<Session?> _refresh({bool biometricChecked = false}) async {
    if (_refreshInFlight != null && _refreshInFlightEpoch == _sessionEpoch) {
      return _refreshInFlight!.future;
    }
    if (_signOutsInProgress > 0) {
      // The session is ending: a refresh now could rotate the token the
      // sign-out is about to end.
      _emit(
        AuthEventType.refreshFailed,
        AuthEventSeverity.info,
        errorMessage: 'session_ended_during_refresh',
      );
      return null;
    }
    // The session this refresh is for; see [_sessionEpoch].
    final epoch = _sessionEpoch;
    final heldUntil = _refreshHeldUntil;
    if (heldUntil != null && DateTime.now().isBefore(heldUntil)) {
      // The server asked for a pause (`Retry-After`). Report the same transient
      // error without sending the stored credential again.
      _emit(
        AuthEventType.refreshFailed,
        AuthEventSeverity.warning,
        errorMessage: 'retry_after_pending',
      );
      final held = _refreshHeldError;
      if (held != null && _state is! AuthStateAuthenticated) {
        _setState(AuthStateError(held));
      }
      return null;
    }
    final completer = Completer<Session>();
    _refreshInFlight = completer;
    _refreshInFlightEpoch = epoch;
    // The initiating caller observes the outcome via this method's own return
    // value (a `Session?` / a thrown error from `hydrate`); the shared `completer`
    // future is what CONCURRENT callers await for single-flight dedup. Register a
    // no-op error sink so a failed refresh whose error is reported through the
    // method return (not the completer) does not surface as an unhandled async
    // error in the zone. Concurrent `await completer.future` callers each register
    // their own listener and still receive the error.
    unawaited(
      completer.future.then<void>((_) {}, onError: (Object e, StackTrace s) {}),
    );
    Completer<({ServerSessionEnd end, SdkError? error})?>? exchangeSettled;
    try {
      _emit(AuthEventType.refreshStarted, AuthEventSeverity.info);
      // Biometric lock: prompt BEFORE the stored credential is read.
      if (!biometricChecked) {
        final denied = await _requireBiometricUnlockIfConfigured();
        if (denied != null) {
          _emit(
            AuthEventType.refreshFailed,
            AuthEventSeverity.security,
            errorMessage: denied.reason.wire,
          );
          _setState(AuthStateError(denied));
          completer.completeError(denied);
          return null;
        }
      }
      final token = await _readRefreshToken();
      final storedClientId = await _readStored(oauthClientIdKey(tenantId));
      if (epoch != _sessionEpoch) {
        // Ended or replaced while the lock prompt or the reads ran: the token
        // read may be the one a sign-out is ending. Nothing is sent.
        _completeSessionEndedDuringRefresh(completer);
        return null;
      }
      if (token == null) {
        _emit(
          AuthEventType.refreshFailed,
          AuthEventSeverity.info,
          errorMessage: 'no_refresh_token',
        );
        // After a refresh whose outcome is unknown the token was dropped, and
        // the access token serves until it expires.
        final live = _session;
        if (live == null || live.isExpired()) await _localSignOut();
        completer.completeError(const _NoRefreshToken());
        return null;
      }
      // A session stored as bound is refreshed only with a proof from its key.
      // When the key is gone the refresh token is useless: the session ends,
      // and no proof-less refresh is sent.
      final dpopLoss = await _dpopBindingLoss();
      if (epoch != _sessionEpoch) {
        _completeSessionEndedDuringRefresh(completer);
        return null;
      }
      if (dpopLoss != null) {
        _emit(
          AuthEventType.refreshFailed,
          AuthEventSeverity.security,
          errorMessage: dpopLoss.errorMessage,
        );
        if (identical(dpopLoss, _dpopProverUnavailable)) {
          // Nothing is sent; the session and its token stay for a later try.
          if (_state is! AuthStateAuthenticated) {
            _setState(AuthStateError(dpopLoss));
          }
          completer.completeError(dpopLoss);
          return null;
        }
        await _localSignOut();
        _setState(AuthStateError(dpopLoss));
        completer.completeError(dpopLoss);
        return null;
      }
      // when the session is DPoP-bound,
      // route through `refreshWithDpop` (attach a fresh RFC 9449 proof + single
      // bounded nonce retry + three-class taxonomy). Otherwise a plain Bearer
      // refresh. The single-flight guard above is set BEFORE any async signing,
      // so the TOCTOU window is pinned.
      // Set in the same synchronous step as the epoch check above, so a
      // sign-out that starts later finds it and waits for the answer.
      exchangeSettled = Completer<({ServerSessionEnd end, SdkError? error})?>();
      _refreshExchangeSettled = exchangeSettled.future;
      _refreshExchangeEpoch = epoch;
      final exchange = await _exchangeWithOneImmediateRetry(
        token,
        storedClientId,
        epoch,
      );
      if (epoch != _sessionEpoch) {
        // The session ended or was replaced while the server answered:
        // nothing is stored or published, and tokens it issued are ended.
        final access = exchange.body?['access_token'];
        final rotated = exchange.body?['refresh_token'];
        final ({ServerSessionEnd end, SdkError? error})? discarded;
        if (access is String &&
            exchange.statusCode >= 200 &&
            exchange.statusCode < 300) {
          discarded = await _discardRefreshedTokens(
            clientId: storedClientId,
            accessToken: access,
            rotatedRefreshToken: rotated is String ? rotated : null,
          );
        } else if (exchange.uncertainAfterStatus != null ||
            (exchange.statusCode >= 200 && exchange.statusCode < 300)) {
          // The server may have rotated the token to one never read here:
          // that session cannot be ended, nor shown to have ended.
          discarded = (
            end: ServerSessionEnd.notConfirmed,
            error: const SdkError(
              code: SdkErrorCode.refreshFailed,
              reason: SdkErrorReason.unknown,
              errorMessage: 'refresh_outcome_unknown',
            ),
          );
        } else {
          discarded = null;
        }
        exchangeSettled.complete(discarded);
        _completeSessionEndedDuringRefresh(completer);
        return null;
      }

      // A 5xx after which the server may already have rotated the token, or a
      // transport failure (the answer may have been lost after the rotation),
      // and the one immediate retry did not settle it: the outcome is unknown.
      // Presenting the token again later would be a reuse if it was rotated,
      // and a reuse revokes every session of the user — so the token is never
      // presented again: it is dropped, the current access token serves until
      // it expires, then the session ends locally and the user signs in again.
      final uncertainStatus = exchange.uncertainAfterStatus;
      if (uncertainStatus != null) {
        _emit(
          AuthEventType.refreshFailed,
          AuthEventSeverity.security,
          errorMessage: 'refresh_outcome_unknown',
        );
        await _endAtAccessExpiry(epoch);
        completer.completeError(
          SdkError(
            code: SdkErrorCode.refreshFailed,
            reason: SdkErrorReason.unknown,
            httpStatus: uncertainStatus == _noResponseStatus
                ? null
                : uncertainStatus,
            errorMessage: 'refresh_outcome_unknown',
          ),
        );
        return null;
      }

      // A DPoP signer failure is terminal — NEVER a silent proof-less Bearer
      // retry. Surface it as a distinct, rollback-actionable error.
      if (exchange.dpopError != null) {
        final dpopErr = exchange.dpopError!;
        // The signer could not produce a proof and the refresh token was not
        // spent (no request went out with it, or the one that did was refused
        // with a nonce challenge; a retry after a possibly rotating answer is
        // handled above as an unknown outcome). That is a client-side failure, not a
        // security event: the session, the stored refresh token and the DPoP
        // key are kept, and a later refresh may succeed once the keystore is
        // usable again (as in the React Native and Swift SDKs).
        if (dpopErr.errorClass == DpopRefreshErrorClass.dpopProverUnavailable) {
          final err = SdkError(
            code: SdkErrorCode.refreshFailed,
            reason: SdkErrorReason.unknown,
            errorMessage: dpopErr.code,
          );
          _emit(
            AuthEventType.refreshFailed,
            AuthEventSeverity.warning,
            errorMessage: dpopErr.code,
          );
          if (_state is! AuthStateAuthenticated) {
            _setState(AuthStateError(err));
          }
          completer.completeError(err);
          return null;
        }
        _emit(
          AuthEventType.refreshFailed,
          AuthEventSeverity.security,
          errorMessage: dpopErr.code,
        );
        // A network-class failure (transport, 5xx/429/408, or a non-definitive
        // 4xx) keeps the session, the stored refresh token and the DPoP key.
        if (dpopErr.errorClass == DpopRefreshErrorClass.network) {
          _failRefreshKeepingSession(
            completer,
            status: dpopErr.statusCode ?? 0,
            oauthError: dpopErr.oauthError,
            retryAfterHeader: dpopErr.retryAfter,
          );
          return null;
        }
        // `invalid_dpop_proof` / `invalid_refresh_token` ⇒ full local sign-out
        // (the key is deleted) → re-login binds a new key.
        await _localSignOut();
        // After a 2xx the SDK cannot use, the rotated refresh token that
        // answer carried (if readable) is ended.
        unawaited(
          _endUnusedTokens(
            clientId: storedClientId,
            accessToken: null,
            refreshToken: exchange.unusableAnswerRefreshToken,
          ),
        );
        completer.completeError(
          SdkError(
            code: dpopErr.errorClass == DpopRefreshErrorClass.network
                ? SdkErrorCode.networkError
                : SdkErrorCode.refreshFailed,
            reason: switch (dpopErr.errorClass) {
              DpopRefreshErrorClass.invalidRefreshToken =>
                SdkErrorReason.refreshRevoked,
              DpopRefreshErrorClass.network => SdkErrorReason.network,
              // A rejected proof maps to a re-bind path; the distinct wire code
              // is carried on `errorMessage` for telemetry.
              _ => SdkErrorReason.unknown,
            },
            errorMessage: dpopErr.code,
          ),
        );
        return null;
      }

      final status = exchange.statusCode;
      final body = exchange.body;
      final accessToken = body?['access_token'] as String?;
      if (status >= 200 && status < 300 && accessToken == null) {
        // A success the SDK cannot use: the server consumed the presented
        // refresh token, so presenting it again would be a reuse, which
        // revokes every session of the user. End the session locally.
        _emit(
          AuthEventType.refreshFailed,
          AuthEventSeverity.security,
          errorMessage: 'refresh_response_unreadable',
        );
        await _localSignOut();
        // The rotated refresh token, when the answer still carries one, is
        // ended: left alone it would stay valid until it expires.
        unawaited(
          _endUnusedTokens(
            clientId: storedClientId,
            accessToken: null,
            refreshToken: exchange.unusableAnswerRefreshToken,
          ),
        );
        completer.completeError(
          SdkError(
            code: SdkErrorCode.refreshFailed,
            reason: SdkErrorReason.refreshRevoked,
            httpStatus: status,
            errorMessage: 'refresh_response_unreadable',
          ),
        );
        return null;
      }
      if (status < 200 || status >= 300) {
        final kind = classifyRefreshFailure(status, exchange.oauthError);
        if (kind == RefreshFailureKind.definitive) {
          _emit(
            AuthEventType.refreshFailed,
            AuthEventSeverity.security,
            errorMessage: 'auth_error_$status',
          );
          await _localSignOut();
          completer.completeError(
            SdkError(
              code: SdkErrorCode.refreshFailed,
              reason: SdkErrorReason.refreshRevoked,
              httpStatus: status,
              errorMessage: exchange.oauthError,
            ),
          );
          return null;
        }
        _failRefreshKeepingSession(
          completer,
          status: status,
          oauthError: exchange.oauthError,
          retryAfterHeader: exchange.retryAfter,
        );
        return null;
      }
      final refreshToken = body!['refresh_token'] as String? ?? token;
      final verdict = await _verifyTokenVerdict(accessToken!);
      if (verdict == _TokenVerdict.keysUnavailable && epoch == _sessionEpoch) {
        // The signing keys could not be fetched: a network failure, not a
        // refusal of the answer, so nothing it issued is ended and the
        // session is kept. A rotated refresh token replaces the consumed one
        // (presenting that one again would be a reuse); the unverified access
        // token is not used.
        final rotated = body['refresh_token'] as String?;
        if (rotated != null && rotated.isNotEmpty) {
          try {
            await _writeRefreshToken(rotated, epoch);
          } catch (e) {
            if (epoch != _sessionEpoch) {
              // Ended or replaced while the token was written: a newer session
              // is never cleared, and the tokens the server issued are ended.
              exchangeSettled.complete(
                await _discardRefreshedTokens(
                  clientId: storedClientId,
                  accessToken: accessToken,
                  rotatedRefreshToken: rotated,
                ),
              );
              _completeSessionEndedDuringRefresh(completer);
              return null;
            }
            // As on the normal path: the rotated token is not stored, so the
            // session is not claimed (the consumed one must not be sent again).
            final err = SdkError(
              code: SdkErrorCode.storageError,
              reason: SdkErrorReason.unknown,
              errorMessage: 'storage_write_failed',
              cause: e,
            );
            final cleared = await _endAfterFailedRotationWrite(
              clientId: storedClientId,
              accessToken: accessToken,
              rotatedRefreshToken: rotated,
            );
            // A session signed in meanwhile is not covered by this error.
            if (cleared == _sessionEpoch) _setState(AuthStateError(err));
            _emit(
              AuthEventType.refreshFailed,
              AuthEventSeverity.security,
              errorMessage: 'storage_write_failed',
            );
            completer.completeError(err);
            return null;
          }
          if (epoch != _sessionEpoch) {
            await _dropLateRefreshToken(epoch);
            exchangeSettled.complete(
              await _discardRefreshedTokens(
                clientId: storedClientId,
                accessToken: accessToken,
                rotatedRefreshToken: rotated,
              ),
            );
            _completeSessionEndedDuringRefresh(completer);
            return null;
          }
        }
        _failRefreshKeepingSession(completer, status: 0);
        return null;
      }
      if (verdict != _TokenVerdict.verified) {
        if (epoch != _sessionEpoch) {
          // Ended while the token was verified: the answer belongs to the
          // ended session; a newer one is never cleared by it.
          exchangeSettled.complete(
            await _discardRefreshedTokens(
              clientId: storedClientId,
              accessToken: accessToken,
              rotatedRefreshToken: body['refresh_token'] as String?,
            ),
          );
          _completeSessionEndedDuringRefresh(completer);
          return null;
        }
        // The server has rotated the stored refresh token; keeping the old one
        // would make the next refresh a reuse. End the session locally.
        _emit(
          AuthEventType.refreshFailed,
          AuthEventSeverity.security,
          errorMessage: 'access_token_verify_failed',
        );
        // The DPoP key stays until the first-party logout below has used it.
        final clearedEpoch = await _localSignOut(endDpopKey: false);
        // The tokens of this answer are ended: the refresh token it carries
        // (or, not rotated, the one presented, still live) for a client
        // session, the session of its access token for a first-party one.
        unawaited(
          _endUnusedTokens(
            clientId: storedClientId,
            accessToken: accessToken,
            refreshToken: refreshToken,
          ).whenComplete(() => _endDpopKey(clearedEpoch)),
        );
        completer.completeError(
          const SdkError(
            code: SdkErrorCode.refreshFailed,
            reason: SdkErrorReason.unknown,
            errorMessage: 'access_token_verify_failed',
          ),
        );
        return null;
      }
      if (epoch != _sessionEpoch) {
        exchangeSettled.complete(
          await _discardRefreshedTokens(
            clientId: storedClientId,
            accessToken: accessToken,
            rotatedRefreshToken: body['refresh_token'] as String?,
          ),
        );
        _completeSessionEndedDuringRefresh(completer);
        return null;
      }
      try {
        await _storeDpopBinding();
        await _writeRefreshToken(refreshToken, epoch);
      } catch (e) {
        if (epoch != _sessionEpoch) {
          // Ended while the token was written: nothing is reported over the
          // sign-out, and the tokens the server issued are ended.
          exchangeSettled.complete(
            await _discardRefreshedTokens(
              clientId: storedClientId,
              accessToken: accessToken,
              rotatedRefreshToken: body['refresh_token'] as String?,
            ),
          );
          _completeSessionEndedDuringRefresh(completer);
          return null;
        }
        // Persistence failed → don't claim authenticated. Surfacing
        // AuthStateAuthenticated below would silently mask the failure,
        // and the next cold-start hydrate would find no refresh token.
        final err = SdkError(
          code: SdkErrorCode.storageError,
          reason: SdkErrorReason.unknown,
          errorMessage: 'storage_write_failed',
          cause: e,
        );
        final rotated = body['refresh_token'] as String?;
        var current = epoch;
        if (rotated != null && rotated.isNotEmpty) {
          current = await _endAfterFailedRotationWrite(
            clientId: storedClientId,
            accessToken: accessToken,
            rotatedRefreshToken: rotated,
          );
        }
        // A session signed in meanwhile is not covered by this error.
        if (current == _sessionEpoch) _setState(AuthStateError(err));
        _emit(
          AuthEventType.refreshFailed,
          AuthEventSeverity.security,
          errorMessage: 'storage_write_failed',
        );
        completer.completeError(err);
        return null;
      }
      if (epoch != _sessionEpoch) {
        // A sign-out ran during the write: it read the old token or this one;
        // this one goes either way.
        await _dropLateRefreshToken(epoch);
        exchangeSettled.complete(
          await _discardRefreshedTokens(
            clientId: storedClientId,
            accessToken: accessToken,
            rotatedRefreshToken: body['refresh_token'] as String?,
          ),
        );
        _completeSessionEndedDuringRefresh(completer);
        return null;
      }
      _accessToken = accessToken;
      _session = _sessionFromAccessToken(accessToken);
      _user ??= _placeholderUserFromToken(accessToken);
      unawaited(_refreshUserSnapshot());
      _refreshHeldUntil = null;
      _refreshHeldError = null;
      _setState(AuthStateAuthenticated(_user!, _session!));
      _emit(AuthEventType.refreshSucceeded, AuthEventSeverity.info);
      if (_restorePending) {
        _restorePending = false;
        _emit(AuthEventType.restoreSucceeded, AuthEventSeverity.info);
      }
      completer.complete(_session!);
      return _session;
    } on _StorageUnavailable {
      // Read before anything is sent: the session and its token stay for a
      // later try, and a user who is signed in stays signed in.
      if (epoch != _sessionEpoch) {
        _completeSessionEndedDuringRefresh(completer);
        return null;
      }
      _emit(
        AuthEventType.refreshFailed,
        AuthEventSeverity.warning,
        errorMessage: _storageUnavailable.errorMessage,
      );
      if (_state is! AuthStateAuthenticated) {
        _setState(const AuthStateError(_storageUnavailable));
      }
      completer.completeError(_storageUnavailable);
      return null;
    } catch (e, st) {
      // Catch-all for anything not already converted to a typed `SdkError`
      // above (an unexpected exception from a dependency, not a modeled HTTP/
      // decode outcome). Every OTHER failure branch in this method emits an
      // audit event, updates `authState`, and completes with a typed
      // `SdkError` — this fallback must uphold the same contract instead of
      // leaving the caller stuck (no state change) and handing a concurrent
      // `await`er a raw, untyped exception (`errors.dart`'s own documented
      // invariant: errors never throw across the public API surface).
      if (!completer.isCompleted && epoch != _sessionEpoch) {
        // The session ended meanwhile: no error state over the sign-out. What
        // the server did with the token sent is unknown.
        if (exchangeSettled != null && !exchangeSettled.isCompleted) {
          exchangeSettled.complete((
            end: ServerSessionEnd.notConfirmed,
            error: const SdkError(
              code: SdkErrorCode.refreshFailed,
              reason: SdkErrorReason.unknown,
              errorMessage: 'refresh_outcome_unknown',
            ),
          ));
        }
        _completeSessionEndedDuringRefresh(completer);
      }
      if (!completer.isCompleted) {
        final err = SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
          cause: e,
        );
        _emit(
          AuthEventType.refreshFailed,
          AuthEventSeverity.warning,
          errorMessage: '$e',
        );
        _setState(AuthStateError(err));
        completer.completeError(err, st);
      }
      return null;
    } finally {
      // A later refresh (of a newer session) keeps its own slot.
      if (identical(_refreshInFlight, completer)) {
        _refreshInFlight = null;
        _refreshInFlightEpoch = null;
      }
      if (exchangeSettled != null) {
        if (!exchangeSettled.isCompleted) exchangeSettled.complete(null);
        if (identical(_refreshExchangeSettled, exchangeSettled.future)) {
          _refreshExchangeSettled = null;
          _refreshExchangeEpoch = null;
        }
      }
    }
  }

  static const SdkError _storageUnavailable = SdkError(
    code: SdkErrorCode.storageError,
    reason: SdkErrorReason.storageUnavailable,
    errorMessage: 'storage_unavailable',
  );

  /// The stored value, or `null` when there is none (or an empty one, see
  /// [_drop]). A storage that throws does not answer now, which is not the
  /// same.
  Future<String?> _readStored(String key) async {
    try {
      final value = await adapter.storageRead(key);
      return value == null || value.isEmpty ? null : value;
    } catch (_) {
      throw const _StorageUnavailable();
    }
  }

  /// The rotated refresh token could not be stored, and the stored one is used
  /// up: sent again it would count as reuse, for which the server revokes every
  /// session of the user. The session ends on this device, and the tokens of
  /// the answer are ended on the server. Completes with the epoch it cleared.
  Future<int> _endAfterFailedRotationWrite({
    required String? clientId,
    required String accessToken,
    required String rotatedRefreshToken,
  }) async {
    // The DPoP key stays until the logout below has used it.
    final clearedEpoch = await _localSignOut(endDpopKey: false);
    unawaited(
      _endUnusedTokens(
        clientId: clientId,
        accessToken: accessToken,
        refreshToken: rotatedRefreshToken,
      ).whenComplete(() => _endDpopKey(clearedEpoch)),
    );
    return clearedEpoch;
  }

  void _completeSessionEndedDuringRefresh(Completer<Session> completer) {
    _emit(
      AuthEventType.refreshFailed,
      AuthEventSeverity.info,
      errorMessage: 'session_ended_during_refresh',
    );
    completer.completeError(
      const SdkError(
        code: SdkErrorCode.refreshFailed,
        reason: SdkErrorReason.refreshRevoked,
        errorMessage: 'session_ended_during_refresh',
      ),
    );
  }

  /// End the tokens a refresh got after its session ended: the server issued
  /// them, so left alone they would stay valid until they expire. A client
  /// session revokes the rotated refresh token, then the new access token
  /// (RFC 7009), and reports the refresh token's outcome, or the access
  /// token's once the refresh token ended; a first-party session logs out
  /// with the new access token.
  Future<({ServerSessionEnd end, SdkError? error})> _discardRefreshedTokens({
    required String? clientId,
    required String accessToken,
    required String? rotatedRefreshToken,
  }) async {
    if (clientId != null && clientId.isNotEmpty) {
      // Not rotated: the refresh token the sign-out revokes is still the live one.
      final refreshEnd =
          rotatedRefreshToken == null || rotatedRefreshToken.isEmpty
          ? (end: ServerSessionEnd.ended, error: null)
          : await _revokeClientRefreshToken(rotatedRefreshToken, clientId);
      final accessEnd = accessToken.isEmpty
          ? (end: ServerSessionEnd.ended, error: null)
          : await _revokeClientRefreshToken(
              accessToken,
              clientId,
              tokenTypeHint: 'access_token',
            );
      return refreshEnd.end == ServerSessionEnd.ended ? accessEnd : refreshEnd;
    }
    return _logoutFirstParty(accessToken);
  }

  /// End, best effort and without waiting, the tokens of an answer this SDK
  /// clears or never stores while no sign-out covers them (it ran after the
  /// local clear): left alone they would stay valid until they expire. A
  /// client session revokes [refreshToken], then [accessToken] (RFC 7009); a
  /// first-party session logs out with [accessToken]. A first-party answer without an access token
  /// cannot be ended: the API has no first-party endpoint that takes the
  /// refresh token.
  Future<void> _endUnusedTokens({
    required String? clientId,
    required String? accessToken,
    required String? refreshToken,
    bool? dpopBound,
  }) {
    if (clientId != null && clientId.isNotEmpty) {
      return () async {
        if (refreshToken != null && refreshToken.isNotEmpty) {
          await _revokeClientRefreshToken(refreshToken, clientId);
        }
        if (accessToken != null && accessToken.isNotEmpty) {
          await _revokeClientRefreshToken(
            accessToken,
            clientId,
            tokenTypeHint: 'access_token',
          );
        }
      }();
    }
    if (accessToken == null || accessToken.isEmpty) return Future<void>.value();
    return _logoutFirstParty(accessToken, bound: dpopBound);
  }

  /// One refresh with the 5xx policy: a status for which
  /// [isRefreshRetryOnceStatus] holds, or a transport failure (no response
  /// arrived; [_noResponseStatus]), is retried once, immediately — with a
  /// fresh proof from the same DPoP key on a bound session — and only while the
  /// first answer arrived within [refreshRetryOnceDeadline]. A retry that is
  /// neither a success nor a definitive rejection (another 5xx, a 503, a 429, a
  /// transport failure, a prover failure) yields an exchange carrying
  /// [_RefreshExchange.uncertainAfterStatus]. Never a third request.
  Future<_RefreshExchange> _exchangeWithOneImmediateRetry(
    String refreshToken,
    String? clientId,
    int epoch,
  ) async {
    final elapsed = refreshTimer();
    final first = await _performRefreshExchange(refreshToken, clientId);
    final status = _retryOnceStatusOf(first);
    if (status == null) return first;
    // No retry once the session ended: the token may be the one a sign-out is
    // ending. The outcome of the first request stays unknown.
    if (epoch != _sessionEpoch || elapsed() > refreshRetryOnceDeadline) {
      return _RefreshExchange(statusCode: status, uncertainAfterStatus: status);
    }
    final second = await _performRefreshExchange(refreshToken, clientId);
    if (_isSettledExchange(second)) return second;
    return _RefreshExchange(statusCode: status, uncertainAfterStatus: status);
  }

  int? _retryOnceStatusOf(_RefreshExchange e) {
    final dpopErr = e.dpopError;
    if (dpopErr != null) {
      if (dpopErr.errorClass != DpopRefreshErrorClass.network) return null;
      // The request never left: the token was not presented, nothing to retry.
      if (dpopErr.requestNotSent) return null;
      final s = dpopErr.statusCode;
      // A network-class failure without a status is a transport failure.
      if (s == null) return _noResponseStatus;
      return isRefreshRetryOnceStatus(s) ? s : null;
    }
    if (e.networkFailure) return e.requestNotSent ? null : _noResponseStatus;
    return isRefreshRetryOnceStatus(e.statusCode) ? e.statusCode : null;
  }

  /// A success (including a 2xx the SDK cannot read, which ends the session
  /// downstream) or a rejection that ends the session.
  bool _isSettledExchange(_RefreshExchange e) {
    final dpopErr = e.dpopError;
    if (dpopErr != null) {
      return dpopErr.errorClass == DpopRefreshErrorClass.invalidRefreshToken ||
          dpopErr.errorClass == DpopRefreshErrorClass.invalidDpopProof;
    }
    if (e.statusCode >= 200 && e.statusCode < 300) return true;
    return classifyRefreshFailure(e.statusCode, e.oauthError) ==
        RefreshFailureKind.definitive;
  }

  /// Perform the `POST /v1/auth/refresh` exchange, attaching a DPoP proof IFF the
  /// session is DPoP-bound. Captures clock skew off the response, normalizes the
  /// outcome, and (on the bound path) applies the single bounded nonce retry +
  /// three-class taxonomy via [refreshWithDpop].
  ///
  /// Returns a [_RefreshExchange] carrying either an HTTP status + parsed body
  /// (the existing downstream logic handles verify/persist/state) or a
  /// [DpopRefreshError] (the bound-path three-class failure — handled distinctly
  /// by the caller, never as a silent Bearer downgrade).
  ///
  /// A session issued to an OAuth client ([clientId]) refreshes at the token
  /// endpoint with its client_id (RFC 6749 §6); the API refuses it at
  /// /v1/auth/refresh. The storage is not read here: a read that failed
  /// between the two requests would hide that the first one was sent.
  Future<_RefreshExchange> _performRefreshExchange(
    String refreshToken,
    String? clientId,
  ) async {
    final String endpoint;
    if (clientId != null) {
      try {
        endpoint = (await issuerEndpoint('token_endpoint')).toString();
      } on SdkError {
        // No trusted token endpoint: nothing is sent, so the refresh token is
        // kept and the refresh fails like a request that never left.
        return const _RefreshExchange(
          statusCode: _noResponseStatus,
          networkFailure: true,
          requestNotSent: true,
        );
      }
    } else {
      endpoint = '$apiBaseUrl/v1/auth/refresh';
    }
    // The refresh token of a 2xx answer without an access token, if readable.
    String? unusableAnswerRefreshToken;
    // The connectivity flag BEFORE the send: a request that fails while the
    // device was offline never left, so the token is kept (see
    // `isRequestNeverSent`).
    var offline = false;
    try {
      offline = !(await adapter.online);
    } catch (_) {
      /* unknown: no proof */
    }

    // The poster performs ONE HTTP attempt: optionally with a `DPoP` proof header.
    // It captures clock skew, reads the `DPoP-Nonce` response header, and decodes
    // the RFC 6749 §5.2 `error` from a non-200 body. NEVER logs token/proof bytes.
    Future<TokenPostResult> post({
      required String refreshToken,
      String? dpopProof,
    }) async {
      late final http.Response response;
      var notSent = false;
      final headers = _apiKeyHeaders(
        dpopProof != null ? <String, String>{'DPoP': dpopProof} : null,
      );
      try {
        response = clientId != null
            ? await _http.postForm(
                Uri.parse(endpoint),
                <String, String>{
                  'grant_type': 'refresh_token',
                  'refresh_token': refreshToken,
                  'client_id': clientId,
                },
                headers: headers,
                timeout: _refreshTimeout,
                onNotSent: () => notSent = true,
              )
            : await _http.postJson(
                Uri.parse(endpoint),
                <String, Object?>{'refresh_token': refreshToken},
                headers: headers,
                timeout: _refreshTimeout,
                onNotSent: () => notSent = true,
              );
      } catch (e) {
        return TokenPostResult(
          statusCode: 0,
          networkFailure: true,
          requestNotSent: isRequestNeverSent(
            e,
            notSent: notSent,
            offline: offline,
          ),
        );
      }
      _captureClockSkew(response);
      final nonce = response.headers['dpop-nonce'];
      if (response.statusCode >= 200 && response.statusCode < 300) {
        // An unreadable success is reported as a 2xx without tokens; the
        // caller ends the session (the token was consumed), never re-sends it.
        try {
          final body = decodeJsonBody(response);
          final rotated = body['refresh_token'];
          if (body['access_token'] == null && rotated is String) {
            unusableAnswerRefreshToken = rotated;
          }
          return TokenPostResult(
            statusCode: response.statusCode,
            tokenType: body['token_type'] as String?,
            accessToken: body['access_token'] as String?,
            refreshToken: body['refresh_token'] as String?,
            dpopNonce: nonce,
          );
        } catch (_) {
          return TokenPostResult(
            statusCode: response.statusCode,
            dpopNonce: nonce,
          );
        }
      }
      String? oauthError;
      try {
        oauthError = refreshErrorCode(
          jsonDecode(utf8.decode(response.bodyBytes)),
        );
      } catch (_) {
        /* non-JSON error body */
      }
      return TokenPostResult(
        statusCode: response.statusCode,
        oauthError: oauthError,
        dpopNonce: nonce,
        retryAfter: _headerOf(response, 'retry-after'),
      );
    }

    final session = _dpopSession;
    if (session == null || !session.isBound) {
      // Bearer path — single plain POST, no proof. Preserve the EXACT prior
      // shape (status + parsed 200 body) so downstream verify/persist is identical.
      final result = await post(refreshToken: refreshToken);
      if (result.networkFailure) {
        return _RefreshExchange(
          statusCode: _noResponseStatus,
          networkFailure: true,
          requestNotSent: result.requestNotSent,
        );
      }
      // Still let the session observe a Bearer issuance so a
      // server downgrade is recorded even on the Bearer branch.
      await session?.observeTokenType(result.tokenType, attachedProof: false);
      return _RefreshExchange(
        statusCode: result.statusCode,
        body: result.isOk ? _bodyOf(result) : null,
        oauthError: result.oauthError,
        retryAfter: result.retryAfter,
        unusableAnswerRefreshToken: unusableAnswerRefreshToken,
      );
    }

    // Bound path — the full DPoP decision logic (proof attach + nonce retry +
    // three-class taxonomy). A signer failure is terminal (no Bearer fallback).
    final outcome = await refreshWithDpop(
      post: post,
      tokenEndpoint: endpoint,
      refreshToken: refreshToken,
      session: session,
    );
    if (!outcome.isOk) {
      return _RefreshExchange(
        statusCode: 0,
        dpopError: outcome.error,
        unusableAnswerRefreshToken: unusableAnswerRefreshToken,
      );
    }
    return _RefreshExchange(statusCode: 200, body: _bodyOf(outcome.tokens!));
  }

  /// Re-assemble a 200 body map from a [TokenPostResult] so the downstream
  /// verify/persist path is byte-identical regardless of the Bearer/DPoP branch.
  Map<String, Object?> _bodyOf(TokenPostResult r) => <String, Object?>{
    if (r.accessToken != null) 'access_token': r.accessToken,
    if (r.refreshToken != null) 'refresh_token': r.refreshToken,
    if (r.tokenType != null) 'token_type': r.tokenType,
  };

  /// [requireAccessTokenTyp]: the token must be an access token (`typ`
  /// `at+jwt`, RFC 9068 §4); `false` only for the OIDC ID token.
  Future<bool> _verifyToken(
    String token, {
    String? expectedAudience,
    bool requireAccessTokenTyp = true,
  }) async =>
      await _verifyTokenVerdict(
        token,
        expectedAudience: expectedAudience,
        requireAccessTokenTyp: requireAccessTokenTyp,
      ) ==
      _TokenVerdict.verified;

  /// [_verifyToken] that tells a refusal from signing keys that could not be
  /// fetched (no answer, a non-2xx one, a timeout): the latter refuses
  /// nothing, so no session is ended for it.
  /// Why the last token was refused ([JwtVerifyErrorReason]), for the event of
  /// the sign-in it belongs to. Never the token or a value from it.
  String? _lastTokenRefusal;

  Future<_TokenVerdict> _verifyTokenVerdict(
    String token, {
    String? expectedAudience,
    bool requireAccessTokenTyp = true,
  }) async {
    _lastTokenRefusal = null;
    try {
      var keys = await _signingKeys();
      final verifier = JwtVerifier(
        expectedIssuer: issuer,
        expectedAudience: expectedAudience ?? audience,
        requireAccessTokenTyp: requireAccessTokenTyp,
      );
      var result = verifier.verify(
        token: token,
        jwks: keys,
        clockSkewMs: _clockSkewMs,
      );
      if (result is JwtVerifyError &&
          result.reason == JwtVerifyErrorReason.kidMiss) {
        await jwksCache.invalidate();
        keys = await _signingKeys(forceRefresh: true);
        result = verifier.verify(
          token: token,
          jwks: keys,
          clockSkewMs: _clockSkewMs,
        );
      }
      if (result is JwtVerifyError) {
        _lastTokenRefusal = result.reason.name;
        return _TokenVerdict.refused;
      }
      return _TokenVerdict.verified;
    } on _KeysUnavailable {
      return _TokenVerdict.keysUnavailable;
    } catch (_) {
      return _TokenVerdict.refused;
    }
  }

  /// The issuer's signing keys. A document that names another issuer or cannot
  /// be read is rethrown (a refusal); any other failure of the fetch (a
  /// transport exception of any kind: `ClientException`, `SocketException`, a
  /// TLS or pinning `HandshakeException`, a timeout) is [_KeysUnavailable], as
  /// the refresh POST treats every transport exception as a network failure.
  Future<Map<String, VerificationKey>> _signingKeys({
    bool forceRefresh = false,
  }) async {
    try {
      return await jwksCache.getKeys(forceRefresh: forceRefresh);
    } on IssuerMismatchException {
      rethrow;
    } on FormatException {
      rethrow;
    } catch (_) {
      throw const _KeysUnavailable();
    }
  }

  /// OpenID Connect Core §3.1.3.7 checks of a code exchange's ID token
  /// beyond signature and `iss`: `aud` names [clientId], `exp` is present,
  /// `azp` is [clientId] when `aud` names more than one party (and whenever
  /// `azp` is present), `sub` is the access token's. The `nonce` of a
  /// browser sign-in is checked by [_nonceFailure].
  Future<_TokenVerdict> _verifyIdToken(
    String idToken,
    String clientId,
    String accessToken,
  ) async {
    final verdict = await _verifyTokenVerdict(
      idToken,
      expectedAudience: clientId,
      requireAccessTokenTyp: false,
    );
    if (verdict != _TokenVerdict.verified) return verdict;
    return _idTokenClaimsHold(idToken, clientId, accessToken)
        ? _TokenVerdict.verified
        : _TokenVerdict.refused;
  }

  bool _idTokenClaimsHold(String idToken, String clientId, String accessToken) {
    try {
      final payload = _decodeJwtPayload(idToken);
      final aud = payload['aud'];
      final azp = payload['azp'];
      // A present `azp` (an explicit null included) must name this client,
      // as the Swift and React Native SDKs read it.
      if ((aud is List && aud.length > 1) || payload.containsKey('azp')) {
        if (azp != clientId) return false;
      }
      final sub = payload['sub'];
      return payload['exp'] is num &&
          sub is String &&
          sub.isNotEmpty &&
          sub == _decodeJwtPayload(accessToken)['sub'];
    } catch (_) {
      return false;
    }
  }

  /// OpenID Connect Core §3.1.3.7 step 11: the (already verified) ID token's
  /// `nonce` claim equals the [nonce] the authorization request sent,
  /// compared in constant time. `null` when it does.
  String? _nonceFailure(String idToken, String nonce) {
    final Object? claim;
    try {
      claim = _decodeJwtPayload(idToken)['nonce'];
    } catch (_) {
      return 'id_token_nonce_mismatch';
    }
    return claim is String && constantTimeStringEquals(claim, nonce)
        ? null
        : 'id_token_nonce_mismatch';
  }

  /// OpenID Connect Core §3.1.2.1 / §3.1.3.7: the (already verified) ID
  /// token's `auth_time` against the requested [maxAge], counted from
  /// [requestStartedAtSeconds] (the start of the authorization request, on the
  /// server-corrected clock), not from the code exchange. `null` when it
  /// satisfies the request; a request without its start time is refused.
  String? _authTimeFailure(
    String idToken,
    int maxAge,
    int? requestStartedAtSeconds,
  ) {
    final Object? authTime;
    try {
      authTime = _decodeJwtPayload(idToken)['auth_time'];
    } catch (_) {
      return 'id_token_auth_time_missing';
    }
    if (requestStartedAtSeconds == null) {
      return 'id_token_request_start_missing';
    }
    return authTimeMaxAgeFailure(
      authTime,
      maxAge,
      requestStartedAtSeconds,
      correctedNowSeconds(),
    );
  }

  /// The current time in epoch seconds on the server-corrected clock: the one
  /// an ID token's `auth_time` is compared on. Taken when an authorization
  /// request starts, it is the `requestStartedAtSeconds` of [completeSignIn].
  int correctedNowSeconds() =>
      DateTime.now().millisecondsSinceEpoch ~/ 1000 + _clockSkewMs ~/ 1000;

  Map<String, Object?> _decodeJwtPayload(String token) {
    final parts = token.split('.');
    final pad = (4 - parts[1].length % 4) % 4;
    return jsonDecode(utf8.decode(base64Url.decode(parts[1] + ('=' * pad))))
        as Map<String, Object?>;
  }

  Session _sessionFromAccessToken(String token) {
    final payload = _decodeJwtPayload(token);
    return Session(
      id: payload['sid'] as String? ?? payload['jti'] as String? ?? 'unknown',
      userId: payload['sub'] as String? ?? '',
      tenantId: tenantId,
      issuedAt: DateTime.fromMillisecondsSinceEpoch(
        ((payload['iat'] as int?) ?? 0) * 1000,
        isUtc: true,
      ),
      expiresAt: DateTime.fromMillisecondsSinceEpoch(
        ((payload['exp'] as int?) ?? 0) * 1000,
        isUtc: true,
      ),
    );
  }

  User _placeholderUserFromToken(String token) =>
      User.fromJson(_decodeJwtPayload(token));

  Future<void> _refreshUserSnapshot() async {
    try {
      final token = _accessToken;
      if (token == null) return;
      final Map<String, String> headers;
      try {
        headers = await _accessTokenHeaders(
          'GET',
          '$apiBaseUrl/v1/auth/me',
          token,
        );
      } catch (_) {
        // No proof, no request: never a Bearer call for a bound token.
        _emit(
          AuthEventType.userUpdated,
          AuthEventSeverity.warning,
          errorMessage: 'dpop_prover_unavailable',
        );
        return;
      }
      final r = await _http.getJson(
        Uri.parse('$apiBaseUrl/v1/auth/me'),
        headers: headers,
      );
      if (r.statusCode == 200) {
        _user = User.fromJson(decodeJsonBody(r));
        await adapter.storageWrite(userKey(tenantId), r.body);
        _emit(AuthEventType.userUpdated, AuthEventSeverity.info);
        _setState(AuthStateAuthenticated(_user!, _session!));
      }
    } catch (_) {
      /* best-effort */
    }
  }

  void _captureClockSkew(http.Response r) {
    if (_clockSkewLoaded) return;
    final dateHeader = r.headers['date'];
    if (dateHeader == null) return;
    try {
      final serverTime = parseHttpDate(dateHeader).toUtc();
      final deviceTime = DateTime.now().toUtc();
      final skew = serverTime.difference(deviceTime).inMilliseconds;
      _clockSkewMs = skew.clamp(-5 * 60 * 1000, 5 * 60 * 1000);
      _clockSkewLoaded = true;
      adapter.storageWrite(clockSkewKey(tenantId), '$_clockSkewMs');
      if (skew.abs() > 60 * 1000) {
        _emit(
          AuthEventType.clockSkewDetected,
          AuthEventSeverity.security,
          metadata: <String, Object?>{'skewMs': skew},
        );
      }
    } catch (_) {
      /* unparseable Date header */
    }
  }

  Future<AuthState> _signInPasswordFlow({
    required String email,
    required String password,
    String? turnstileToken,
  }) async {
    try {
      final dpop = await signInHeaders('$apiBaseUrl/v1/auth/login');
      if (dpop.error != null) return _emitErrorState(dpop.error!);
      final r = await _http.postJson(
        Uri.parse('$apiBaseUrl/v1/auth/login'),
        <String, Object?>{
          'email': email,
          'password': password,
          'turnstile_token': ?turnstileToken,
        },
        headers: dpop.headers,
      );
      _captureClockSkew(r);
      if (dpopProofRejected(r)) return _emitErrorState(dpopProofRejectedError);
      final challenge = botChallengeError(r);
      if (challenge != null) return _emitErrorState(challenge);
      if (r.statusCode == 401) {
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.signInFailed,
            reason: SdkErrorReason.unknown,
            errorMessage: 'invalid_credentials',
          ),
        );
      }
      if (r.statusCode != 200) {
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.signInFailed,
            reason: SdkErrorReason.network,
          ),
        );
      }
      final body = decodeJsonBody(r);
      // The MFA-challenge branch of the login response union is
      // `{next_step: "mfa_verify", mfa_challenge_token, expires_in,
      // available_methods}` — NOT `next_action`/`challenge_id`.
      if (body['next_step'] == 'mfa_verify') {
        _emit(AuthEventType.componentStepChanged, AuthEventSeverity.info);
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.mfaStepUpRequired,
            reason: SdkErrorReason.unknown,
            errorMessage: body['mfa_challenge_token'] as String?,
          ),
        );
      }
      return _completeSignIn(body, dpopProofSent: dpop.dpopProof);
    } catch (e) {
      return _emitErrorState(
        SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
    }
  }

  Future<AuthState> _signUpFlow({
    required String email,
    required String password,
    required bool consent,
    String? turnstileToken,
  }) async {
    try {
      final r = await _http.postJson(
        Uri.parse('$apiBaseUrl/v1/auth/register'),
        <String, Object?>{
          'email': email,
          'password': password,
          'consent': consent,
          'turnstile_token': ?turnstileToken,
        },
        headers: _apiKeyHeaders(),
      );
      _captureClockSkew(r);
      final challenge = botChallengeError(r);
      if (challenge != null) return _emitErrorState(challenge);
      if (r.statusCode != 200 && r.statusCode != 201) {
        return _emitErrorState(
          const SdkError(
            code: SdkErrorCode.signInFailed,
            reason: SdkErrorReason.network,
          ),
        );
      }
      final body = decodeJsonBody(r);
      // A new registration starts a new flow: the list starts with this
      // answer's binding.
      _signupBindings
        ..clear()
        ..append(body['signup_binding']);
      // `/v1/auth/register` answers `{message, next_step?}` with NO tokens —
      // the address has to be verified first. A tenant that skips
      // verification could in principle return tokens directly, so still
      // prefer completing sign-in when they ARE present; otherwise settle on
      // signedOut rather than claiming a session the response never granted.
      if (body['access_token'] is String && body['refresh_token'] is String) {
        return _completeSignIn(body);
      }
      _emit(
        AuthEventType.componentStepChanged,
        AuthEventSeverity.info,
        metadata: <String, Object?>{
          'step': 'registration_pending',
          'message': body['message'],
          'nextStep': body['next_step'],
        },
      );
      _setState(const AuthStateUnauthenticated());
      return _state;
    } catch (e) {
      return _emitErrorState(
        SdkError(
          code: SdkErrorCode.networkError,
          reason: SdkErrorReason.network,
          errorMessage: '$e',
        ),
      );
    }
  }

  /// Complete a sign-in given an `access_token`/`refresh_token` response.
  /// Used by password / OAuth / magic-link / OTP / MFA verify paths.
  ///
  /// [oauthClientId] names the OAuth client the tokens were issued to: the
  /// `client_id` of an authorization-code exchange at `/oauth/token`. Pass
  /// `null` for tokens from a first-party `/v1/auth/*` endpoint. The API
  /// refreshes a client's session only at `/oauth/token` with that
  /// `client_id`, so a wrong value ends the session at its first refresh.
  ///
  /// [nonce] is the `nonce` the authorization request carried (OpenID Connect
  /// Core §3.1.2.1): the verified ID token is then required and its `nonce`
  /// claim must equal it, otherwise [SdkErrorCode.signInFailed]
  /// (`id_token_missing`, `id_token_nonce_mismatch`) and the refresh and
  /// access tokens are revoked.
  ///
  /// [maxAge] is the `max_age` the authorization request carried (OpenID
  /// Connect Core §3.1.2.1, §3.1.3.7): the verified ID token is then required
  /// and its `auth_time` must be within [maxAge] (`0` means a sign-in made
  /// after the app started the authorization request) plus one minute, counted
  /// from [requestStartedAtSeconds] (that start, from [correctedNowSeconds],
  /// not the code exchange; required with [maxAge]), and not more than one
  /// minute in the future, otherwise [SdkErrorCode.signInFailed]
  /// (`id_token_missing`, `id_token_auth_time_missing`,
  /// `id_token_auth_time_too_old`, `id_token_auth_time_future`) and the
  /// refresh and access tokens are revoked.
  ///
  /// [dpopProofSent] says the request that returned [body] carried a DPoP proof
  /// (RFC 9449). The session is then bound only when the response's
  /// `token_type` is `DPoP`; a `Bearer` answer to a proof is a downgrade
  /// (`DpopSession.isDowngraded`, `onDowngrade`).
  Future<AuthState> completeSignIn(
    Map<String, Object?> body, {
    required String? oauthClientId,
    String? expectedEmail,
    Future<bool> Function(User to)? confirmAccountSwitch,
    String? nonce,
    int? maxAge,
    int? requestStartedAtSeconds,
    bool dpopProofSent = false,
  }) => _completeSignIn(
    body,
    oauthClientId: oauthClientId,
    expectedEmail: expectedEmail,
    confirmAccountSwitch: confirmAccountSwitch,
    nonce: nonce,
    maxAge: maxAge,
    requestStartedAtSeconds: requestStartedAtSeconds,
    dpopProofSent: dpopProofSent,
  );

  Future<AuthState> _completeSignIn(
    Map<String, Object?> body, {
    String? oauthClientId,
    String? expectedEmail,
    Future<bool> Function(User to)? confirmAccountSwitch,
    String? nonce,
    int? maxAge,
    int? requestStartedAtSeconds,
    bool dpopProofSent = false,
  }) async {
    final access = body['access_token'] as String?;
    final refresh = body['refresh_token'] as String?;
    // Bound state comes only from the response's `token_type`. It is recorded
    // on the shared DPoP session only once the sign-in is accepted (below): a
    // refused sign-in leaves an older live session's state alone. Tokens that
    // are refused are ended with the proof they need, from this flag.
    final issuedBound =
        _dpopSession != null && dpopProofSent && body['token_type'] == 'DPoP';
    if (access == null || refresh == null) {
      // Whatever half the server issued is ended, not left valid.
      unawaited(
        _endUnusedTokens(
          clientId: oauthClientId,
          accessToken: access,
          refreshToken: refresh,
          dpopBound: issuedBound,
        ),
      );
      return _failSignIn(
        const SdkError(
          code: SdkErrorCode.signInFailed,
          reason: SdkErrorReason.unknown,
          errorMessage: 'token_missing',
        ),
      );
    }
    // The session this sign-in may replace. It is replaced (the epoch raised)
    // only once the tokens verified: a sign-in that fails leaves the live
    // session, and a refresh of it in flight, alone. A sign-out while this one
    // verifies or writes ends it (checked after every await below); the
    // previous session ending on its own refresh meanwhile does not.
    final explicitEnds = _explicitEnds;
    final attempt = ++_signInAttempts;
    final accessVerdict = await _verifyTokenVerdict(access);
    if (accessVerdict == _TokenVerdict.keysUnavailable) {
      // The signing keys could not be fetched: a network failure, not a
      // refusal of these tokens, so nothing is ended; the sign-in fails.
      return _failSignIn(_signingKeysUnavailable);
    }
    if (accessVerdict != _TokenVerdict.verified) {
      final refusal = _lastTokenRefusal;
      // The tokens are never stored; left alone they would stay valid.
      unawaited(
        _endUnusedTokens(
          clientId: oauthClientId,
          accessToken: access,
          refreshToken: refresh,
          dpopBound: issuedBound,
        ),
      );
      return _failSignIn(
        const SdkError(
          code: SdkErrorCode.signInFailed,
          reason: SdkErrorReason.unknown,
          errorMessage: 'access_token_verify_failed',
        ),
        metadata: refusal == null
            ? null
            : <String, Object?>{'tokenRefusal': refusal},
      );
    }
    if (expectedEmail != null) {
      // A magic link: the session must be the requested account's, and may
      // replace a different signed-in user only when the app confirms.
      final to = _placeholderUserFromToken(access);
      final signedIn = await _signedInUserId();
      SdkErrorReason? refusal;
      if (_normalizeEmail(to.email) != expectedEmail) {
        refusal = SdkErrorReason.otherAccount;
      } else if (signedIn != null &&
          signedIn != to.id &&
          (confirmAccountSwitch == null ||
              await confirmAccountSwitch(to) != true)) {
        refusal = SdkErrorReason.accountSwitchDeclined;
      }
      if (refusal != null) {
        // Never stored; the session the server created is ended.
        unawaited(
          _endUnusedTokens(
            clientId: oauthClientId,
            accessToken: access,
            refreshToken: refresh,
            dpopBound: issuedBound,
          ),
        );
        return _refuse(_magicLinkRefused(refusal));
      }
    }
    // The ID token of a browser sign-in is kept only as the `id_token_hint`
    // of an RP-initiated logout, and only once verified: signed by the
    // issuer, issued to this client, for the user of the access token.
    final rawIdToken = body['id_token'];
    final idToken =
        oauthClientId != null && rawIdToken is String && rawIdToken.isNotEmpty
        ? rawIdToken
        : null;
    final idTokenVerdict = idToken == null
        ? _TokenVerdict.verified
        : await _verifyIdToken(idToken, oauthClientId!, access);
    if (idTokenVerdict == _TokenVerdict.keysUnavailable) {
      return _failSignIn(_signingKeysUnavailable);
    }
    if (idTokenVerdict != _TokenVerdict.verified) {
      // The server issued tokens the SDK will not keep; left alone they would
      // stay valid until they expire.
      return _refuseAfterRevoking(
        const SdkError(
          code: SdkErrorCode.signInFailed,
          reason: SdkErrorReason.unknown,
          errorMessage: 'id_token_verify_failed',
        ),
        access: access,
        refresh: refresh,
        // Refused only when an ID token was read, which needs a client.
        clientId: oauthClientId!,
        attempt: attempt,
        explicitEnds: explicitEnds,
      );
    }
    // With a nonce or max_age requested the ID token is required; its nonce is
    // checked before its auth_time.
    final failure = nonce == null && maxAge == null
        ? null
        : idToken == null
        ? 'id_token_missing'
        : (nonce == null ? null : _nonceFailure(idToken, nonce)) ??
              (maxAge == null
                  ? null
                  : _authTimeFailure(idToken, maxAge, requestStartedAtSeconds));
    if (failure != null) {
      final error = SdkError(
        code: SdkErrorCode.signInFailed,
        reason: SdkErrorReason.unknown,
        errorMessage: failure,
      );
      if (oauthClientId != null) {
        return _refuseAfterRevoking(
          error,
          access: access,
          refresh: refresh,
          clientId: oauthClientId,
          attempt: attempt,
          explicitEnds: explicitEnds,
        );
      }
      unawaited(
        _endUnusedTokens(
          clientId: null,
          accessToken: access,
          refreshToken: refresh,
          dpopBound: issuedBound,
        ),
      );
      return _failSignIn(error);
    }
    // The previous session may be ending locally (its refresh was refused):
    // that clear finishes before anything of this session is written. A clear
    // that failed is its caller's error; this sign-in goes on.
    for (
      var clearing = _localSignOutRunning;
      clearing != null;
      clearing = _localSignOutRunning
    ) {
      try {
        await clearing;
      } catch (_) {
        // Reported by the clear's own caller.
      }
    }
    if (explicitEnds != _explicitEnds) {
      return _signInEndedMeanwhile(
        access,
        refresh,
        oauthClientId,
        dpopBound: issuedBound,
      );
    }
    // Verified: the new session replaces the stored one before the first
    // write, so a refresh of the old one still in flight stores nothing over
    // it (and ends the tokens it got).
    final epoch = ++_sessionEpoch;
    _lastSignInEpoch = epoch;
    await _dpopSession?.observeTokenType(
      body['token_type'] as String?,
      attachedProof: dpopProofSent,
    );
    try {
      // The client marker goes first, so a stored refresh token is never
      // paired with another session's marker; if it cannot be written the
      // refresh token is not stored either.
      await _mustDrop(oauthClientIdKey(tenantId));
      await _mustDrop(idTokenKey(tenantId));
      await _mustDrop(dpopJktKey(tenantId));
      if (oauthClientId != null) {
        await adapter.storageWrite(oauthClientIdKey(tenantId), oauthClientId);
      }
      if (idToken != null) {
        await adapter.storageWrite(idTokenKey(tenantId), idToken);
      }
      // The binding goes before the refresh token: a stored token is never
      // paired with another session's (or no) binding.
      await _storeDpopBinding();
      await _writeRefreshToken(refresh, epoch);
    } catch (e) {
      // Ended meanwhile: handled below, without an error over what came after.
      if (epoch == _sessionEpoch) {
        await _deleteRefreshToken(epoch);
        if (_lastSignInEpoch == epoch) await _drop(dpopJktKey(tenantId));
        return _emitErrorState(
          SdkError(
            code: SdkErrorCode.storageError,
            reason: SdkErrorReason.unknown,
            errorMessage: 'storage_write_failed',
            cause: e,
          ),
        );
      }
    }
    if (epoch != _sessionEpoch) {
      // A sign-out ran during the writes: it read these tokens or the old
      // ones; these go either way.
      await _dropLateRefreshToken(epoch);
      for (final key in <String>[
        oauthClientIdKey(tenantId),
        idTokenKey(tenantId),
        dpopJktKey(tenantId),
      ]) {
        // What a sign-in made since then stored is its own.
        if (_lastSignInEpoch == epoch) await _tryDelete(key);
      }
      return _signInEndedMeanwhile(
        access,
        refresh,
        oauthClientId,
        dpopBound: issuedBound,
      );
    }
    // A new session from sign-in: any restore left pending by a transiently
    // failed cold start is moot, and a Retry-After hold that applied to the
    // previous refresh token does not apply to this one.
    _restorePending = false;
    _refreshHeldUntil = null;
    _refreshHeldError = null;
    _accessToken = access;
    _session = _sessionFromAccessToken(access);
    _user = _placeholderUserFromToken(access);
    await adapter.storageWrite(userKey(tenantId), jsonEncode(_user!.toJson()));
    _setState(AuthStateAuthenticated(_user!, _session!));
    _emit(AuthEventType.signedIn, AuthEventSeverity.info);
    unawaited(_refreshUserSnapshot());
    return _state;
  }

  /// The refusal of a sign-in whose issued refresh and access tokens are
  /// revoked first: returned once both revocations answered, or after [refusedSignInRevokeWait]
  /// (the revocation goes on); a revocation that fails is not reported in its
  /// place, but the refusal's `signInFailed` event says how it went
  /// (metadata `issuedTokens`: `ended`, `notConfirmed` with
  /// `issuedTokensError`, or `pending`). A sign-in that a newer sign-in or a
  /// sign-out overtook meanwhile reports the refusal on `events` and returns
  /// it without replacing the newer state.
  Future<AuthState> _refuseAfterRevoking(
    SdkError error, {
    required String access,
    required String refresh,
    required String clientId,
    required int attempt,
    required int explicitEnds,
  }) async {
    // RFC 7009: the refresh token (ending it ends the session), then the
    // access token, each with its `token_type_hint`. The outcome reported is
    // the refresh token's unless it ended, then the access token's.
    Future<({ServerSessionEnd end, SdkError? error})> revokeBoth() async {
      final refreshEnd = await _revokeClientRefreshToken(refresh, clientId);
      final accessEnd = await _revokeClientRefreshToken(
        access,
        clientId,
        tokenTypeHint: 'access_token',
      );
      return refreshEnd.end == ServerSessionEnd.ended ? accessEnd : refreshEnd;
    }

    Map<String, Object?> metadata;
    try {
      final revoked = await revokeBoth().timeout(refusedSignInRevokeWait);
      metadata = <String, Object?>{
        'issuedTokens': revoked.end.name,
        if (revoked.error != null)
          'issuedTokensError':
              revoked.error!.errorMessage ?? revoked.error!.code.name,
      };
    } on TimeoutException {
      // Still running; the refusal does not wait for it.
      metadata = const <String, Object?>{'issuedTokens': 'pending'};
    }
    if (attempt != _signInAttempts || explicitEnds != _explicitEnds) {
      return _refuse(error, metadata: metadata);
    }
    return _failSignIn(error, metadata: metadata);
  }

  /// A sign-in whose session ended (a sign-out) before it was published: no
  /// session, no error state over the sign-out, and the tokens the server
  /// issued are ended (revoked for a client session, logged out otherwise).
  Future<AuthState> _signInEndedMeanwhile(
    String access,
    String refresh,
    String? oauthClientId, {
    bool dpopBound = false,
  }) async {
    _emit(
      AuthEventType.signInFailed,
      AuthEventSeverity.info,
      errorMessage: 'session_ended_during_sign_in',
    );
    if (oauthClientId != null) {
      unawaited(() async {
        await _revokeClientRefreshToken(refresh, oauthClientId);
        await _revokeClientRefreshToken(
          access,
          oauthClientId,
          tokenTypeHint: 'access_token',
        );
      }());
    } else {
      unawaited(_logoutFirstParty(access, bound: dpopBound));
    }
    return _state;
  }

  /// Writes the thumbprint of the key the session is bound to (cleared when it
  /// is not bound), so a restart restores the binding.
  Future<void> _storeDpopBinding() async {
    final session = _dpopSession;
    final jkt = session?.boundJkt;
    if (session != null && session.isBound && jkt != null) {
      await adapter.storageWrite(dpopJktKey(tenantId), jkt);
    } else {
      await _mustDrop(dpopJktKey(tenantId));
    }
  }

  static const SdkError _dpopProverUnavailable = SdkError(
    code: SdkErrorCode.refreshFailed,
    reason: SdkErrorReason.unknown,
    errorMessage: 'dpop_prover_unavailable',
  );

  /// Checks a stored session's DPoP binding against the key of this run.
  /// `null` when the session is not bound, or its key is back; otherwise the
  /// error that ends it ([SdkErrorReason.dpopKeyLost]), or, when the key store
  /// does not answer now, one that keeps it ([_dpopProverUnavailable]).
  Future<SdkError?> _dpopBindingLoss() async {
    final persisted = await _readStored(dpopJktKey(tenantId));
    if (persisted == null || persisted.isEmpty) return null;
    final session = _dpopSession;
    if (session == null) {
      return const SdkError(
        code: SdkErrorCode.refreshFailed,
        reason: SdkErrorReason.dpopKeyLost,
        errorMessage: 'dpop_not_configured',
      );
    }
    if (session.isBound && session.boundJkt == persisted) return null;
    try {
      if (await session.restoreBound(persisted)) return null;
    } catch (_) {
      // Says nothing about the key: one that is gone comes back as another.
      return _dpopProverUnavailable;
    }
    return const SdkError(
      code: SdkErrorCode.refreshFailed,
      reason: SdkErrorReason.dpopKeyLost,
      errorMessage: 'dpop_key_lost',
    );
  }

  /// Deletes the DPoP key and forgets the binding, once the session it
  /// belonged to is over. A newer session (the epoch moved on) keeps its key.
  /// A key that cannot be deleted is reported on `events`.
  Future<void> _endDpopKey(int epoch) async {
    final session = _dpopSession;
    if (session == null || epoch != _sessionEpoch) return;
    try {
      await session.endSession();
    } catch (e) {
      _emit(
        AuthEventType.signedOut,
        AuthEventSeverity.warning,
        errorMessage: 'dpop_key_delete_failed',
      );
    }
  }

  /// `POST /v1/auth/logout` is `jwtAuth()`-guarded and reads NOTHING from
  /// the body (session/user come from the access token the middleware
  /// verified). A DPoP-bound access token travels as `DPoP` with a fresh
  /// proof per attempt.
  ///
  /// [bound] says the token is DPoP-bound; by default the session's state.
  Future<({ServerSessionEnd end, SdkError? error})> _logoutFirstParty(
    String accessToken, {
    bool? bound,
  }) {
    final url = '$apiBaseUrl/v1/auth/logout';
    return _endServerSessionWithRetry(() async {
      final headers = await _accessTokenHeaders(
        'POST',
        url,
        accessToken,
        bound: bound,
      );
      return _http.postJson(
        Uri.parse(url),
        const <String, Object?>{},
        headers: headers,
      );
    });
  }

  /// `Authorization` (and `DPoP`) headers of a request that presents
  /// [accessToken]: `Bearer` for an unbound session; for a bound one
  /// `DPoP <token>` and a fresh proof for [method] + [url] carrying the token's
  /// `ath` (RFC 9449 §4.2, §7.1). A proof that cannot be built throws: the
  /// request is never sent as Bearer.
  Future<Map<String, String>> _accessTokenHeaders(
    String method,
    String url,
    String accessToken, {
    bool? bound,
  }) async {
    final session = _dpopSession;
    if (session != null && (bound ?? session.isBound)) {
      final proof = await session.resolveAccessTokenProof(
        method,
        url,
        accessToken: accessToken,
      );
      return <String, String>{
        'Authorization': 'DPoP $accessToken',
        'DPoP': proof,
      };
    }
    return <String, String>{'Authorization': 'Bearer $accessToken'};
  }

  /// RFC 7009 revocation of an OAuth client session's refresh token at the
  /// `revocation_endpoint` of the issuer's discovery document: a public client
  /// authenticates by its `client_id` alone, so this ends the server session
  /// even when no access token is held. A document that publishes no
  /// revocation endpoint is reported, never replaced by a guessed URL.
  Future<({ServerSessionEnd end, SdkError? error})> _revokeClientRefreshToken(
    String refreshToken,
    String clientId, {
    String tokenTypeHint = 'refresh_token',
  }) {
    return _endServerSessionWithRetry(() async {
      // Offline or an error status is retried as a transport failure.
      final endpoint = await issuerEndpoint('revocation_endpoint');
      return _http.postForm(endpoint, <String, String>{
        'token': refreshToken,
        'token_type_hint': tokenTypeHint,
        'client_id': clientId,
      });
    });
  }

  /// A refresh failed without ending the session: a transient failure (status
  /// `0` for a transport failure, 5xx/429/408) or a 4xx that is not a
  /// definitive rejection (a rejected publishable key is `invalidConfig`).
  /// The stored refresh token and any DPoP binding are kept. A held session stays authenticated; any other state (a cold start)
  /// settles on the typed error so the app is not left waiting.
  void _failRefreshKeepingSession(
    Completer<Session> completer, {
    required int status,
    String? oauthError,
    String? retryAfterHeader,
  }) {
    final now = DateTime.now();
    final transient =
        classifyRefreshFailure(status, oauthError) ==
        RefreshFailureKind.transient;
    final retryAfter = transient
        ? parseRetryAfter(retryAfterHeader, now)
        : null;
    final configError = !transient && isApiKeyRejection(oauthError);
    final err = SdkError(
      // A rejected publishable key is the app's configuration, not the session;
      // the app reads the server's code (`api_key_over_plan_limit`, …).
      code: transient
          ? SdkErrorCode.networkError
          : configError
          ? SdkErrorCode.invalidConfig
          : SdkErrorCode.refreshFailed,
      reason: transient ? SdkErrorReason.network : SdkErrorReason.unknown,
      errorMessage: status == 0
          ? 'network_failure'
          : configError
          ? oauthError
          : 'http_$status',
      httpStatus: status == 0 ? null : status,
      retryAfter: retryAfter,
    );
    if (retryAfter != null && retryAfter > Duration.zero) {
      _refreshHeldUntil = now.add(refreshHoldFor(retryAfter));
      _refreshHeldError = err;
    }
    _emit(
      AuthEventType.refreshFailed,
      AuthEventSeverity.warning,
      errorMessage: err.errorMessage,
    );
    if (_state is! AuthStateAuthenticated) {
      _setState(AuthStateError(err));
    }
    completer.completeError(err);
  }

  /// Ends the session when the access token expires, after a refresh whose
  /// outcome is unknown: the refresh token is dropped (never presented again),
  /// the access token serves until it expires. With no live access token the
  /// session ends now.
  Future<void> _endAtAccessExpiry(int epoch) async {
    final session = _session;
    final remaining = session == null
        ? Duration.zero
        : session.expiresAt.difference(DateTime.now());
    if (remaining <= Duration.zero) {
      await _localSignOut();
      return;
    }
    await _deleteRefreshToken(epoch);
    if (epoch != _sessionEpoch) return;
    _staleEndTimer?.cancel();
    _staleEndTimer = Timer(remaining, () {
      if (epoch == _sessionEpoch) unawaited(_localSignOut());
    });
  }

  Timer? _staleEndTimer;

  /// Clears the local session; completes with the epoch it cleared, so a
  /// caller ends the DPoP key of that session and never of one signed in
  /// while the storage deletes were awaited.
  Future<int> _localSignOut({bool endDpopKey = true}) {
    final run = _clearLocalSession(endDpopKey: endDpopKey);
    _localSignOutRunning = run;
    return run.whenComplete(() {
      if (identical(_localSignOutRunning, run)) _localSignOutRunning = null;
    });
  }

  /// Set while the stored refresh token was used or its session ended and the
  /// storage neither deleted nor emptied it: it is never sent. A stored new
  /// token clears this.
  bool _refreshSlotUntrusted = false;

  /// The epoch of the session whose refresh token was stored last; `null` once
  /// it was dropped.
  int? _refreshSlotEpoch;

  /// The epoch of the last sign-in that replaced the stored session.
  int? _lastSignInEpoch;

  Future<void> _refreshSlotTail = Future<void>.value();

  /// Runs [body] alone on the stored refresh token, in the order of the calls:
  /// a write or a delete for one session never lands on the token of the next.
  Future<void> _onRefreshSlot(Future<void> Function() body) {
    final run = _refreshSlotTail.then((_) => body());
    _refreshSlotTail = run.then((_) {}, onError: (Object _) {});
    return run;
  }

  /// Stores the refresh token of the session of [epoch]. One that has ended
  /// stores nothing: its caller sees the epoch and ends the token.
  Future<void> _writeRefreshToken(String token, int epoch) =>
      _onRefreshSlot(() async {
        if (epoch != _sessionEpoch) return;
        await adapter.storageWrite(refreshTokenKey(tenantId), token);
        _refreshSlotEpoch = epoch;
        if (epoch == _sessionEpoch) _refreshSlotUntrusted = false;
      });

  /// Drops the stored refresh token on behalf of the session of [epoch], unless
  /// a later session stored its own. Never throws.
  Future<void> _deleteRefreshToken(int epoch) => _onRefreshSlot(() async {
    final stored = _refreshSlotEpoch;
    if (stored != null && stored > epoch) return;
    await _dropRefreshSlot();
  });

  /// Drops the refresh token the session of [epoch] stored, if it is still the
  /// stored one. Never throws.
  Future<void> _dropLateRefreshToken(int epoch) => _onRefreshSlot(() async {
    if (_refreshSlotEpoch == epoch) await _dropRefreshSlot();
  });

  /// Only inside [_onRefreshSlot].
  Future<void> _dropRefreshSlot() async {
    final dropped = await _drop(refreshTokenKey(tenantId));
    _refreshSlotEpoch = null;
    _refreshSlotUntrusted = !dropped;
  }

  /// Whether [key] was deleted. One that was not never stops the rest of a
  /// clear.
  Future<bool> _tryDelete(String key) async {
    try {
      await adapter.storageDelete(key);
      return true;
    } catch (_) {
      return false;
    }
  }

  /// Deletes [key]. A value the storage does not delete is overwritten with an
  /// empty one, which every read takes for no value, also after a restart.
  /// `false` when the value is still there. Never throws.
  Future<bool> _drop(String key) async {
    if (await _tryDelete(key)) return true;
    try {
      if (await _readStored(key) == null) return true;
    } on _StorageUnavailable {
      // Whether there is a value is unknown: overwrite it.
    }
    try {
      await adapter.storageWrite(key, '');
      return true;
    } catch (_) {
      return false;
    }
  }

  /// [_drop] for a value that must not stay beside the session being stored.
  Future<void> _mustDrop(String key) async {
    if (!await _drop(key)) throw StateError('storage_delete_failed');
  }

  /// The stored refresh token when it may be sent; see [_readStored].
  Future<String?> _readRefreshToken() async =>
      _refreshSlotUntrusted ? null : _readStored(refreshTokenKey(tenantId));

  Future<int> _clearLocalSession({required bool endDpopKey}) async {
    final epoch = ++_sessionEpoch;
    _staleEndTimer?.cancel();
    _staleEndTimer = null;
    _restorePending = false;
    _accessToken = null;
    _session = null;
    _user = null;
    await _deleteRefreshToken(epoch);
    await _drop(oauthClientIdKey(tenantId));
    await _drop(idTokenKey(tenantId));
    await _drop(dpopJktKey(tenantId));
    await _drop(userKey(tenantId));
    await _tryDelete(sessionKey(tenantId));
    await _tryDelete(magicLinkPendingKey(tenantId));
    _magicLinkMfaBinding = null;
    // sibling RakomiProvider mounts (other
    // tenants) MUST be unaffected. Storage keys are tenant-scoped, so we
    // only nuke this tenant's data.
    await jwksCache.invalidate();
    _setState(const AuthStateUnauthenticated());
    if (endDpopKey) await _endDpopKey(epoch);
    return epoch;
  }

  AuthStateError _emitErrorState(
    SdkError error, {
    Map<String, Object?>? metadata,
  }) {
    _emit(
      AuthEventType.signInFailed,
      AuthEventSeverity.security,
      errorMessage: error.toString(),
      metadata: metadata,
    );
    final s = AuthStateError(error);
    _setState(s);
    return s;
  }

  /// Internal seam — exposed to extensions (oauth, mfa). NOT part of the
  /// public surface.
  void emitAppState(
    AuthEventType type,
    AuthEventSeverity severity, {
    String? errorMessage,
    Map<String, Object?>? metadata,
  }) {
    _emit(type, severity, errorMessage: errorMessage, metadata: metadata);
  }

  /// Internal seam — exposed to extensions (oauth, mfa). NOT part of the
  /// public surface.
  void setState(AuthState s) => _setState(s);

  /// Internal seam — a failed sign-in (cancelled, refused, an error answer).
  /// A signed-in session stays as it was: the failure is returned to the
  /// caller and reported on `events` (unless the caller [reported] it);
  /// without one the state is the error.
  void failSignIn(AuthStateError state, {bool reported = false}) {
    if (_state is AuthStateAuthenticated) {
      if (!reported) {
        _emit(
          AuthEventType.signInFailed,
          AuthEventSeverity.security,
          errorMessage: state.error.toString(),
        );
      }
      return;
    }
    _setState(state);
  }

  /// [_emitErrorState] for a sign-in refused before its session replaced the
  /// one there: a signed-in session stays (see [failSignIn]).
  AuthStateError _failSignIn(
    SdkError error, {
    Map<String, Object?>? metadata,
  }) => _state is AuthStateAuthenticated
      ? _refuse(error, metadata: metadata)
      : _emitErrorState(error, metadata: metadata);

  /// Internal seam — exposed to the oauth extension. NOT part of the public
  /// surface. Whether the issuer's discovery document announces RFC 9207
  /// `authorization_response_iss_parameter_supported: true`, so an
  /// authorization response without `iss` is refused. `true` when the
  /// document cannot be read: fail closed, a response then needs its `iss`.
  Future<bool> issuerAnnouncesIssParameter() async {
    try {
      final metadata = await _issuerMetadata();
      return metadata['authorization_response_iss_parameter_supported'] == true;
    } catch (_) {
      return true;
    }
  }

  void _setState(AuthState s) {
    _state = s;
    _statesController.add(s);
    notifyListeners();
  }

  void _emit(
    AuthEventType type,
    AuthEventSeverity severity, {
    String? errorMessage,
    Map<String, Object?>? metadata,
  }) {
    _eventsController.add(
      AuthEvent(
        type: type,
        severity: severity,
        errorMessage: errorMessage,
        metadata: metadata,
      ),
    );
  }

  @override
  void dispose() {
    _staleEndTimer?.cancel();
    _staleEndTimer = null;
    _statesController.close();
    _eventsController.close();
    super.dispose();
  }
}

class _StorageUnavailable implements Exception {
  const _StorageUnavailable();
}

class _NoRefreshToken implements Exception {
  const _NoRefreshToken();
  @override
  String toString() => 'No refresh token persisted';
}

/// Normalized outcome of one refresh exchange — either an HTTP status (+ 200
/// body) for the common path, or a [DpopRefreshError] for the bound-path
/// three-class taxonomy. `statusCode == 0` with no [dpopError] is a network
/// failure on the Bearer branch.
/// A 429 from a sign-in code or link request as a typed [SdkError]
/// ([SdkErrorCode.rateLimited]). [SdkError.retryAfter] is the `Retry-After`
/// header, else the problem body's `details.retryAfter` seconds; `null` when
/// the server gave neither (no delay is invented). The problem code
/// `ratelimit/resend_cooldown` (a code was requested for the same address
/// moments ago; the one sent stays valid) gives
/// [SdkErrorReason.resendCooldown]; any other 429 gives
/// [SdkErrorReason.network].
SdkError _rateLimitedError(http.Response response) {
  var retryAfter = parseRetryAfter(
    _headerOf(response, 'retry-after'),
    DateTime.now(),
  );
  String? detail;
  var reason = SdkErrorReason.network;
  try {
    final body = jsonDecode(response.body);
    if (body is Map) {
      final d = body['detail'];
      if (d is String) detail = d;
      if (body['code'] == 'ratelimit/resend_cooldown') {
        reason = SdkErrorReason.resendCooldown;
      }
      final details = body['details'];
      if (retryAfter == null && details is Map) {
        final seconds = details['retryAfter'];
        if (seconds is num && seconds.isFinite && seconds >= 0) {
          retryAfter = Duration(milliseconds: (seconds * 1000).round());
        }
      }
    }
  } on FormatException {
    // A body that is not JSON carries no hint; the header (if any) stands.
  }
  return SdkError(
    code: SdkErrorCode.rateLimited,
    reason: reason,
    errorMessage: detail,
    httpStatus: 429,
    retryAfter: retryAfter,
  );
}

/// The RFC 9457 problem `code` of [response], or `null` when the body is
/// not JSON or names none.
String? _problemCodeOf(http.Response response) {
  try {
    final c = decodeJsonBody(response)['code'];
    return c is String ? c : null;
  } catch (_) {
    return null;
  }
}

/// Case-insensitive header lookup (RFC 9110 §5.1). `dart:io` lower-cases
/// response header names; other clients need not.
String? _headerOf(http.Response response, String lowerName) {
  final direct = response.headers[lowerName];
  if (direct != null) return direct;
  for (final e in response.headers.entries) {
    if (e.key.toLowerCase() == lowerName) return e.value;
  }
  return null;
}

class _RefreshExchange {
  const _RefreshExchange({
    required this.statusCode,
    this.body,
    this.dpopError,
    this.oauthError,
    this.retryAfter,
    this.uncertainAfterStatus,
    this.networkFailure = false,
    this.requestNotSent = false,
    this.unusableAnswerRefreshToken,
  });

  final int statusCode;
  final Map<String, Object?>? body;
  final DpopRefreshError? dpopError;
  final String? oauthError;
  final String? retryAfter;

  /// Set when the refresh outcome is unknown: the first request failed with
  /// this status ([_noResponseStatus] when no response arrived) and the one
  /// immediate retry did not settle it.
  final int? uncertainAfterStatus;

  /// `true` when no response arrived (a transport failure).
  final bool networkFailure;

  /// `true` when [networkFailure] and the request provably never left.
  final bool requestNotSent;

  /// The refresh token of a 2xx answer the SDK cannot use (no access token):
  /// the server rotated to it, so it is ended once the session is cleared.
  final String? unusableAnswerRefreshToken;
}

/// The status a refresh exchange carries when no response arrived.
const int _noResponseStatus = 0;

/// The outcome of a token verification.
enum _TokenVerdict {
  verified,
  refused,

  /// The issuer's discovery document or key set could not be fetched.
  keysUnavailable,
}

/// A sign-in whose tokens could not be verified because the signing keys could
/// not be fetched: nothing the server issued is ended for it.
const _signingKeysUnavailable = SdkError(
  code: SdkErrorCode.networkError,
  reason: SdkErrorReason.network,
  errorMessage: 'signing_keys_unavailable',
);

/// The signing keys could not be fetched (see `_signingKeys`).
class _KeysUnavailable implements Exception {
  const _KeysUnavailable();
}

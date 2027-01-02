// SDK error taxonomy.
//
// Mirrors `@rakomi/react-native`'s `AuthError` shape:
//
// - SdkErrorCode — top-level error category (one-of). Mirrors the React
//   Native SDK's `AuthErrorCode` literal-union 1:1 (parity-asserted in CI).
// - SdkErrorReason — discriminating sub-reason within a code (most useful
//   for OAuth flow errors and biometric gate failures).
//
// Errors NEVER throw across the public API surface — they are emitted via
// `authStateChanges` as an `AuthState.error(SdkError(...))` envelope.
// Programmer errors (assertion violations on construction) DO throw
// synchronously via `ArgumentError`.

/// Top-level SDK error code. 1:1 parity with `@rakomi/react-native`'s
/// `AuthError.code` literal-union.
enum SdkErrorCode {
  refreshFailed,
  oauthCallbackError,
  tenantSuspended,
  csrfMismatch,
  codeExchangeFailed,
  signInFailed,
  invalidConfig,
  networkError,
  providerError,
  biometricError,
  storageError,
  rateLimited,
  invalidCredentials,
  mfaStepUpRequired,
  mfaStepUpUnavailable,
  // A magic link was not used to sign in (mirrors the JS SDKs'
  // `MAGIC_LINK_REFUSED`); the reason says why: [SdkErrorReason.notRequested],
  // [SdkErrorReason.requestExpired], [SdkErrorReason.otherAccount] or
  // [SdkErrorReason.accountSwitchDeclined]. Ask for a new link.
  magicLinkRefused,
  // The environment requires a bot challenge (Cloudflare Turnstile) on this
  // call and refused it (mirrors the JS SDKs' `BOT_CHALLENGE_FAILED`); the
  // reason says why: [SdkErrorReason.challengeMissing],
  // [SdkErrorReason.challengeInvalid] or [SdkErrorReason.challengeUnavailable].
  botChallengeFailed,
  unknown,
}

/// Discriminating sub-reason. Combined with [SdkErrorCode] gives the full
/// error taxonomy. Wire-level enum values match `@rakomi/react-native`'s
/// `oauth_*`/`biometric_*` reasons (parity-asserted in CI).
enum SdkErrorReason {
  // OAuth flow reasons (React Native SDK parity)
  oauthUserCancelled,
  oauthLocked,
  oauthStateMismatch,
  oauthRedirectMismatch,
  oauthMissingParams,
  oauthProviderError,
  // Biometric gate reasons (Flutter-specific; the React Native SDK treats
  // biometric as a runtime gate, not an auth-flow error — the Flutter SDK
  // surfaces these as typed reasons for ergonomic error handling).
  biometricCancelled,
  biometricLockout,
  biometricNotEnrolled,
  biometricUnavailable,
  // Session lifecycle reasons
  sessionExpired,
  sessionRevoked,
  // Session refresh failure reasons (mirrors the React Native SDK's
  // `REFRESH_FAILED.reason`)
  refreshExpired,
  refreshRevoked,
  refreshNetwork,
  // Cert-pinning failure.
  // Surfaced when a configured cert pin does not match the peer certificate
  // SHA-256 fingerprint observed at TLS handshake time.
  certPinMismatch,
  // Sign-in code request reasons (mirrors the React Native SDK's
  // `RATE_LIMITED.reason`). With [SdkErrorCode.rateLimited]: a sign-in code
  // was requested for the same address moments ago (server code
  // `ratelimit/resend_cooldown`). No new code was sent and the one already
  // sent stays valid, so ask the user to enter it; [SdkError.retryAfter] is
  // the time left before a new one can be requested.
  resendCooldown,
  // Magic-link refusal reasons (with [SdkErrorCode.magicLinkRefused]; the
  // JS SDKs' `MAGIC_LINK_REFUSED.reason`): this device did not ask for the
  // link; it asked too long ago; the link is for another address than the
  // one asked for; it would replace a different signed-in account and the app
  // did not confirm.
  notRequested,
  requestExpired,
  otherAccount,
  accountSwitchDeclined,
  // Configuration: a required value is missing or invalid (with
  // [SdkErrorCode.invalidConfig]), e.g. no client id or a negative `maxAge`.
  notConfigured,
  // DPoP: a session that was bound to a key (RFC 9449) is restored without that
  // key (it was deleted, or DPoP is no longer configured), so its refresh token
  // cannot be used. The session is ended; sign in again. With
  // [SdkErrorCode.refreshFailed].
  dpopKeyLost,
  // Storage: the secure storage does not answer now (with
  // [SdkErrorCode.storageError]). It says nothing about the session: nothing was
  // sent or deleted, and the next `getToken()` reads again.
  storageUnavailable,
  // Bot challenge (with [SdkErrorCode.botChallengeFailed]): no token was sent;
  // the token did not verify (expired, used before, solved on another page), so
  // solve a new one; the check could not run now, so try again shortly.
  challengeMissing,
  challengeInvalid,
  challengeUnavailable,
  // Generic
  network,
  unknown,
}

/// Wire-level string for [SdkErrorReason] — used in `SdkError.toString()`,
/// JSON serialization for log forwarding, and the parity test fixture.
extension SdkErrorReasonWire on SdkErrorReason {
  String get wire {
    switch (this) {
      case SdkErrorReason.oauthUserCancelled:
        return 'oauth_user_cancelled';
      case SdkErrorReason.oauthLocked:
        return 'oauth_locked';
      case SdkErrorReason.oauthStateMismatch:
        return 'oauth_state_mismatch';
      case SdkErrorReason.oauthRedirectMismatch:
        return 'oauth_redirect_mismatch';
      case SdkErrorReason.oauthMissingParams:
        return 'oauth_missing_params';
      case SdkErrorReason.oauthProviderError:
        return 'oauth_provider_error';
      case SdkErrorReason.biometricCancelled:
        return 'biometric_cancelled';
      case SdkErrorReason.biometricLockout:
        return 'biometric_lockout';
      case SdkErrorReason.biometricNotEnrolled:
        return 'biometric_not_enrolled';
      case SdkErrorReason.biometricUnavailable:
        return 'biometric_unavailable';
      case SdkErrorReason.sessionExpired:
        return 'session_expired';
      case SdkErrorReason.sessionRevoked:
        return 'session_revoked';
      case SdkErrorReason.refreshExpired:
        return 'refresh_expired';
      case SdkErrorReason.refreshRevoked:
        return 'refresh_revoked';
      case SdkErrorReason.refreshNetwork:
        return 'refresh_network';
      case SdkErrorReason.certPinMismatch:
        return 'cert_pin_mismatch';
      case SdkErrorReason.resendCooldown:
        return 'resend_cooldown';
      case SdkErrorReason.notRequested:
        return 'not_requested';
      case SdkErrorReason.requestExpired:
        return 'request_expired';
      case SdkErrorReason.otherAccount:
        return 'other_account';
      case SdkErrorReason.accountSwitchDeclined:
        return 'account_switch_declined';
      case SdkErrorReason.notConfigured:
        return 'not_configured';
      case SdkErrorReason.dpopKeyLost:
        return 'dpop_key_lost';
      case SdkErrorReason.storageUnavailable:
        return 'storage_unavailable';
      case SdkErrorReason.challengeMissing:
        return 'missing';
      case SdkErrorReason.challengeInvalid:
        return 'invalid';
      case SdkErrorReason.challengeUnavailable:
        return 'unavailable';
      case SdkErrorReason.network:
        return 'network';
      case SdkErrorReason.unknown:
        return 'unknown';
    }
  }
}

/// Wire-level string for [SdkErrorCode] — see [SdkErrorReasonWire] for rationale.
extension SdkErrorCodeWire on SdkErrorCode {
  String get wire {
    switch (this) {
      case SdkErrorCode.refreshFailed:
        return 'REFRESH_FAILED';
      case SdkErrorCode.oauthCallbackError:
        return 'OAUTH_CALLBACK_ERROR';
      case SdkErrorCode.tenantSuspended:
        return 'TENANT_SUSPENDED';
      case SdkErrorCode.csrfMismatch:
        return 'CSRF_MISMATCH';
      case SdkErrorCode.codeExchangeFailed:
        return 'CODE_EXCHANGE_FAILED';
      case SdkErrorCode.signInFailed:
        return 'SIGN_IN_FAILED';
      case SdkErrorCode.invalidConfig:
        return 'INVALID_CONFIG';
      case SdkErrorCode.networkError:
        return 'NETWORK_ERROR';
      case SdkErrorCode.providerError:
        return 'PROVIDER_ERROR';
      case SdkErrorCode.biometricError:
        return 'BIOMETRIC_ERROR';
      case SdkErrorCode.storageError:
        return 'STORAGE_ERROR';
      case SdkErrorCode.rateLimited:
        return 'RATE_LIMITED';
      case SdkErrorCode.invalidCredentials:
        return 'INVALID_CREDENTIALS';
      case SdkErrorCode.mfaStepUpRequired:
        return 'MFA_STEP_UP_REQUIRED';
      case SdkErrorCode.mfaStepUpUnavailable:
        return 'MFA_STEP_UP_UNAVAILABLE';
      case SdkErrorCode.magicLinkRefused:
        return 'MAGIC_LINK_REFUSED';
      case SdkErrorCode.botChallengeFailed:
        return 'BOT_CHALLENGE_FAILED';
      case SdkErrorCode.unknown:
        return 'UNKNOWN';
    }
  }
}

/// Sealed SDK error envelope. Always emitted via `authStateChanges` —
/// never thrown across the public API. (Programmer errors throw via
/// `ArgumentError` synchronously on construction.)
class SdkError {
  const SdkError({
    required this.code,
    required this.reason,
    this.errorMessage,
    this.providerError,
    this.cause,
    this.httpStatus,
    this.retryAfter,
  });

  final SdkErrorCode code;
  final SdkErrorReason reason;
  final String? errorMessage;
  final String? providerError;
  final Object? cause;

  /// HTTP status of the response that caused this error, when the server
  /// answered. Absent for a transport failure or a purely local error.
  final int? httpStatus;

  /// The server's `Retry-After` (RFC 9110 §10.2.3), when it sent one. Set on
  /// a transient refresh failure; the SDK sends no further refresh before it
  /// has elapsed (capped at two minutes). Also set on a [SdkErrorCode.rateLimited]
  /// sign-in code or link request (the header, else the problem body's
  /// `details.retryAfter`).
  final Duration? retryAfter;

  /// JWT-shape redaction regex.
  ///
  /// Matches: any compact-form JWT (`eyJ...eyJ...`-style header.payload pair,
  /// trailing signature included) anywhere in the string, AND the literal
  /// `Bearer <token>` prefix anywhere. NOT anchored — embedded tokens in
  /// wrapped error messages must be redacted — a token that survives redaction
  /// is a token leak.
  static final RegExp _jwtShape = RegExp(
    r'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+',
  );
  // caseInsensitive: RFC 7235 §2.1 makes the auth-scheme case-insensitive, so
  // `bearer <token>` is a real wire form. Matching only `Bearer` let it through
  // redaction untouched. The Swift port already had this flag.
  static final RegExp _bearerShape = RegExp(
    r'Bearer\s+[A-Za-z0-9_\-\.]+',
    caseSensitive: false,
  );

  /// Redact bearer tokens / JWTs from any string before it is logged or
  /// emitted. Takes its input as a parameter so EVERY carried string can be
  /// passed through it — `errorMessage` was redacted while `providerError`,
  /// which arrives on the OAuth callback URL, was not.
  static String _redact(String? value) {
    if (value == null) return '';
    return value
        .replaceAll(_jwtShape, '[redacted]')
        .replaceAll(_bearerShape, '[redacted]');
  }

  /// Redacted form of [errorMessage].
  String get _redactedMessage => _redact(errorMessage);

  @override
  String toString() {
    final parts = <String>[
      'code=${code.wire}',
      'reason=${reason.wire}',
      if (errorMessage != null) 'message=$_redactedMessage',
      if (httpStatus != null) 'status=$httpStatus',
      if (retryAfter != null) 'retryAfter=${retryAfter!.inSeconds}s',
      // Redacted: the value comes from the provider's `error_description`,
      // which arrives on the callback URL and is therefore attacker-influenced.
      if (providerError != null) 'provider=${_redact(providerError)}',
    ];
    return 'SdkError(${parts.join(', ')})';
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'code': code.wire,
    'reason': reason.wire,
    if (errorMessage != null) 'errorMessage': _redactedMessage,
    if (providerError != null) 'providerError': _redact(providerError),
    if (httpStatus != null) 'httpStatus': httpStatus,
    if (retryAfter != null) 'retryAfterMs': retryAfter!.inMilliseconds,
  };
}

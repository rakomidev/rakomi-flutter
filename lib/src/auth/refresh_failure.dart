import 'dart:async' show TimeoutException;

import 'package:http_parser/http_parser.dart' show parseHttpDate;

/// How a failed refresh affects the session.
enum RefreshFailureKind {
  /// Try again later: a 5xx, 429 or 408, or a transport failure (status `0`).
  /// The session and the stored refresh token are kept. (A 2xx the SDK cannot
  /// read is not transient: the server consumed the refresh token, so the
  /// session ends locally and the token is never presented again.)
  transient,

  /// The session is over: a 4xx naming `invalid_grant`, `invalid_token`,
  /// `unauthorized_client` or `invalid_client` (on a refresh: the client was
  /// revoked, deactivated or deleted), or one of the API's own session-ending
  /// codes (`invalid_refresh_token`, `refresh_expired`, `session_expired`,
  /// `session_max_lifetime`, `session_inactive`, `token_reuse_detected`,
  /// `race_condition_detected`, and the 403s `user_blocked`,
  /// `pending_parental_consent` and `account_deletion_pending`). Not
  /// `access_denied` or a bare 401 without an error code (a proxy or gateway
  /// answer): they say nothing about the refresh token.
  definitive,

  /// Any other 4xx — for example `access_denied`, a bare 401, a 403 without a
  /// session-ending code (a proxy in front of the API can produce these), or a
  /// 401 rejecting the publishable key (see [isApiKeyRejection]). Not
  /// a reason to end the session, and not worth retrying at once either.
  rejected,
}

const Set<String> _definitiveOAuthErrors = <String>{
  'invalid_grant',
  'invalid_token',
  'unauthorized_client',
  // On a refresh a revoked, deactivated or deleted client answers
  // `invalid_client`, which ends its sessions like `unauthorized_client`.
  'invalid_client',
  // The API's own codes (`auth/…`, namespace dropped) for a refresh it refused
  // because the session is gone. Named here because a bare 401 no longer ends
  // the session by status alone; `user_blocked` and `pending_parental_consent` arrive as a 403, and the
  // server has revoked the session before answering.
  'invalid_refresh_token',
  'refresh_expired',
  'session_expired',
  'session_max_lifetime',
  'session_inactive',
  'token_reuse_detected',
  'race_condition_detected',
  'user_blocked',
  'pending_parental_consent',
  'account_deletion_pending',
};

/// Upper bound on how long a server-supplied `Retry-After` holds off the next
/// refresh, so a misconfigured server cannot park a session indefinitely.
const Duration maxRefreshRetryAfter = Duration(seconds: 120);

/// `true` for a refresh failure status after which the server may already
/// have rotated the refresh token: any 5xx except 503 and 521–523 (the request
/// never reached a server that could). Such a failure is retried once,
/// immediately; if that retry is neither a success nor a definitive rejection,
/// the outcome is unknown and the session ends locally — the refresh token is
/// never presented later, because after the server's 10-second window a
/// rotated token presented again revokes every session of the user.
bool isRefreshRetryOnceStatus(int status) =>
    status >= 500 &&
    status <= 599 &&
    status != 503 &&
    !(status >= 521 && status <= 523);

/// How long after sending the first refresh its 5xx answer may arrive for the
/// SDK still to retry. The server keeps a lost rotation for 10 seconds; the
/// margin covers the retry's own trip.
const Duration refreshRetryOnceDeadline = Duration(seconds: 8);

/// Starts timing a refresh; the returned function says how long ago that was:
/// the larger of the wall clock's and the monotonic clock's answer. The wall
/// clock can be set back and the monotonic one stops while the device sleeps;
/// either alone could allow a retry the server already treats as reuse.
Duration Function() startRefreshTimer({
  DateTime Function() wallClock = DateTime.now,
  Duration Function()? monotonicClock,
}) {
  final stopwatch = Stopwatch()..start();
  final monotonic = monotonicClock ?? () => stopwatch.elapsed;
  final startedAt = wallClock();
  final startedMonotonic = monotonic();
  return () {
    final wall = wallClock().difference(startedAt);
    final mono = monotonic() - startedMonotonic;
    return wall > mono ? wall : mono;
  };
}

/// `true` for a status that says "try again later": any 5xx, 429, 408.
bool isTransientHttpStatus(int status) =>
    status >= 500 || status == 429 || status == 408;

/// `true` for an error code that rejects the publishable key a first-party
/// refresh carries (`missing_api_key`, `invalid_api_key`, `api_key_disabled`,
/// `api_key_expired`, …), not the refresh token: the app is misconfigured, and
/// the session on the server is untouched, so it is kept.
bool isApiKeyRejection(String? oauthError) =>
    oauthError != null && oauthError.contains('api_key');

/// Classify a refresh failure from its HTTP [status] (`0` for a transport
/// failure) and the error code in the body, if any, as read by
/// [refreshErrorCode].
RefreshFailureKind classifyRefreshFailure(int status, String? oauthError) {
  if (status == 0 || isTransientHttpStatus(status)) {
    return RefreshFailureKind.transient;
  }
  if (status >= 400 && status < 500) {
    if (isApiKeyRejection(oauthError)) return RefreshFailureKind.rejected;
    if (oauthError != null && _definitiveOAuthErrors.contains(oauthError)) {
      return RefreshFailureKind.definitive;
    }
  }
  return RefreshFailureKind.rejected;
}

final RegExp _deltaSeconds = RegExp(r'^\d+$');

/// The longest wait a `Retry-After` header can ask for; a larger value is read
/// as this.
const Duration kMaxRetryAfterHeader = Duration(days: 1);

/// Parse a `Retry-After` header (RFC 9110 §10.2.3): delta-seconds (digits
/// only) or an HTTP-date in any of its three forms (IMF-fixdate, RFC 850,
/// asctime — read as GMT). A date in the past yields [Duration.zero]; a wait
/// above [kMaxRetryAfterHeader] is capped to it. An absent or unparseable value
/// (`-5`, `1.5`, a zone other than GMT) yields `null` — no delay is ever
/// invented.
Duration? parseRetryAfter(String? header, DateTime now) {
  if (header == null) return null;
  final value = header.trim();
  if (value.isEmpty) return null;
  if (_deltaSeconds.hasMatch(value)) {
    // More than six digits is beyond the cap; `int.parse` would overflow.
    if (value.length > 6) return kMaxRetryAfterHeader;
    final wait = Duration(seconds: int.parse(value));
    return wait > kMaxRetryAfterHeader ? kMaxRetryAfterHeader : wait;
  }
  final DateTime at;
  try {
    at = parseHttpDate(value);
  } on FormatException {
    return null;
  }
  final delta = at.difference(now.toUtc());
  if (delta.isNegative) return Duration.zero;
  return delta > kMaxRetryAfterHeader ? kMaxRetryAfterHeader : delta;
}

/// The error code a refresh-endpoint error body names, normalized: the
/// RFC 6749 §5.2 `error` string, else the API's problem+json `code`, else a
/// nested `error.code`. A leading `auth/` namespace is dropped and the result
/// lower-cased; `null` when the body names none.
String? refreshErrorCode(Object? body) {
  if (body is! Map) return null;
  final error = body['error'];
  Object? raw = error is String ? error : body['code'];
  if (raw is! String && error is Map) raw = error['code'];
  if (raw is! String) return null;
  var code = raw.trim().toLowerCase();
  if (code.startsWith('auth/')) code = code.substring('auth/'.length);
  return code.isEmpty ? null : code;
}

/// How long a transient failure's `Retry-After` holds off the next refresh:
/// the server's value, capped at [maxRefreshRetryAfter].
Duration refreshHoldFor(Duration retryAfter) =>
    retryAfter > maxRefreshRetryAfter ? maxRefreshRetryAfter : retryAfter;

/// `true` when a refresh request that failed with [error] counts as never
/// sent: the client took it and did not read it ([notSent], see
/// `sendAbortable`), or the platform's connectivity flag, read BEFORE the send
/// (`adapter.online`), said [offline]. The flag is the one exception to proof from the transport. It
/// can be wrong, but without it every refresh tried with no network would be
/// presumed lost, and the session would end.
///
/// THE ONE RULE for a refresh whose answer may have been lost (the same in every
/// Rakomi client SDK, see the docs page "A refresh whose answer was lost"):
///
/// 1. The request never left: keep the session and the refresh token, mark the
///    session stale, retry later with the SAME token. Not a sign-out.
/// 2. Sent, answer lost (a timeout after send, a reset, an unreadable 5xx or
///    gateway answer): send the SAME token once more, at once, inside the
///    server's 10-second lost-response window. If that is lost too, the token
///    is presumed consumed: it is never presented again, the current access
///    token serves until it expires, then the session ends locally.
/// 3. The server answered with a 503 (and `Retry-After`), 521–523, 429, 408 or
///    any error other than `invalid_grant`: the token was not consumed; keep
///    it and retry later with backoff. `invalid_grant` ends the session.
/// 4. A 2xx whose body cannot be read: the server rotated the token; it is
///    never presented again.
///
/// A timeout, a reset or any other failure is no proof that the request never
/// left, whatever the connectivity flag says afterwards.
bool isRequestNeverSent(
  Object error, {
  required bool notSent,
  bool offline = false,
}) {
  if (error is TimeoutException) return false;
  return notSent || offline;
}

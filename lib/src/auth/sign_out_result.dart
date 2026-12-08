import 'errors.dart';

/// The session on the authorization server, as `RakomiAuth.signOut` left it.
enum ServerSessionEnd {
  /// The server confirmed it: the RFC 7009 revocation of the refresh token,
  /// or the first-party logout, answered with success.
  ended,

  /// The SDK could not confirm the end after its retries (offline, no
  /// published revocation endpoint, a 429 or 5xx that did not clear, or a
  /// refusal); [SignOutResult.serverError] says why. The server session lives
  /// until it expires or is ended elsewhere.
  notConfirmed,

  /// There was nothing to end: no stored session.
  none,
}

/// The login the hosted pages keep in the system browser (a cookie), as
/// `RakomiAuth.signOut` left it.
enum BrowserSessionEnd {
  /// The issuer's `end_session_endpoint` ended it and returned to the app
  /// with the `state` the SDK sent.
  ended,

  /// `endBrowserSession` was `false`.
  notRequested,

  /// Nothing to end: the sign-in browser was ephemeral (it kept no cookie),
  /// or the session did not come from a browser sign-in.
  notNeeded,

  /// The browser may still remember the user, so the next browser sign-in can
  /// complete without a prompt; [SignOutResult.browserReason] says why.
  notEnded,
}

/// What `RakomiAuth.signOut` achieved beyond the local session, which ends
/// in every outcome.
class SignOutResult {
  const SignOutResult({
    required this.serverSession,
    required this.browserSession,
    this.serverError,
    this.browserReason,
  });

  /// The server session.
  final ServerSessionEnd serverSession;

  /// Why the server end is not confirmed; set with
  /// [ServerSessionEnd.notConfirmed] only.
  final SdkError? serverError;

  /// The browser login.
  final BrowserSessionEnd browserSession;

  /// Why the browser login was not ended; set with [BrowserSessionEnd.notEnded]
  /// only: `post_logout_redirect_uri_missing`,
  /// `redirect_uri_https_unsupported_os`, `discovery_unavailable`,
  /// `end_session_endpoint_missing`, `cancelled`, `timed_out` or
  /// `callback_mismatch`.
  final String? browserReason;

  @override
  String toString() =>
      'SignOutResult(server: ${serverSession.name}'
      '${serverError == null ? '' : ' ${serverError!.errorMessage}'}, '
      'browser: ${browserSession.name}'
      '${browserReason == null ? '' : ' $browserReason'})';
}

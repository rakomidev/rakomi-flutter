import 'dart:async';

import '../auth/auth_controller.dart';
import '../auth/auth_event.dart';
import '../auth/auth_state.dart';
import '../auth/errors.dart';
import '../auth/user.dart';
import '../native/adapter.dart';

/// Why [url] cannot be a magic-link landing URL, or `null` when it can.
///
/// The server stores only an absolute `https` URL as the environment's
/// `magic_link_landing_url`, and an app can claim only a dotted DNS host as a
/// Universal Link / App Link. The link the server builds appends `token` (and
/// `tenant_id`) as the query, so the configured URL carries none of its own.
String? magicLinkLandingUrlError(String url) {
  final uri = Uri.tryParse(url);
  if (uri == null || !uri.isAbsolute) return 'MUST be an absolute URL';
  if (uri.scheme != 'https') return 'MUST be https://';
  final host = uri.host;
  if (host.isEmpty ||
      !host.contains('.') ||
      host.startsWith('[') ||
      RegExp(r'^\d+(\.\d+){3}$').hasMatch(host)) {
    return 'MUST name a dotted DNS host an app can claim';
  }
  if (uri.userInfo.isNotEmpty) return 'MUST NOT carry user information';
  if (uri.hasQuery || uri.hasFragment) {
    return 'MUST NOT carry a query or a fragment';
  }
  return null;
}

/// Deep-link handler.
///
/// **Lifecycle**: subscribed in `RakomiProvider.initState` (warm + cold
/// start).
///
/// **Magic links**: with a [magicLinkLandingUrl], a link to that URL (same
/// scheme, host, port and path) carrying a `token` query parameter completes
/// the sign-in through [RakomiAuth.verifyMagicLink]; its result arrives on
/// `authStateChanges`. Only a link this device asked for, for that address,
/// is completed, and never over a session of another account (see
/// [RakomiAuth.verifyMagicLink]); other links change nothing. Neither the
/// token nor the link reaches `events` (only its scheme and host). Links that arrive before [ready] (the cold-start link)
/// wait until the provider has hydrated the stored session, so hydration
/// cannot overwrite the new sign-in. A token is sent once per handler: the
/// cold-start link and the same link delivered again on the stream do not
/// verify twice (the server enforces single use; this only spares the
/// request).
///
/// OAuth callbacks are not routed here: `performSocialSignIn` receives its
/// callback from the system browser call it awaits.
class DeepLinkOAuthHandler {
  DeepLinkOAuthHandler({
    required this.adapter,
    required this.auth,
    this.magicLinkLandingUrl,
    this.confirmAccountSwitch,
  });

  final RakomiNativeAdapter adapter;
  final RakomiAuth auth;

  /// The claimed landing URL of sign-in links; `null` = magic links are not
  /// handled.
  final Uri? magicLinkLandingUrl;

  /// Asked when a link would replace a different signed-in account; without
  /// it the link is refused (`account_switch_declined`).
  final Future<bool> Function(User to)? confirmAccountSwitch;

  StreamSubscription<Uri>? _sub;
  bool _ready = false;
  final List<String> _pending = <String>[];
  final Set<String> _seen = <String>{};

  Future<void> start() async {
    // Cold-start link first.
    final initial = await adapter.getInitialDeepLink();
    if (initial != null) await _onLink(initial);
    // Warm subscription.
    _sub = adapter.deepLinkStream.listen(_onLink);
  }

  /// Called by the provider once hydration finished: verifies the links
  /// that arrived before, then every later one as it arrives.
  Future<void> ready() async {
    if (_ready) return;
    _ready = true;
    final queued = List<String>.of(_pending);
    _pending.clear();
    for (final token in queued) {
      await _verify(token);
    }
  }

  Future<void> _onLink(Uri uri) async {
    auth.emitAppState(
      AuthEventType.deepLinkReceived,
      AuthEventSeverity.security,
      metadata: <String, Object?>{'host': uri.host, 'scheme': uri.scheme},
    );
    final token = _magicLinkToken(uri);
    if (token == null || !_seen.add(token)) return;
    if (_seen.length > 50) _seen.remove(_seen.first);
    if (!_ready) {
      _pending.add(token);
      return;
    }
    await _verify(token);
  }

  /// Verifies [token]; when the link was not used up (see [_linkNotSpent])
  /// the same link can be tried again when it is opened again.
  Future<void> _verify(String token) async {
    final state = await auth.verifyMagicLink(
      token,
      confirmAccountSwitch: confirmAccountSwitch,
    );
    if (state is AuthStateError && _linkNotSpent(state.error)) {
      _seen.remove(token);
    }
  }

  /// The link was not used up: it never reached the server (refused on this
  /// device before any request), or the answer says nothing about it.
  static bool _linkNotSpent(SdkError e) =>
      e.code == SdkErrorCode.networkError ||
      e.code == SdkErrorCode.rateLimited ||
      (e.code == SdkErrorCode.magicLinkRefused &&
          (e.reason == SdkErrorReason.notRequested ||
              e.reason == SdkErrorReason.requestExpired));

  /// The `token` of a link to [magicLinkLandingUrl], else `null`.
  String? _magicLinkToken(Uri uri) {
    final landing = magicLinkLandingUrl;
    if (landing == null) return null;
    if (uri.scheme != landing.scheme ||
        uri.host.toLowerCase() != landing.host.toLowerCase() ||
        uri.port != landing.port ||
        _path(uri) != _path(landing)) {
      return null;
    }
    final token = uri.queryParameters['token'];
    return (token == null || token.isEmpty) ? null : token;
  }

  static String _path(Uri u) => u.path.isEmpty ? '/' : u.path;

  Future<void> dispose() async {
    await _sub?.cancel();
  }
}

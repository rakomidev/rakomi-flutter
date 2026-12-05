// Redirect URI shape check — the rules the authorization server applies when
// a `redirect_uri` or `post_logout_redirect_uri` is registered on an OAuth
// client, applied before the SDK puts an app-supplied value on the wire, so a
// value the server would refuse fails at the call site with the reason:
//
// - `https:` with a host;
// - `http:` only on a loopback literal (`127.0.0.1`, `[::1]`, `localhost`;
//   RFC 8252 §7.3, §8.3);
// - a private-use scheme in reverse-DNS form (RFC 8252 §7.1, e.g.
//   `com.example.app:/callback`) with a host or a path beyond `/`, outside
//   the script and local-resource schemes and outside an operating-system or
//   browser vendor's namespace (`microsoft.windows.camera:`, `com.apple.…`,
//   `ms-…`, `x-apple…`): the app does not control those domains;
// - never a fragment (RFC 6749 §3.1.2) and never a `*`.
//
// Mirrors the JavaScript and Swift SDKs; the test table is the same.

/// Loopback hosts. `Uri.host` reports an IPv6 literal without its brackets,
/// so both spellings are listed.
const Set<String> kLoopbackRedirectHosts = <String>{
  '127.0.0.1',
  '[::1]',
  '::1',
  'localhost',
};

/// Schemes never accepted as a redirect target. Every entry is dotless, so
/// the reverse-DNS rule already refuses them; the set is a second,
/// independent rule.
const Set<String> kPrivateUseSchemeDenylist = <String>{
  'javascript',
  'data',
  'file',
  'blob',
  'about',
  'vbscript',
  'intent',
  'filesystem',
  'chrome',
  'ms-appx',
  'ms-appx-web',
};

/// Reverse-DNS namespaces of operating-system and browser vendors
/// (RFC 8252 §7.1: an app's scheme is under a domain it controls). A scheme
/// equal to one or below it (`<namespace>.…`) is refused.
const List<String> kPlatformSchemeNamespaces = <String>[
  'apple',
  'com.apple',
  'microsoft',
  'com.microsoft',
  'windows',
  'com.windows',
  'google',
  'com.google',
  'android',
  'com.android',
  'chrome',
  'org.chromium',
  'mozilla',
  'org.mozilla',
];

/// Leading-label prefixes naming a vendor handler family (`ms-settings`,
/// `x-apple-reminderkit`): a scheme whose first label starts with one is
/// refused.
const List<String> kPlatformSchemeLabelPrefixes = <String>[
  'ms-',
  'x-apple',
  'android-',
];

/// True iff [scheme] sits in a platform vendor's namespace; compared
/// lower-case (RFC 3986 §3.1).
bool isPlatformReservedScheme(String scheme) {
  final lower = scheme.toLowerCase();
  if (kPlatformSchemeNamespaces.any(
    (ns) => lower == ns || lower.startsWith('$ns.'),
  )) {
    return true;
  }
  final firstLabel = lower.split('.').first;
  return kPlatformSchemeLabelPrefixes.any(firstLabel.startsWith);
}

// RFC 3986 §3.1 scheme grammar, lower-case. Linear: no nesting.
final RegExp _schemePattern = RegExp(r'^[a-z][a-z0-9+.-]*$');

/// Why [uri] is refused as a redirect URI, or `null` when its shape is
/// registrable. Whether a client registered this exact URI is decided by the
/// server.
String? redirectUriShapeError(String uri) {
  final parsed = Uri.tryParse(uri);
  if (parsed == null || parsed.scheme.isEmpty) return 'Invalid URL format';
  if (parsed.hasFragment && parsed.fragment.isNotEmpty) {
    return 'Fragments (#) are not allowed in redirect URIs';
  }
  if (uri.contains('*')) return 'Wildcards are not allowed in redirect URIs';
  final scheme = parsed.scheme.toLowerCase();
  final host = parsed.host.toLowerCase();
  if (scheme == 'http' && kLoopbackRedirectHosts.contains(host)) return null;
  if (scheme != 'https' && scheme != 'http') {
    return _privateUseSchemeError(scheme, host, parsed.path);
  }
  if (scheme != 'https') {
    return 'Redirect URIs must use HTTPS (except localhost for development)';
  }
  if (host.isEmpty) return 'Invalid URL format';
  return null;
}

String? _privateUseSchemeError(String scheme, String host, String path) {
  if (!_schemePattern.hasMatch(scheme)) {
    return 'Redirect URI scheme is not a valid URI scheme';
  }
  if (!scheme.contains('.')) {
    return 'A private-use redirect URI scheme must be a reverse-DNS name '
        '(RFC 8252 §7.1), e.g. "com.example.app" — a bare scheme like "myapp" '
        'is not namespaced and can be squatted by another app on the same '
        'device';
  }
  if (kPrivateUseSchemeDenylist.contains(scheme)) {
    return 'This scheme is not allowed as a redirect URI';
  }
  if (isPlatformReservedScheme(scheme)) {
    return 'This scheme belongs to an operating-system or browser vendor; a '
        'private-use redirect URI scheme must be a reverse-DNS name under a '
        'domain the app controls (RFC 8252 §7.1)';
  }
  if (host.isEmpty && (path.isEmpty || path == '/')) {
    return 'Redirect URI must carry a host or a path beyond "/"';
  }
  return null;
}

/// True iff [callback] has the scheme, host, port and path of [redirect]
/// (scheme and host compared lower-case) and carries no user information.
/// The query and fragment are the response and are not compared. The system
/// browser matches a private-use callback on its scheme alone, so a redirect
/// to another host or path of the same scheme is not this flow's answer.
bool redirectMatches(Uri callback, Uri redirect) {
  if (callback.userInfo.isNotEmpty) return false;
  return callback.scheme.toLowerCase() == redirect.scheme.toLowerCase() &&
      callback.host.toLowerCase() == redirect.host.toLowerCase() &&
      callback.hasPort == redirect.hasPort &&
      (!callback.hasPort || callback.port == redirect.port) &&
      callback.path == redirect.path;
}

/// [redirectMatches] for the callback URL as the browser returned it: an
/// authority carrying `@` (even an empty user information, which `Uri`
/// drops) or a backslash is never this flow's answer, and an unparseable
/// URL is not either. The React Native SDK reads the callback the same way.
bool callbackMatches(String callback, Uri redirect) {
  final colon = callback.indexOf(':');
  if (colon > 0 && callback.startsWith('//', colon + 1)) {
    final rest = callback.substring(colon + 3);
    var end = rest.length;
    for (final c in const ['/', '?', '#']) {
      final i = rest.indexOf(c);
      if (i >= 0 && i < end) end = i;
    }
    final authority = rest.substring(0, end);
    if (authority.contains('@') || authority.contains(r'\')) return false;
  }
  final parsed = Uri.tryParse(callback);
  return parsed != null && redirectMatches(parsed, redirect);
}

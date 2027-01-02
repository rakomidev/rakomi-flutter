/// OpenID Connect authentication parameters for one browser sign-in
/// (OIDC Core 1.0 §3.1.2.1): `acr_values`, `prompt` and `max_age`.
///
/// For example a second factor (`acrValues: ['aal2']`) or a fresh sign-in
/// (`prompt: 'login'`, `maxAge: 0`). Unset and empty values are not sent.
///
/// Requesting `aal2` does not enrol a second factor for a user who has none:
/// check the `acr` the tokens carry. The request passes through the browser,
/// where it can be changed: the server that relies on `acr` or `auth_time`
/// checks them on the token it verifies.
class AuthenticationRequest {
  /// Creates the parameters; every one is optional.
  const AuthenticationRequest({
    this.acrValues,
    this.prompt,
    this.maxAge,
    this.resource,
  });

  /// Authentication Context Class References to request (`acr_values`), most
  /// preferred first. Sent space-separated. The values the issuer accepts are
  /// in its discovery document's `acr_values_supported`.
  final List<String>? acrValues;

  /// `prompt`, for example `'login'` to make the user authenticate again;
  /// several values are space-separated. `none` combined with another value
  /// (OIDC Core §3.1.2.1) fails the sign-in with `invalidConfig` /
  /// `notConfigured` (`prompt_invalid`) before a browser opens.
  final String? prompt;

  /// `max_age` in seconds since the user last authenticated. Rakomi treats
  /// `0` like `prompt: 'login'`: the user must sign in during this request; a recent session no longer counts. A negative value or one above
  /// [maxAgeLimit] fails the sign-in with `invalidConfig` / `notConfigured`
  /// (`max_age_invalid`) before a browser opens. The browser sign-in always
  /// asks for the `openid` scope, which brings the ID token. The code exchange
  /// then requires the ID token's `auth_time` within `maxAge` (`0` means a sign-in made after the app started the authorization request; the age is counted from that start, not from the code exchange) plus one minute, and not more than one minute in the future, else
  /// `signInFailed` (`id_token_missing`, `id_token_auth_time_missing`,
  /// `id_token_auth_time_too_old`, `id_token_auth_time_future`).
  final int? maxAge;

  /// RFC 8707 resource indicator: the API the access token is for, an absolute
  /// `https` URI without a fragment, query or user information. The token's
  /// `aud` is the exact string sent, so the sign-in sends the canonical form
  /// ([canonicalResource]) on the authorization request and repeats it in the
  /// code exchange; set the provider's `audience` to that canonical form. A
  /// value [canonicalResource] refuses fails the sign-in with `invalidConfig` /
  /// `notConfigured` (`resource_invalid`) before a browser opens.
  final String? resource;

  /// The longest resource string (and canonical form) the authorization
  /// server accepts.
  static const int maxResourceLength = 2048;

  static final RegExp _resourcePattern = RegExp(
    r"^https://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?((?:/[A-Za-z0-9\-._~!$&'()*+,;=:@%]*)*)$",
    caseSensitive: false,
  );
  static final RegExp _percentTriplet = RegExp(r'%([0-9A-Fa-f]{2})');
  static final RegExp _brokenPercent = RegExp(r'%(?![0-9A-Fa-f]{2})');
  static final RegExp _unreserved = RegExp(r'^[A-Za-z0-9\-._~]$');
  static final RegExp _numericLabel = RegExp(r'^(?:[0-9]+|0[xX][0-9A-Fa-f]*)$');

  static final RegExp _letterMarkNumber = RegExp(
    r'^[\p{L}\p{M}\p{N}]$',
    unicode: true,
  );
  static final RegExp _upperCaseLetter = RegExp(r'^\p{Lu}$', unicode: true);
  static const int _punyMax = 0x7fffffff;

  static int _punyAdapt(int delta, int count, bool first) {
    var d = first ? delta ~/ 700 : delta >> 1;
    d += d ~/ count;
    var k = 0;
    while (d > 455) {
      d ~/= 35;
      k += 36;
    }
    return k + (36 * d) ~/ (d + 38);
  }

  /// RFC 3492 decoding of a label without its `xn--` prefix; null when it is
  /// not valid Punycode.
  static List<int>? _decodePunycode(String input) {
    final out = <int>[];
    final delimiter = input.lastIndexOf('-');
    final basic = delimiter < 0 ? 0 : delimiter;
    for (var j = 0; j < basic; j++) {
      final code = input.codeUnitAt(j);
      if (code >= 0x80) return null;
      out.add(code);
    }
    var n = 128;
    var i = 0;
    var bias = 72;
    var index = basic > 0 ? basic + 1 : 0;
    while (index < input.length) {
      final oldI = i;
      var w = 1;
      for (var k = 36; ; k += 36) {
        if (index >= input.length) return null;
        final code = input.codeUnitAt(index++);
        final digit = code >= 97 && code <= 122
            ? code - 97
            : code >= 48 && code <= 57
            ? code - 22
            : -1;
        if (digit < 0 || digit > (_punyMax - i) ~/ w) return null;
        i += digit * w;
        final t = k <= bias
            ? 1
            : k >= bias + 26
            ? 26
            : k - bias;
        if (digit < t) break;
        if (w > _punyMax ~/ (36 - t)) return null;
        w *= 36 - t;
      }
      final length = out.length + 1;
      bias = _punyAdapt(i - oldI, length, oldI == 0);
      if (i ~/ length > _punyMax - n) return null;
      n += i ~/ length;
      i %= length;
      if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return null;
      out.insert(i++, n);
    }
    return out;
  }

  /// Whether an `xn--` host label is valid Punycode of a label with at least
  /// one non-ASCII character made of letters, marks and numbers (no
  /// upper-case letter). The server refuses an invalid A-label and this SDK
  /// does not carry the full IDNA tables.
  static bool _isSupportedALabel(String label) {
    if (!label.startsWith('xn--')) return true;
    final decoded = _decodePunycode(label.substring(4));
    if (decoded == null || !decoded.any((code) => code >= 0x80)) return false;
    return decoded.every((code) {
      final char = String.fromCharCode(code);
      final allowed =
          code == 0x2d ||
          (code < 0x80 && RegExp(r'^[a-z0-9]$').hasMatch(char)) ||
          (code >= 0x80 && _letterMarkNumber.hasMatch(char));
      return allowed && !_upperCaseLetter.hasMatch(char);
    });
  }

  /// The canonical form of [resource], which is what the sign-in sends: the
  /// token's `aud` is the exact string a client sends (RFC 8707 section 2), so
  /// a client that sends the canonical form knows the `aud` to expect.
  ///
  /// The form: lower-case scheme and host (a trailing root dot dropped), the
  /// port only when it is not 443, percent-encoded unreserved characters
  /// decoded and the hex of the others upper-cased, dot-segments removed,
  /// trailing slashes dropped, an empty path as `/`. It equals the form the
  /// authorization server computes for the same input.
  ///
  /// `null` for a value the server refuses: anything but an absolute `https`
  /// URI with a host and no fragment, query or user information, a character
  /// at or below 0x20 or at or above 0x7f, or more than [maxResourceLength]
  /// bytes. Also `null` for what is not supported yet: an IDN host (send its
  /// `xn--` form, which must be valid Punycode), an IP address or number as host, an empty host label, a
  /// port of 0, a backslash, and a path character outside RFC 3986 `pchar` or
  /// a malformed percent-encoding.
  static String? canonicalResource(String resource) {
    if (resource.isEmpty || resource.length > maxResourceLength) return null;
    for (final unit in resource.codeUnits) {
      if (unit <= 0x20 || unit >= 0x7f) return null;
    }
    final match = _resourcePattern.firstMatch(resource);
    if (match == null) return null;
    final rawHost = match.group(1)!;
    final rawPort = match.group(2);
    final rawPath = match.group(3) ?? '';
    if (_brokenPercent.hasMatch(rawPath)) return null;

    var host = rawHost.toLowerCase();
    if (host.endsWith('.')) host = host.substring(0, host.length - 1);
    if (host.isEmpty) return null;
    final labels = host.split('.');
    if (labels.any((label) => label.isEmpty)) return null;
    if (_numericLabel.hasMatch(labels.last)) return null;
    if (!labels.every(_isSupportedALabel)) return null;

    var port = '';
    if (rawPort != null) {
      final value = int.parse(rawPort);
      if (value < 1 || value > 65535) return null;
      if (value != 443) port = ':$value';
    }

    final decoded = rawPath.replaceAllMapped(_percentTriplet, (m) {
      final hex = m.group(1)!;
      final char = String.fromCharCode(int.parse(hex, radix: 16));
      return _unreserved.hasMatch(char) ? char : '%${hex.toUpperCase()}';
    });
    var path = _removeDotSegments(decoded);
    while (path.length > 1 && path.endsWith('/')) {
      path = path.substring(0, path.length - 1);
    }
    final canonical = 'https://$host$port$path';
    return canonical.length > maxResourceLength ? null : canonical;
  }

  static String _removeDotSegments(String path) {
    final input = path.split('/');
    final output = <String>[];
    for (var i = 0; i < input.length; i++) {
      final segment = input[i];
      final last = i == input.length - 1;
      if (segment == '.') {
        if (last) output.add('');
        continue;
      }
      if (segment == '..') {
        if (output.length > 1) output.removeLast();
        if (last) output.add('');
        continue;
      }
      output.add(segment);
    }
    final joined = output.join('/');
    return joined.startsWith('/') ? joined : '/$joined';
  }

  /// The largest [maxAge] accepted: 2^53 - 1, the largest integer every Rakomi
  /// SDK represents exactly.
  static const int maxAgeLimit = 9007199254740991;

  List<String> get _promptValues =>
      (prompt ?? '').split(RegExp(r'\s+')).where((v) => v.isNotEmpty).toList();

  /// Why the request cannot be sent: `max_age_invalid` ([maxAge] negative or
  /// above [maxAgeLimit]), `prompt_invalid` (`none` with another value) or
  /// `resource_invalid` ([resource] is not an `https` URI as described there);
  /// `null` when it can.
  String? get invalidReason {
    final age = maxAge;
    if (age != null && (age < 0 || age > maxAgeLimit)) return 'max_age_invalid';
    final p = _promptValues;
    if (p.contains('none') && p.length > 1) return 'prompt_invalid';
    final r = resource;
    if (r != null && canonicalResource(r) == null) return 'resource_invalid';
    return null;
  }

  /// The wire parameters, or `null` when the request cannot be sent
  /// ([invalidReason]).
  Map<String, String>? toParameters() {
    if (invalidReason != null) return null;
    final age = maxAge;
    final out = <String, String>{};
    final acr = (acrValues ?? const <String>[])
        .expand((v) => v.split(RegExp(r'\s+')))
        .where((v) => v.isNotEmpty)
        .toList();
    if (acr.isNotEmpty) out['acr_values'] = acr.join(' ');
    final p = _promptValues;
    if (p.isNotEmpty) out['prompt'] = p.join(' ');
    if (age != null) out['max_age'] = age.toString();
    final r = resource;
    if (r != null) out['resource'] = canonicalResource(r)!;
    return out;
  }
}

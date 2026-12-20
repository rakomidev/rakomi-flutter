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
  const AuthenticationRequest({this.acrValues, this.prompt, this.maxAge});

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
  /// `0` like `prompt: 'login'`: a sign-in from the last 5 minutes is
  /// accepted, an older one is asked again. A negative value or one above
  /// [maxAgeLimit] fails the sign-in with `invalidConfig` / `notConfigured`
  /// (`max_age_invalid`) before a browser opens. The browser sign-in always
  /// asks for the `openid` scope, which brings the ID token. The code exchange
  /// then requires the ID token's `auth_time` within `maxAge` (5 minutes for
  /// `0`) plus one minute, and not more than one minute in the future, else
  /// `signInFailed` (`id_token_missing`, `id_token_auth_time_missing`,
  /// `id_token_auth_time_too_old`, `id_token_auth_time_future`).
  final int? maxAge;

  /// The largest [maxAge] accepted: 2^53 - 1, the largest integer every Rakomi
  /// SDK represents exactly.
  static const int maxAgeLimit = 9007199254740991;

  List<String> get _promptValues =>
      (prompt ?? '').split(RegExp(r'\s+')).where((v) => v.isNotEmpty).toList();

  /// Why the request cannot be sent: `max_age_invalid` ([maxAge] negative or
  /// above [maxAgeLimit]) or `prompt_invalid` (`none` with another value);
  /// `null` when it can.
  String? get invalidReason {
    final age = maxAge;
    if (age != null && (age < 0 || age > maxAgeLimit)) return 'max_age_invalid';
    final p = _promptValues;
    if (p.contains('none') && p.length > 1) return 'prompt_invalid';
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
    if (age != null) out['max_age'] = '$age';
    return out;
  }
}

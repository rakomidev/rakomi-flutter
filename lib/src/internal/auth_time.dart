/// The ID token's `auth_time` against the `max_age` an authorization request
/// carried (OpenID Connect Core §3.1.2.1 and §3.1.3.7). Pure: the caller
/// passes the current time.
library;

/// How recent a sign-in Rakomi accepts for `max_age=0` (and `prompt=login`),
/// in seconds: the ID token's `auth_time` is checked against this window for
/// `maxAge: 0`.
const int kMaxAgeZeroWindowSeconds = 300;

/// Clock tolerance on the ID token's `auth_time`, in seconds, both ways (older
/// than `max_age` allows, and in the future). Every Rakomi SDK uses the same
/// value.
const int kAuthTimeClockToleranceSeconds = 60;

/// Why [authTime] fails a request that carried [maxAge] at [nowSeconds]:
/// `id_token_auth_time_missing` (not a finite number),
/// `id_token_auth_time_too_old` (older than [maxAge], or the 5-minute window
/// for `0`, plus the tolerance) or `id_token_auth_time_future` (later than now
/// plus the tolerance). `null` when it satisfies the request.
String? authTimeMaxAgeFailure(Object? authTime, int maxAge, int nowSeconds) {
  if (authTime is! num || !authTime.isFinite) {
    return 'id_token_auth_time_missing';
  }
  final bound = maxAge == 0 ? kMaxAgeZeroWindowSeconds : maxAge;
  // Compared against bounds computed from now: no conversion or subtraction
  // of an extreme auth_time that could overflow.
  if (authTime > nowSeconds + kAuthTimeClockToleranceSeconds) {
    return 'id_token_auth_time_future';
  }
  return authTime < nowSeconds - bound - kAuthTimeClockToleranceSeconds
      ? 'id_token_auth_time_too_old'
      : null;
}

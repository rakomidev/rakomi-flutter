/// The ID token's `auth_time` against the `max_age` an authorization request
/// carried (OpenID Connect Core §3.1.2.1 and §3.1.3.7). Pure: the caller
/// passes the current time.
library;

/// Clock tolerance on the ID token's `auth_time`, in seconds, both ways (older
/// than `max_age` allows, and in the future). Every Rakomi SDK uses the same
/// value.
const int kAuthTimeClockToleranceSeconds = 60;

/// Why [authTime] fails a request that carried [maxAge] and started at
/// [requestStartedAtSeconds] (checked at [nowSeconds]):
/// `id_token_auth_time_missing` (not a finite number),
/// `id_token_auth_time_too_old` (older than [maxAge] before the request
/// started, plus the tolerance; [maxAge] is read literally, so `0` means a
/// sign-in made after the request started) or `id_token_auth_time_future`
/// (later than now plus the tolerance). `null` when it satisfies the request.
///
/// The age is counted from the start of the authorization request, not from the
/// code exchange: a user who takes minutes on the sign-in or consent page
/// still passes.
String? authTimeMaxAgeFailure(
  Object? authTime,
  int maxAge,
  int requestStartedAtSeconds,
  int nowSeconds,
) {
  if (authTime is! num || !authTime.isFinite) {
    return 'id_token_auth_time_missing';
  }
  // Compared against bounds computed from the request start and now: no conversion or subtraction
  // of an extreme auth_time that could overflow.
  if (authTime > nowSeconds + kAuthTimeClockToleranceSeconds) {
    return 'id_token_auth_time_future';
  }
  return authTime <
          requestStartedAtSeconds - maxAge - kAuthTimeClockToleranceSeconds
      ? 'id_token_auth_time_too_old'
      : null;
}

// The ID token's `auth_time` against `max_age` (OpenID Connect Core §3.1.2.1,
// §3.1.3.7) at the exact edges of the 60 s tolerance, on a fixed clock.

import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/internal/auth_time.dart';

void main() {
  const now = 1800000000;

  test('the tolerance is 60 s and the maxAge 0 window 5 minutes', () {
    expect(kAuthTimeClockToleranceSeconds, 60);
    expect(kMaxAgeZeroWindowSeconds, 300);
  });

  test('maxAge + 60 s old is accepted, + 61 s is refused', () {
    expect(authTimeMaxAgeFailure(now - 60 - 60, 60, now), isNull);
    expect(
      authTimeMaxAgeFailure(now - 60 - 61, 60, now),
      'id_token_auth_time_too_old',
    );
  });

  test('60 s in the future is accepted, 61 s is refused', () {
    expect(authTimeMaxAgeFailure(now + 60, 60, now), isNull);
    expect(
      authTimeMaxAgeFailure(now + 61, 60, now),
      'id_token_auth_time_future',
    );
  });

  test('maxAge 0: 300 + 60 s old is accepted, 300 + 61 s is refused', () {
    expect(authTimeMaxAgeFailure(now - 300 - 60, 0, now), isNull);
    expect(
      authTimeMaxAgeFailure(now - 300 - 61, 0, now),
      'id_token_auth_time_too_old',
    );
  });

  test('a fractional auth_time is read as a JSON number', () {
    expect(authTimeMaxAgeFailure(now - 120.0, 60, now), isNull);
    expect(
      authTimeMaxAgeFailure(now - 120.5, 60, now),
      'id_token_auth_time_too_old',
    );
  });

  test('a missing or non-numeric auth_time is refused', () {
    for (final value in <Object?>[
      null,
      '1800000000',
      double.nan,
      double.infinity,
    ]) {
      expect(
        authTimeMaxAgeFailure(value, 60, now),
        'id_token_auth_time_missing',
      );
    }
  });
}

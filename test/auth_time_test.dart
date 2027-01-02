// The ID token's `auth_time` against `max_age` (OpenID Connect Core §3.1.2.1,
// §3.1.3.7) at the exact edges of the 60 s tolerance, on a fixed clock.

import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/internal/auth_time.dart';

void main() {
  const now = 1800000000;

  test('the tolerance is 60 s', () {
    expect(kAuthTimeClockToleranceSeconds, 60);
  });

  test('maxAge + 60 s old is accepted, + 61 s is refused', () {
    expect(authTimeMaxAgeFailure(now - 60 - 60, 60, now, now), isNull);
    expect(
      authTimeMaxAgeFailure(now - 60 - 61, 60, now, now),
      'id_token_auth_time_too_old',
    );
  });

  test('60 s in the future is accepted, 61 s is refused', () {
    expect(authTimeMaxAgeFailure(now + 60, 60, now, now), isNull);
    expect(
      authTimeMaxAgeFailure(now + 61, 60, now, now),
      'id_token_auth_time_future',
    );
  });

  test(
    'maxAge 0: a sign-in of this request passes, an older one is refused',
    () {
      expect(authTimeMaxAgeFailure(now - 30, 0, now, now), isNull);
      expect(authTimeMaxAgeFailure(now - 60, 0, now, now), isNull);
      expect(
        authTimeMaxAgeFailure(now - 61, 0, now, now),
        'id_token_auth_time_too_old',
      );
      expect(
        authTimeMaxAgeFailure(now - 120, 0, now, now),
        'id_token_auth_time_too_old',
      );
    },
  );

  test(
    'the age is counted from the start of the request, not the exchange',
    () {
      // Request started at `now`, exchanged 300 s later, maxAge 0.
      const exchange = now + 300;
      expect(authTimeMaxAgeFailure(now + 5, 0, now, exchange), isNull);
      expect(authTimeMaxAgeFailure(now - 60, 0, now, exchange), isNull);
      expect(
        authTimeMaxAgeFailure(now - 61, 0, now, exchange),
        'id_token_auth_time_too_old',
      );
      expect(
        authTimeMaxAgeFailure(exchange + 61, 0, now, exchange),
        'id_token_auth_time_future',
      );
      // Every maxAge, not only 0.
      expect(authTimeMaxAgeFailure(now - 120, 60, now, exchange), isNull);
      expect(
        authTimeMaxAgeFailure(now - 121, 60, now, exchange),
        'id_token_auth_time_too_old',
      );
    },
  );

  test('a fractional auth_time is read as a JSON number', () {
    expect(authTimeMaxAgeFailure(now - 120.0, 60, now, now), isNull);
    expect(
      authTimeMaxAgeFailure(now - 120.5, 60, now, now),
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
        authTimeMaxAgeFailure(value, 60, now, now),
        'id_token_auth_time_missing',
      );
    }
  });
}

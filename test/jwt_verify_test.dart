import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;
import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/internal/jwt_verify.dart';
import 'helpers/test_rsa_key.dart';

/// [value] with an unused bit of its last character set: the same bytes.
String withUnusedBit(String value) {
  const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  final last = alphabet.indexOf(value[value.length - 1]);
  return value.substring(0, value.length - 1) + alphabet[last + 1];
}

/// Signs with the seeded RSA test key of `helpers/test_rsa_key.dart`.
void main() {
  late djw.RSAPrivateKey privateKey;
  late VerificationKey publicKey;
  late JwtVerifier verifier;

  setUpAll(() {
    privateKey = testRsaPrivateKey();
    final jwksJson = testJwksBody();
    final jwks = jsonDecode(jwksJson) as Map<String, Object?>;
    final firstKey = (jwks['keys'] as List).first as Map<String, Object?>;
    publicKey = verificationKeyFromJwk(firstKey)!;
    verifier = const JwtVerifier(
      expectedIssuer: 'https://api.rakomi.test',
      expectedAudience: 'pk_test_demo',
    );
  });

  String sign(
    Map<String, Object?> claims, {
    String alg = 'RS256',
    String kid = 'k1',
    String? typ = 'at+jwt',
    Map<String, Object?> extraHeader = const <String, Object?>{},
  }) {
    final jwt = djw.JWT(
      claims,
      header: <String, Object?>{
        'alg': alg,
        'typ': ?typ,
        'kid': kid,
        ...extraHeader,
      },
    );
    return jwt.sign(privateKey, algorithm: djw.JWTAlgorithm.RS256);
  }

  // RFC 7515 §4.1.11: a header with `crit` names extensions the verifier must
  // understand. This SDK understands none.
  group('crit (RFC 7515 §4.1.11) — refused whatever its value', () {
    for (final crit in <Object?>[
      <String>['exp'],
      <String>['b64'],
      <String>[],
      null,
      'exp',
    ]) {
      test('should-FAIL: crit $crit is refused (critRejected)', () {
        final now = DateTime.now().toUtc();
        final r = verifier.verify(
          token: sign(
            <String, Object?>{
              'iss': 'https://api.rakomi.test',
              'aud': 'pk_test_demo',
              'sub': 'usr_001',
              'iat': now.millisecondsSinceEpoch ~/ 1000,
              'exp':
                  now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/
                  1000,
            },
            extraHeader: <String, Object?>{'crit': crit},
          ),
          jwks: <String, VerificationKey>{'k1': publicKey},
          now: now,
        );
        expect(r, isA<JwtVerifyError>());
        expect((r as JwtVerifyError).reason, JwtVerifyErrorReason.critRejected);
      });
    }
  });

  group('typ (RFC 9068 §4) — only an access token verifies', () {
    Map<String, Object?> claims(DateTime now) => <String, Object?>{
      'iss': 'https://api.rakomi.test',
      'aud': 'pk_test_demo',
      'sub': 'usr_001',
      'iat': now.millisecondsSinceEpoch ~/ 1000,
      'exp':
          now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
    };

    for (final typ in <String>[
      'at+jwt',
      'application/at+jwt',
      'AT+JWT',
      'Application/At+Jwt',
    ]) {
      test('should-PASS: typ $typ', () {
        final now = DateTime.now().toUtc();
        final r = verifier.verify(
          token: sign(claims(now), typ: typ),
          jwks: <String, VerificationKey>{'k1': publicKey},
          now: now,
        );
        expect(r, isA<JwtVerifyOk>());
      });
    }

    for (final typ in <String?>[
      'JWT',
      'logout+jwt',
      'secevent+jwt',
      'at+jwt+extra',
      null,
    ]) {
      test(
        'should-FAIL: the same token typed $typ is refused (typRejected)',
        () {
          final now = DateTime.now().toUtc();
          final r = verifier.verify(
            token: sign(claims(now), typ: typ),
            jwks: <String, VerificationKey>{'k1': publicKey},
            now: now,
          );
          expect(r, isA<JwtVerifyError>());
          expect(
            (r as JwtVerifyError).reason,
            JwtVerifyErrorReason.typRejected,
          );
        },
      );
    }

    test(
      'the OIDC ID-token check (requireAccessTokenTyp: false) still takes typ JWT',
      () {
        final now = DateTime.now().toUtc();
        const idVerifier = JwtVerifier(
          expectedIssuer: 'https://api.rakomi.test',
          expectedAudience: 'pk_test_demo',
          requireAccessTokenTyp: false,
        );
        final r = idVerifier.verify(
          token: sign(claims(now), typ: 'JWT'),
          jwks: <String, VerificationKey>{'k1': publicKey},
          now: now,
        );
        expect(r, isA<JwtVerifyOk>());
      },
    );
  });

  group('JWT verify (RS256 hardcoded)', () {
    test('happy path — valid claims pass', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_test_demo',
        'sub': 'usr_001',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      });
      final r = verifier.verify(
        token: token,
        jwks: <String, VerificationKey>{'k1': publicKey},
        now: now,
      );
      expect(r, isA<JwtVerifyOk>());
    });

    test(
      'alg_none_rejected — alg: none header rejected before signature check',
      () {
        const header = '{"alg":"none","typ":"JWT","kid":"k1"}';
        const payload =
            '{"iss":"https://api.rakomi.test","aud":"pk_test_demo","sub":"u","iat":1,"exp":99999999999}';
        String enc(String s) =>
            base64Url.encode(utf8.encode(s)).replaceAll('=', '');
        final token = '${enc(header)}.${enc(payload)}.';
        final r = verifier.verify(
          token: token,
          jwks: <String, VerificationKey>{'k1': publicKey},
        );
        expect(r, isA<JwtVerifyError>());
        expect(
          (r as JwtVerifyError).reason,
          equals(JwtVerifyErrorReason.algRejected),
        );
      },
    );

    test('alg_HS256_rejected', () {
      const header = '{"alg":"HS256","typ":"JWT","kid":"k1"}';
      const payload =
          '{"iss":"x","aud":"y","sub":"u","iat":1,"exp":99999999999}';
      String enc(String s) =>
          base64Url.encode(utf8.encode(s)).replaceAll('=', '');
      final token = '${enc(header)}.${enc(payload)}.signature';
      final r = verifier.verify(
        token: token,
        jwks: <String, VerificationKey>{'k1': publicKey},
      );
      expect(
        (r as JwtVerifyError).reason,
        equals(JwtVerifyErrorReason.algRejected),
      );
    });

    test('expired token rejected', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_test_demo',
        'sub': 'u',
        'iat':
            now.subtract(const Duration(hours: 2)).millisecondsSinceEpoch ~/
            1000,
        'exp':
            now.subtract(const Duration(hours: 1)).millisecondsSinceEpoch ~/
            1000,
      });
      final r = verifier.verify(
        token: token,
        jwks: <String, VerificationKey>{'k1': publicKey},
        now: now,
      );
      expect(
        (r as JwtVerifyError).reason,
        equals(JwtVerifyErrorReason.expired),
      );
    });

    test('iss mismatch rejected', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://evil.example',
        'aud': 'pk_test_demo',
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      });
      final r = verifier.verify(
        token: token,
        jwks: <String, VerificationKey>{'k1': publicKey},
        now: now,
      );
      expect(
        (r as JwtVerifyError).reason,
        equals(JwtVerifyErrorReason.issuerMismatch),
      );
    });

    test('aud scalar form accepted', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_test_demo',
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      });
      expect(
        verifier.verify(
          token: token,
          jwks: <String, VerificationKey>{'k1': publicKey},
          now: now,
        ),
        isA<JwtVerifyOk>(),
      );
    });

    test('aud array form accepted (RFC 7519 §4.1.3)', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': <String>['other_aud', 'pk_test_demo', 'third'],
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      });
      expect(
        verifier.verify(
          token: token,
          jwks: <String, VerificationKey>{'k1': publicKey},
          now: now,
        ),
        isA<JwtVerifyOk>(),
      );
    });

    test('aud mismatch rejected', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_other',
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      });
      final r = verifier.verify(
        token: token,
        jwks: <String, VerificationKey>{'k1': publicKey},
        now: now,
      );
      expect(
        (r as JwtVerifyError).reason,
        equals(JwtVerifyErrorReason.audienceMismatch),
      );
    });

    group('aud and exp required, iss exact', () {
      Map<String, Object?> claims(DateTime now) => <String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_test_demo',
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      };

      JwtVerifyResult verifyClaims(Map<String, Object?> c, DateTime now) =>
          verifier.verify(
            token: sign(c),
            jwks: <String, VerificationKey>{'k1': publicKey},
            now: now,
          );

      test('a token without aud is refused', () {
        final now = DateTime.now().toUtc();
        final r = verifyClaims(claims(now)..remove('aud'), now);
        expect(
          (r as JwtVerifyError).reason,
          equals(JwtVerifyErrorReason.audienceMismatch),
        );
      });

      test('a token without exp is refused', () {
        final now = DateTime.now().toUtc();
        final r = verifyClaims(claims(now)..remove('exp'), now);
        expect(
          (r as JwtVerifyError).reason,
          equals(JwtVerifyErrorReason.expired),
        );
      });

      test('an iss differing by a trailing slash is refused', () {
        final now = DateTime.now().toUtc();
        final r = verifyClaims(
          claims(now)..['iss'] = 'https://api.rakomi.test/',
          now,
        );
        expect(
          (r as JwtVerifyError).reason,
          equals(JwtVerifyErrorReason.issuerMismatch),
        );
      });
    });

    test('kid_miss returned when JWKS lacks the kid', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_test_demo',
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      }, kid: 'k_unknown');
      final r = verifier.verify(
        token: token,
        jwks: <String, VerificationKey>{'k1': publicKey},
        now: now,
      );
      expect(
        (r as JwtVerifyError).reason,
        equals(JwtVerifyErrorReason.kidMiss),
      );
    });

    test('clockSkewExcessive when skew > ±5min', () {
      final r = verifier.verify(
        token: 'a.b.c',
        jwks: <String, VerificationKey>{},
        clockSkewMs: 6 * 60 * 1000,
      );
      expect(
        (r as JwtVerifyError).reason,
        equals(JwtVerifyErrorReason.clockSkewExcessive),
      );
    });

    test('clockSkewMs at boundary ±300_000 still passes the cap check', () {
      // We don't assert verify-OK here (the iat/exp arithmetic depends on
      // adjusted-now); we just assert the skew offset is NOT clockSkewExcessive.
      const v = JwtVerifier(expectedIssuer: 'i', expectedAudience: 'a');
      final r = v.verify(
        token: 'a.b.c',
        jwks: const <String, VerificationKey>{},
        clockSkewMs: -5 * 60 * 1000,
      );
      // Whatever the outcome, it should NOT be clockSkewExcessive — that
      // proves the cap is `> 5min`, not `>= 5min`.
      expect(
        (r as JwtVerifyError).reason,
        isNot(equals(JwtVerifyErrorReason.clockSkewExcessive)),
      );
    });

    test('malformed token rejected', () {
      final r = verifier.verify(
        token: 'not.a.jwt.too.many.parts',
        jwks: <String, VerificationKey>{'k1': publicKey},
      );
      expect(
        (r as JwtVerifyError).reason,
        equals(JwtVerifyErrorReason.malformed),
      );
    });

    test('a token part that is not unpadded base64url is malformed', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_test_demo',
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      });
      final keys = <String, VerificationKey>{'k1': publicKey};
      expect(verifier.verify(token: token, jwks: keys), isA<JwtVerifyOk>());
      for (final other in ['$token=', '$token\n', withUnusedBit(token)]) {
        final r = verifier.verify(token: other, jwks: keys);
        expect(
          (r as JwtVerifyError).reason,
          JwtVerifyErrorReason.malformed,
          reason: jsonEncode(other.substring(token.length - 1)),
        );
      }
    });

    // The issuer stamps `nbf` with the second it signs in, and the corrected clock may read up to a second less.
    test('nbf up to 30 s ahead is accepted, as iat is; 31 s is refused', () {
      final now = DateTime.fromMillisecondsSinceEpoch(
        1900000000024,
        isUtc: true,
      );
      JwtVerifyResult at(int ahead) {
        final nbf = 1900000000 + ahead;
        final token = sign(<String, Object?>{
          'iss': 'https://api.rakomi.test',
          'aud': 'pk_test_demo',
          'sub': 'u',
          'iat': 1900000000,
          'nbf': nbf,
          'exp': 1900000900,
        });
        return verifier.verify(
          token: token,
          jwks: <String, VerificationKey>{'k1': publicKey},
          now: now,
        );
      }

      for (final ahead in [0, 1, 30]) {
        expect(at(ahead), isA<JwtVerifyOk>(), reason: '$ahead s ahead');
      }
      expect(
        (at(31) as JwtVerifyError).reason,
        JwtVerifyErrorReason.notYetValid,
      );
    });

    test('nbf in the future rejected', () {
      final now = DateTime.now().toUtc();
      final future = now.add(const Duration(hours: 1));
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_test_demo',
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'nbf': future.millisecondsSinceEpoch ~/ 1000,
        'exp': now.add(const Duration(hours: 2)).millisecondsSinceEpoch ~/ 1000,
      });
      final r = verifier.verify(
        token: token,
        jwks: <String, VerificationKey>{'k1': publicKey},
        now: now,
      );
      expect(
        (r as JwtVerifyError).reason,
        equals(JwtVerifyErrorReason.notYetValid),
      );
    });

    test('signingInputDigest computes SHA-256 of header.payload', () {
      final now = DateTime.now().toUtc();
      final token = sign(<String, Object?>{
        'iss': 'https://api.rakomi.test',
        'aud': 'pk_test_demo',
        'sub': 'u',
        'iat': now.millisecondsSinceEpoch ~/ 1000,
        'exp':
            now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/ 1000,
      });
      final parts = token.split('.');
      final expectedDigest = sha256
          .convert(utf8.encode('${parts[0]}.${parts[1]}'))
          .bytes;
      expect(JwtVerifier.signingInputDigest(token), equals(expectedDigest));
    });
  });

  group('verificationKeyFromJwk (allowlist at key import)', () {
    Map<String, Object?> rsaJwk() => Map<String, Object?>.from(
      ((jsonDecode(testJwksBody()) as Map<String, Object?>)['keys'] as List)
              .first
          as Map<String, Object?>,
    );
    const ecP256 = <String, Object?>{
      'kty': 'EC',
      'crv': 'P-256',
      'x': 'MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4',
      'y': '4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM',
    };

    test('refuses a key member that is not unpadded base64url', () {
      final ec = <String, Object?>{...ecP256, 'kid': 'e', 'alg': 'ES256'};
      for (final (jwk, names) in [
        (rsaJwk(), ['n', 'e']),
        (ec, ['x', 'y']),
      ]) {
        expect(verificationKeyFromJwk(jwk), isNotNull);
        for (final name in names) {
          final value = jwk[name]! as String;
          for (final other in <Object?>[
            '$value!!',
            '$value=',
            '$value\n',
            if (name != 'e') withUnusedBit(value),
            '',
            null,
            1,
          ]) {
            expect(
              verificationKeyFromJwk({...jwk, name: other}),
              isNull,
              reason: '$name ${jsonEncode(other)}',
            );
          }
        }
      }
    });

    test('accepts RS256, PS256 and ES256 (P-256) signing keys, alg bound', () {
      expect(publicKey.alg, 'RS256');
      expect(
        verificationKeyFromJwk({...rsaJwk(), 'kid': 'p', 'alg': 'PS256'})?.alg,
        'PS256',
      );
      expect(
        verificationKeyFromJwk({
          ...ecP256,
          'kid': 'e',
          'alg': 'ES256',
          'use': 'sig',
        })?.alg,
        'ES256',
      );
      final noUse = {...rsaJwk()}..remove('use');
      expect(verificationKeyFromJwk(noUse), isNotNull);
    });

    test(
      'rejects HMAC, unlabelled, mis-typed, wrong-curve, non-sig and kid-less keys',
      () {
        final rejected = <Map<String, Object?>>[
          {'kty': 'oct', 'kid': 'h', 'alg': 'HS256', 'k': 'c2VjcmV0'},
          {...rsaJwk()}..remove('alg'),
          {...ecP256, 'kid': 'x', 'alg': 'RS256'},
          {...ecP256, 'kid': 'y', 'alg': 'ES256', 'crv': 'P-384'},
          {...rsaJwk(), 'use': 'enc'},
          {...rsaJwk(), 'alg': 'RS512'},
          {...rsaJwk()}..remove('kid'),
        ];
        for (final jwk in rejected) {
          expect(verificationKeyFromJwk(jwk), isNull, reason: jsonEncode(jwk));
        }
      },
    );
  });
}

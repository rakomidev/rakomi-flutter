import 'dart:convert';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwt_verify.dart';

import 'helpers/fake_adapter.dart';
import 'helpers/test_rsa_key.dart';

/// The issuer is explicit: `RakomiProvider` has no default issuer and never
/// derives one from `apiBaseUrl`, so a token of the platform or of another
/// environment is not accepted by an app configured for one environment.
void main() {
  const tenantIssuer = 'https://api.rakomi.com/t/tn_abc123/live';
  const platformIssuer = 'https://api.rakomi.com';

  late djw.RSAPrivateKey privateKey;
  late VerificationKey publicKey;

  setUpAll(() {
    privateKey = testRsaPrivateKey();
    final jwks = jsonDecode(testJwksBody()) as Map<String, Object?>;
    publicKey = verificationKeyFromJwk(
      (jwks['keys'] as List).first as Map<String, Object?>,
    )!;
  });

  String sign({required String iss}) {
    final now = DateTime.now().toUtc();
    return djw
        .JWT(
          <String, Object?>{
            'iss': iss,
            'aud': kRakomiPlatformAudienceDefault,
            'sub': 'user-1',
            'iat': now.millisecondsSinceEpoch ~/ 1000,
            'exp':
                now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/
                1000,
          },
          header: <String, Object?>{
            'alg': 'RS256',
            'typ': 'at+jwt',
            'kid': 'k1',
          },
        )
        .sign(privateKey, algorithm: djw.JWTAlgorithm.RS256);
  }

  RakomiProvider provider(String issuer, {String? apiBaseUrl, Widget? child}) =>
      RakomiProvider(
        publishableKey: 'pk_test',
        apiBaseUrl: apiBaseUrl,
        issuer: issuer,
        redirectUri: 'rakomi://callback',
        adapter: FakeRakomiNativeAdapter(),
        child: child ?? const SizedBox(),
      );

  group('RakomiProvider issuer configuration', () {
    testWidgets('uses the configured tenant issuer verbatim next to a '
        'platform apiBaseUrl (no derivation)', (tester) async {
      RakomiAuth? seen;
      await tester.pumpWidget(
        Directionality(
          textDirection: TextDirection.ltr,
          child: provider(
            tenantIssuer,
            apiBaseUrl: 'https://api.rakomi.com',
            child: Builder(
              builder: (BuildContext c) {
                seen = RakomiProvider.maybeOf(c);
                return const SizedBox();
              },
            ),
          ),
        ),
      );
      await tester.pump();
      await tester.pump();
      expect(seen, isNotNull);
      expect(seen!.issuer, tenantIssuer);
    });

    for (final bad in <String>[
      '',
      '   ',
      'api.rakomi.com',
      '/t/tn_abc',
      'http://api.rakomi.com/t/tn_abc',
      'ftp://api.rakomi.com',
      'https://',
      'https://api.rakomi.com/t/tn_abc?x=1',
      'https://api.rakomi.com/t/tn_abc#f',
      ' https://api.rakomi.com/t/tn_abc',
    ]) {
      test('rejects issuer "$bad" at construction', () {
        expect(() => provider(bad), throwsArgumentError);
      });
    }

    test('accepts https and loopback http issuers', () {
      for (final ok in <String>[
        tenantIssuer,
        'https://auth.acme.example',
        'http://localhost:3001/t/tn_abc',
        'http://127.0.0.1:3001',
      ]) {
        expect(() => provider(ok), returnsNormally);
      }
    });
  });

  group('verification against a configured tenant issuer', () {
    JwtVerifier verifier() => const JwtVerifier(
      expectedIssuer: tenantIssuer,
      expectedAudience: kRakomiPlatformAudienceDefault,
    );

    test('accepts a token of the configured issuer', () {
      final r = verifier().verify(
        token: sign(iss: tenantIssuer),
        jwks: <String, VerificationKey>{'k1': publicKey},
      );
      expect(r, isA<JwtVerifyOk>());
    });

    for (final other in <String>[
      platformIssuer,
      'https://api.rakomi.com/t/tn_other/live',
      'https://api.rakomi.com/t/tn_abc123/test',
    ]) {
      test('rejects a token signed by the same key with iss $other', () {
        final r = verifier().verify(
          token: sign(iss: other),
          jwks: <String, VerificationKey>{'k1': publicKey},
        );
        expect(r, isA<JwtVerifyError>());
        expect(
          (r as JwtVerifyError).reason,
          JwtVerifyErrorReason.issuerMismatch,
        );
      });
    }
  });
}

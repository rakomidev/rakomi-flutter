import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/widgets/sign_in_form.dart'
    show accessibleAlertColor, contrastRatio;

import '../helpers/fake_adapter.dart';
import '../helpers/test_rsa_key.dart';

const String _api = 'https://api.test.io';
const String _issuer = 'https://api.rakomi.test';
const String _audience = 'pk_test_demo';
const String _landing = 'https://app.example.com/auth/magic';
const String _email = 'john@example.com';

typedef _Handler = http.Response Function(http.Request r);

http.Response _json(Object body, [int status = 200, Map<String, String>? h]) =>
    http.Response(
      jsonEncode(body),
      status,
      headers: <String, String>{'content-type': 'application/json', ...?h},
    );

late String _accessToken;
late String _otherAccessToken;

http.Response _tokens([String nextStep = 'authenticated']) =>
    _json(<String, Object?>{
      'next_step': nextStep,
      'access_token': _accessToken,
      'refresh_token': 'v1.refresh.abc',
      'expires_in': 900,
      'token_type': 'Bearer',
    });

http.Response _mfaVerify() => _json(<String, Object?>{
  'next_step': 'mfa_verify',
  'mfa_challenge_token': 'mct_1',
  'expires_in': 300,
  'available_methods': <String>['totp'],
});

/// A test app around [RakomiSignInForm] whose HTTP answers come from
/// [handlers] (by path); every request lands in [requests].
class _Harness {
  _Harness(Map<String, _Handler> handlers) {
    adapter.mockClient = http_test.MockClient((r) async {
      requests.add(r);
      if (r.url.path == '/.well-known/jwks.json') {
        return http.Response(testJwksBody(), 200);
      }
      final h = handlers[r.url.path];
      return h != null ? h(r) : http.Response('{}', 200);
    });
  }

  final FakeRakomiNativeAdapter adapter = FakeRakomiNativeAdapter();
  final List<http.Request> requests = <http.Request>[];
  int authenticated = 0;

  Iterable<http.Request> to(String path) =>
      requests.where((r) => r.url.path == path);

  Widget app({
    String? magicLinkLandingUrl,
    String? clientId,
    String? locale,
    List<SocialProvider> providers = const <SocialProvider>[],
    ThemeData? theme,
  }) => MaterialApp(
    theme: theme,
    home: RakomiProvider(
      publishableKey: 'pk_test',
      issuer: _issuer,
      audience: _audience,
      apiBaseUrl: _api,
      jwksUrl: Uri.parse('$_api/.well-known/jwks.json'),
      redirectUri: 'com.rakomi.test://callback',
      clientId: clientId,
      magicLinkLandingUrl: magicLinkLandingUrl,
      adapter: adapter,
      child: Scaffold(
        body: RakomiSignInForm(
          providers: providers,
          locale: locale,
          onAuthenticated: () => authenticated++,
        ),
      ),
    ),
  );
}

Future<void> _pumpApp(WidgetTester tester, Widget app) async {
  await tester.pumpWidget(app);
  await tester.pumpAndSettle(const Duration(seconds: 1));
}

Finder _field(String label) => find.widgetWithText(TextField, label);
Finder _button(String label) => find.ancestor(
  of: find.text(label),
  matching: find.byWidgetPredicate((w) => w is ButtonStyleButton),
);

Future<void> _tap(WidgetTester tester, Finder f) async {
  await tester.ensureVisible(f);
  await tester.tap(f);
  await tester.pumpAndSettle();
}

bool _enabled(WidgetTester tester, String label) =>
    tester.widget<ButtonStyleButton>(_button(label)).onPressed != null;

void main() {
  setUpAll(() {
    final now = DateTime.now().toUtc();
    _accessToken = djw
        .JWT(
          <String, Object?>{
            'iss': _issuer,
            'aud': _audience,
            'sub': 'usr_001',
            'email': _email,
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
        .sign(testRsaPrivateKey(), algorithm: djw.JWTAlgorithm.RS256);
    _otherAccessToken = djw
        .JWT(
          <String, Object?>{
            'iss': _issuer,
            'aud': _audience,
            'sub': 'usr_other',
            'email': 'mallory@example.com',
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
        .sign(testRsaPrivateKey(), algorithm: djw.JWTAlgorithm.RS256);
  });

  group('password', () {
    testWidgets(
      'input_flags — password TextField has obscureText + hardening flags',
      (tester) async {
        await _pumpApp(tester, _Harness({}).app());
        final fields = tester
            .widgetList<TextField>(find.byType(TextField))
            .toList();
        final pwd = fields.firstWhere((f) => f.obscureText);
        expect(pwd.enableInteractiveSelection, isFalse);
        expect(pwd.autocorrect, isFalse);
        expect(pwd.enableSuggestions, isFalse);
        expect(pwd.obscureText, isTrue);
      },
    );

    testWidgets('email field has correct keyboardType + autofill', (
      tester,
    ) async {
      await _pumpApp(tester, _Harness({}).app());
      final email = tester.widget<TextField>(_field('Email'));
      expect(email.keyboardType, equals(TextInputType.emailAddress));
      expect(email.autofillHints, contains(AutofillHints.email));
    });

    testWidgets('Submit button visible by default', (tester) async {
      await _pumpApp(tester, _Harness({}).app());
      expect(_button('Sign in'), findsOneWidget);
    });

    testWidgets('a wrong password says so', (tester) async {
      final h = _Harness({
        '/v1/auth/login': (r) =>
            _json(<String, Object?>{'code': 'auth/invalid_credentials'}, 401),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await tester.enterText(_field('Password'), 'wrong-password');
      await _tap(tester, _button('Sign in'));
      expect(find.text('Invalid email or password.'), findsOneWidget);
      expect(h.authenticated, 0);
    });
  });

  group('email code', () {
    testWidgets('request, enter the code, signed in', (tester) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
        '/v1/auth/email-otp/verify': (r) => _tokens(),
        '/v1/auth/me': (r) =>
            _json(<String, Object?>{'id': 'usr_001', 'email': _email}),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), '  $_email ');
      await _tap(tester, _button('Email me a sign-in code'));

      expect(jsonDecode(h.to('/v1/auth/email-otp').single.body), {
        'email': _email,
      });
      expect(find.text('Enter your code'), findsOneWidget);
      expect(find.text('We sent a 6-digit code to $_email.'), findsOneWidget);
      final code = tester.widget<TextField>(_field('6-digit code'));
      expect(code.autofocus, isTrue);
      expect(code.autofillHints, contains(AutofillHints.oneTimeCode));
      expect(code.keyboardType, TextInputType.number);
      expect(code.enableInteractiveSelection, isFalse);
      expect(code.maxLength, 10);
      // Only the request itself started a cooldown: none was given.
      expect(_enabled(tester, 'Send a new code'), isTrue);

      await tester.enterText(_field('6-digit code'), '12 34-56');
      await _tap(tester, _button('Sign in'));
      expect(jsonDecode(h.to('/v1/auth/email-otp/verify').single.body), {
        'email': _email,
        'code': '123456',
        'challenge': 'v1.handle',
      });
      expect(h.authenticated, 1);
    });

    testWidgets('no address: asks for one, sends nothing', (tester) async {
      final h = _Harness({});
      await _pumpApp(tester, h.app());
      await _tap(tester, _button('Email me a sign-in code'));
      expect(find.text('Enter your email address.'), findsOneWidget);
      expect(h.to('/v1/auth/email-otp'), isEmpty);
    });

    testWidgets(
      'inside the resend cooldown of a code this app did not ask for: '
      'that code is not asked for',
      (tester) async {
        final h = _Harness({
          '/v1/auth/email-otp': (r) => _json(
            <String, Object?>{
              'code': 'ratelimit/resend_cooldown',
              'details': <String, Object?>{'retryAfter': 3},
            },
            429,
            {'retry-after': '3'},
          ),
        });
        await _pumpApp(tester, h.app());
        await tester.enterText(_field('Email'), _email);
        await _tap(tester, _button('Email me a sign-in code'));

        expect(find.text('Enter your code'), findsNothing);
        expect(_button('Email me a sign-in code'), findsOneWidget);
      },
    );

    testWidgets('inside the resend cooldown: the code already sent is asked '
        'for and resend counts down the retryAfter', (tester) async {
      var asked = 0;
      final h = _Harness({
        '/v1/auth/email-otp': (r) => asked++ == 0
            ? _json(<String, Object?>{'challenge': 'v1.handle'})
            : _json(
                <String, Object?>{
                  'code': 'ratelimit/resend_cooldown',
                  'details': <String, Object?>{'retryAfter': 3},
                },
                429,
                {'retry-after': '3'},
              ),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await _tap(tester, _button('Send a new code'));

      expect(
        find.text(
          'A code was sent to $_email moments ago and is still valid. '
          'Enter it below.',
        ),
        findsOneWidget,
      );
      expect(find.text('Send a new code in 3\u00a0s'), findsOneWidget);
      expect(_enabled(tester, 'Send a new code in 3\u00a0s'), isFalse);
      await tester.pump(const Duration(seconds: 1));
      expect(find.text('Send a new code in 2\u00a0s'), findsOneWidget);
      await tester.pump(const Duration(seconds: 2));
      expect(_enabled(tester, 'Send a new code'), isTrue);
    });

    testWidgets('a wrong code says so and stays on the code entry', (
      tester,
    ) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
        '/v1/auth/email-otp/verify': (r) =>
            _json(<String, Object?>{'code': 'auth/invalid_credentials'}, 401),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await tester.enterText(_field('6-digit code'), '000000');
      await _tap(tester, _button('Sign in'));
      expect(
        find.text(
          'This code is wrong or has expired. Check it or request a new one.',
        ),
        findsOneWidget,
      );
      expect(find.text('Enter your code'), findsOneWidget);
      expect(h.authenticated, 0);
    });

    testWidgets('onAuthenticated fires once per session, again after a '
        'sign-out', (tester) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
        '/v1/auth/email-otp/verify': (r) => _tokens(),
        '/v1/auth/me': (r) =>
            _json(<String, Object?>{'id': 'usr_001', 'email': _email}),
      });
      await _pumpApp(tester, h.app());
      Future<void> signIn() async {
        await tester.enterText(_field('Email'), _email);
        await _tap(tester, _button('Email me a sign-in code'));
        await tester.enterText(_field('6-digit code'), '123456');
        await _tap(tester, _button('Sign in'));
      }

      await signIn();
      expect(h.authenticated, 1);
      final auth = RakomiProvider.of(
        tester.element(find.byType(RakomiSignInForm)),
      );
      await auth.signOut(endBrowserSession: false);
      await tester.pumpAndSettle();
      await _tap(tester, _button('Use another sign-in method'));
      await signIn();
      expect(h.authenticated, 2);
    });

    testWidgets('a refused sign-in link after the second factor is named', (
      tester,
    ) async {
      final h = _Harness({
        '/v1/auth/magic-link': (r) => _json({}),
        '/v1/auth/magic-link/verify': (r) => _mfaVerify(),
        '/v1/auth/mfa/verify-login': (r) => _json(<String, Object?>{
          'next_step': 'authenticated',
          'access_token': _otherAccessToken,
          'refresh_token': 'v1.refresh.other',
          'expires_in': 900,
          'token_type': 'Bearer',
        }),
      });
      await _pumpApp(tester, h.app(magicLinkLandingUrl: _landing));
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in link'));
      h.adapter.simulateDeepLink(Uri.parse('$_landing?token=ml_1'));
      await tester.pumpAndSettle();
      await tester.enterText(_field('Authentication code'), '654321');
      await _tap(tester, _button('Verify'));
      expect(
        find.text(
          'This sign-in link is for a different email address. Request a new one.',
        ),
        findsOneWidget,
      );
      expect(h.authenticated, 0);
    });

    // The email-code field takes a mailed 6-digit code or a
    // 10-digit code, and sends it whole, once, on submit.
    testWidgets('email code field takes 10 digits (AC: 23)', (tester) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
        '/v1/auth/email-otp/verify': (r) => _tokens(),
        '/v1/auth/me': (r) =>
            _json(<String, Object?>{'id': 'usr_001', 'email': _email}),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await tester.enterText(_field('6-digit code'), '0123456789');
      expect(h.to('/v1/auth/email-otp/verify'), isEmpty);
      await _tap(tester, _button('Sign in'));
      expect(jsonDecode(h.to('/v1/auth/email-otp/verify').single.body), {
        'email': _email,
        'code': '0123456789',
        'challenge': 'v1.handle',
      });
      expect(h.authenticated, 1);
    });

    testWidgets('email code field never takes more than 10 digits', (
      tester,
    ) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
        '/v1/auth/email-otp/verify': (r) =>
            _json(<String, Object?>{'code': 'auth/invalid_credentials'}, 401),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await tester.enterText(_field('6-digit code'), '0123456789123');
      await _tap(tester, _button('Sign in'));
      expect(jsonDecode(h.to('/v1/auth/email-otp/verify').single.body), {
        'email': _email,
        'code': '0123456789',
        'challenge': 'v1.handle',
      });
    });

    testWidgets('a 7-digit code is refused before any request', (tester) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await tester.enterText(_field('6-digit code'), '1234567');
      await _tap(tester, _button('Sign in'));
      expect(find.text('Enter the 6-digit code.'), findsOneWidget);
      expect(h.to('/v1/auth/email-otp/verify'), isEmpty);
    });

    testWidgets('a short code is refused before any request', (tester) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await tester.enterText(_field('6-digit code'), '123');
      await _tap(tester, _button('Sign in'));
      expect(find.text('Enter the 6-digit code.'), findsOneWidget);
      expect(h.to('/v1/auth/email-otp/verify'), isEmpty);
    });

    testWidgets('rate limited: says how long to wait', (tester) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
        '/v1/auth/email-otp/verify': (r) => _json(
          <String, Object?>{'code': 'ratelimit/too_many_requests'},
          429,
          {'retry-after': '30'},
        ),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await tester.enterText(_field('6-digit code'), '123456');
      await _tap(tester, _button('Sign in'));
      expect(
        find.text('Too many attempts. Try again in 30\u00a0s.'),
        findsOneWidget,
      );
      // The countdown runs out before the test ends.
      await tester.pump(const Duration(seconds: 31));
    });

    testWidgets('a second factor moves to the authenticator step', (
      tester,
    ) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
        '/v1/auth/email-otp/verify': (r) => _mfaVerify(),
        '/v1/auth/mfa/verify-login': (r) => _tokens(),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await tester.enterText(_field('6-digit code'), '123456');
      await _tap(tester, _button('Sign in'));

      expect(
        find.text('Enter the 6-digit code from your authenticator app.'),
        findsOneWidget,
      );
      expect(h.authenticated, 0);
      // The authenticator code stays a 6-digit field.
      expect(
        tester.widget<TextField>(_field('Authentication code')).maxLength,
        6,
      );
      await tester.enterText(_field('Authentication code'), '654321');
      await _tap(tester, _button('Verify'));
      final body =
          jsonDecode(h.to('/v1/auth/mfa/verify-login').single.body)
              as Map<String, Object?>;
      expect(body['mfa_challenge_token'], 'mct_1');
      expect(body['code'], '654321');
      expect(h.authenticated, 1);
    });

    testWidgets('a wrong authenticator code is named as such', (tester) async {
      final h = _Harness({
        '/v1/auth/login': (r) => _mfaVerify(),
        '/v1/auth/mfa/verify-login': (r) => _json({}, 401),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await tester.enterText(_field('Password'), 'correct-password');
      await _tap(tester, _button('Sign in'));
      await tester.enterText(_field('Authentication code'), '111111');
      await _tap(tester, _button('Verify'));
      expect(
        find.text(
          'This code is wrong. Enter the current code from your authenticator '
          'app.',
        ),
        findsOneWidget,
      );
    });

    testWidgets('back returns to the sign-in methods', (tester) async {
      final h = _Harness({
        '/v1/auth/email-otp': (r) =>
            _json(<String, Object?>{'challenge': 'v1.handle'}),
      });
      await _pumpApp(tester, h.app());
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in code'));
      await _tap(tester, _button('Use another sign-in method'));
      expect(_field('Password'), findsOneWidget);
    });
  });

  group('sign-in link', () {
    testWidgets('not offered without a magicLinkLandingUrl', (tester) async {
      await _pumpApp(tester, _Harness({}).app());
      expect(find.text('Email me a sign-in link'), findsNothing);
    });

    testWidgets('request, the link opens the app, signed in', (tester) async {
      final h = _Harness({
        '/v1/auth/magic-link': (r) => _json({}),
        '/v1/auth/magic-link/verify': (r) => _tokens(),
        '/v1/auth/me': (r) =>
            _json(<String, Object?>{'id': 'usr_001', 'email': _email}),
      });
      await _pumpApp(tester, h.app(magicLinkLandingUrl: _landing));
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in link'));
      expect(find.text('Check your email'), findsOneWidget);
      expect(
        find.text(
          'We sent a sign-in link to $_email. Open it on this device to '
          'finish signing in.',
        ),
        findsOneWidget,
      );

      h.adapter.simulateDeepLink(Uri.parse('$_landing?token=ml_1&tenant_id=t'));
      await tester.pumpAndSettle();
      // The verify presents the device secret whose SHA-256 the request sent
      // (register row magic-link-server-side-device-binding).
      final request =
          jsonDecode(h.to('/v1/auth/magic-link').single.body)
              as Map<String, Object?>;
      final verify =
          jsonDecode(h.to('/v1/auth/magic-link/verify').single.body)
              as Map<String, Object?>;
      expect(verify['token'], 'ml_1');
      expect(
        request['device_binding'],
        base64Url
            .encode(
              sha256
                  .convert(utf8.encode(verify['device_secret']! as String))
                  .bytes,
            )
            .replaceAll('=', ''),
      );
      expect(h.authenticated, 1);
    });

    testWidgets('an expired link says so', (tester) async {
      final h = _Harness({
        '/v1/auth/magic-link': (r) => _json({}),
        '/v1/auth/magic-link/verify': (r) => _json({}, 401),
      });
      await _pumpApp(tester, h.app(magicLinkLandingUrl: _landing));
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in link'));
      h.adapter.simulateDeepLink(Uri.parse('$_landing?token=ml_old'));
      await tester.pumpAndSettle();
      expect(
        find.text(
          'This sign-in link is invalid or has expired. Request a new one.',
        ),
        findsOneWidget,
      );
      expect(h.authenticated, 0);
    });

    testWidgets('a link with a second factor moves to the authenticator step', (
      tester,
    ) async {
      final h = _Harness({
        '/v1/auth/magic-link': (r) => _json({}),
        '/v1/auth/magic-link/verify': (r) => _mfaVerify(),
      });
      await _pumpApp(tester, h.app(magicLinkLandingUrl: _landing));
      await tester.enterText(_field('Email'), _email);
      await _tap(tester, _button('Email me a sign-in link'));
      h.adapter.simulateDeepLink(Uri.parse('$_landing?token=ml_1'));
      await tester.pumpAndSettle();
      expect(_field('Authentication code'), findsOneWidget);
    });
  });

  group('social', () {
    testWidgets('one button per provider, named by its brand', (tester) async {
      await _pumpApp(
        tester,
        _Harness({}).app(
          clientId: 'oauth_client_1',
          providers: const <SocialProvider>[
            SocialProvider.google,
            SocialProvider.github,
          ],
        ),
      );
      expect(_button('Continue with Google'), findsOneWidget);
      expect(_button('Continue with GitHub'), findsOneWidget);
    });

    testWidgets('no client id: no provider buttons', (tester) async {
      await _pumpApp(
        tester,
        _Harness(
          {},
        ).app(providers: const <SocialProvider>[SocialProvider.google]),
      );
      expect(find.textContaining('Continue with'), findsNothing);
    });

    testWidgets('a cancelled browser shows no error', (tester) async {
      final h = _Harness({
        '/.well-known/oauth-authorization-server': (_) => http.Response(
          jsonEncode(<String, Object?>{
            'issuer': _issuer,
            'authorization_endpoint': 'https://accounts.rakomi.test/authorize',
            'token_endpoint': '$_issuer/oauth/token',
          }),
          200,
        ),
      });
      await _pumpApp(
        tester,
        h.app(
          clientId: 'oauth_client_1',
          providers: const <SocialProvider>[SocialProvider.google],
        ),
      );
      await _tap(tester, _button('Continue with Google'));
      expect(h.adapter.launches, isNotEmpty);
      expect(find.text('Something went wrong.'), findsNothing);
      expect(h.authenticated, 0);
    });
  });

  group('localization', () {
    testWidgets('renders the requested locale', (tester) async {
      await _pumpApp(tester, _Harness({}).app(locale: 'pl'));
      expect(_button('Zaloguj się'), findsOneWidget);
      expect(_field('Hasło'), findsOneWidget);
      expect(_button('Wyślij kod logowania e-mailem'), findsOneWidget);
    });

    testWidgets('an unsupported locale renders English', (tester) async {
      await _pumpApp(tester, _Harness({}).app(locale: 'ja'));
      expect(_button('Sign in'), findsOneWidget);
    });
  });

  group('accessibility', () {
    testWidgets('meets the text contrast and tap target guidelines with an '
        'error shown', (tester) async {
      final handle = tester.ensureSemantics();
      await _pumpApp(tester, _Harness({}).app());
      await _tap(tester, _button('Email me a sign-in code'));
      expect(find.text('Enter your email address.'), findsOneWidget);
      await expectLater(tester, meetsGuideline(textContrastGuideline));
      await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
      await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
      handle.dispose();
    });

    testWidgets('the error is a live region; the step title is a header', (
      tester,
    ) async {
      final handle = tester.ensureSemantics();
      await _pumpApp(tester, _Harness({}).app());
      expect(
        tester.getSemantics(find.text('Sign in').first),
        matchesSemantics(label: 'Sign in', isHeader: true),
      );
      await _tap(tester, _button('Email me a sign-in code'));
      expect(
        tester.getSemantics(find.text('Enter your email address.')),
        matchesSemantics(
          label: 'Enter your email address.',
          isLiveRegion: true,
        ),
      );
      handle.dispose();
    });

    testWidgets('an error colour below 4.5:1 is replaced', (tester) async {
      final theme = ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: Colors.blue,
        ).copyWith(error: const Color(0xFFFF8A80), surface: Colors.white),
      );
      await _pumpApp(tester, _Harness({}).app(theme: theme));
      await _tap(tester, _button('Email me a sign-in code'));
      final text = tester.widget<Text>(find.text('Enter your email address.'));
      expect(
        contrastRatio(text.style!.color!, Colors.white),
        greaterThanOrEqualTo(4.5),
      );
    });

    test('accessibleAlertColor keeps a colour that passes', () {
      const ok = Color(0xFFB3261E);
      expect(accessibleAlertColor(ok, Colors.white), ok);
    });

    test('accessibleAlertColor fixes light and dark backgrounds', () {
      for (final bg in <Color>[
        Colors.white,
        const Color(0xFFF2F2F2),
        Colors.black,
        const Color(0xFF1C1B1F),
        const Color(0xFF777777),
      ]) {
        final c = accessibleAlertColor(const Color(0xFFFF3B30), bg);
        expect(contrastRatio(c, bg), greaterThanOrEqualTo(4.5), reason: '$bg');
      }
    });
  });
}

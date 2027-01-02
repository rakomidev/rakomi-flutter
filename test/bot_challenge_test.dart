// Bot challenge (Cloudflare Turnstile): the token on the wire, the refusal as a
// typed error, the configuration read, and the pre-built form.

import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';
import 'package:rakomi_flutter/src/internal/turnstile.dart';

import 'helpers/fake_adapter.dart';

const String _api = 'https://api.test.io';
const String _login = '/v1/auth/login';
const String _register = '/v1/auth/register';
const String _config = '/v1/auth/config';

class _Storage implements JwksStorage {
  final Map<String, String> _m = {};
  @override
  Future<String?> readKey(String key) async => _m[key];
  @override
  Future<void> writeKey(String key, String value) async => _m[key] = value;
  @override
  Future<void> deleteKey(String key) async => _m.remove(key);
}

typedef _Handler = http.Response Function(http.Request r);

http.Response _json(Object body, [int status = 200]) => http.Response(
  jsonEncode(body),
  status,
  headers: <String, String>{'content-type': 'application/json'},
);

http.Response _required([String siteKey = '0xSITE']) => _json(<String, Object?>{
  'bot_challenge_required': true,
  'bot_challenge_site_key': siteKey,
});

http.Response _refused(String code, [int status = 400]) =>
    _json(<String, Object?>{'code': code}, status);

class _Server {
  _Server(this.handlers) {
    adapter.mockClient = http_test.MockClient((r) async {
      requests.add(r);
      // As the API: no key, no answer.
      if (r.headers['X-API-Key'] != 'pk_test') {
        return _refused('auth/missing_api_key', 401);
      }
      return handlers[r.url.path]?.call(r) ?? http.Response('{}', 200);
    });
  }

  final Map<String, _Handler> handlers;
  final FakeRakomiNativeAdapter adapter = FakeRakomiNativeAdapter();
  final List<http.Request> requests = <http.Request>[];

  List<Map<String, Object?>> bodies(String path) => <Map<String, Object?>>[
    for (final r in requests)
      if (r.url.path == path) jsonDecode(r.body) as Map<String, Object?>,
  ];

  int count(String path) => requests.where((r) => r.url.path == path).length;

  RakomiAuth auth() => RakomiAuth(
    tenantId: 'acme',
    publishableKey: 'pk_test',
    apiBaseUrl: _api,
    issuer: 'https://api.rakomi.test',
    audience: 'pk_test',
    adapter: adapter,
    jwksCache: JwksCache(
      tenantId: 'acme',
      jwksUrl: Uri.parse('$_api/.well-known/jwks.json'),
      storage: _Storage(),
      httpClient: adapter.mockClient,
    ),
  );

  Widget app({BotChallengeTokenProvider? provider}) => MaterialApp(
    home: RakomiProvider(
      publishableKey: 'pk_test',
      issuer: 'https://api.rakomi.test',
      apiBaseUrl: _api,
      jwksUrl: Uri.parse('$_api/.well-known/jwks.json'),
      redirectUri: 'com.rakomi.test://callback',
      adapter: adapter,
      child: Scaffold(body: RakomiSignInForm(turnstileTokenProvider: provider)),
    ),
  );
}

SdkError _error(AuthState s) => (s as AuthStateError).error;

/// Stands in for the web widget and records how the form drives it.
class _Widget {
  final List<int> attempts = <int>[];
  String? siteKey;
  BotChallengeAction? action;
  late ValueChanged<String?> onToken;
  late VoidCallback onUnavailable;

  Widget build({
    required String siteKey,
    required BotChallengeAction action,
    required int attempt,
    required ValueChanged<String?> onToken,
    required VoidCallback onUnavailable,
  }) {
    this.siteKey = siteKey;
    this.action = action;
    this.onToken = onToken;
    this.onUnavailable = onUnavailable;
    if (attempts.isEmpty || attempts.last != attempt) attempts.add(attempt);
    return const SizedBox(key: Key('turnstile'), width: 300, height: 65);
  }
}

final Finder _submit = find.widgetWithText(ElevatedButton, 'Sign in');

bool _enabled(WidgetTester tester) =>
    tester.widget<ElevatedButton>(_submit).onPressed != null;

Future<void> _open(WidgetTester tester, Widget app) async {
  await tester.pumpWidget(app);
  await tester.pumpAndSettle(const Duration(seconds: 1));
  await tester.enterText(find.widgetWithText(TextField, 'Email'), 'a@b.test');
  await tester.enterText(find.widgetWithText(TextField, 'Password'), 'pw');
  await tester.pump();
}

Future<void> _tapSubmit(WidgetTester tester) async {
  await tester.ensureVisible(_submit);
  await tester.tap(_submit);
  await tester.pumpAndSettle();
}

void main() {
  group('RakomiAuth', () {
    test('sign-in and sign-up send turnstile_token only when given', () async {
      final s = _Server({_login: (_) => _json({}, 401)});
      final auth = s.auth();
      await auth.signIn(email: 'a@b.test', password: 'pw');
      await auth.signIn(
        email: 'a@b.test',
        password: 'pw',
        turnstileToken: 'tok-login',
      );
      await auth.signUp(email: 'a@b.test', password: 'pw', consent: true);
      await auth.signUp(
        email: 'a@b.test',
        password: 'pw',
        consent: true,
        turnstileToken: 'tok-register',
      );
      expect(s.bodies(_login).first.containsKey('turnstile_token'), isFalse);
      expect(s.bodies(_login).last['turnstile_token'], 'tok-login');
      expect(s.bodies(_register).first.containsKey('turnstile_token'), isFalse);
      expect(s.bodies(_register).last['turnstile_token'], 'tok-register');
    });

    for (final (code, status, reason) in <(String, int, SdkErrorReason)>[
      ('bot/challenge_required', 400, SdkErrorReason.challengeMissing),
      ('bot/challenge_failed', 400, SdkErrorReason.challengeInvalid),
      ('bot/challenge_unavailable', 503, SdkErrorReason.challengeUnavailable),
    ]) {
      test('$code is botChallengeFailed on sign-in and sign-up', () async {
        final s = _Server({
          _login: (_) => _refused(code, status),
          _register: (_) => _refused(code, status),
        });
        final auth = s.auth();
        for (final state in <AuthState>[
          await auth.signIn(email: 'a@b.test', password: 'pw'),
          await auth.signUp(email: 'a@b.test', password: 'pw', consent: true),
        ]) {
          expect(_error(state).code, SdkErrorCode.botChallengeFailed);
          expect(_error(state).reason, reason);
          expect(_error(state).httpStatus, status);
        }
      });
    }

    test('another refusal, or no JSON, keeps its error', () async {
      for (final answer in <http.Response>[
        _refused('validation/invalid_request'),
        http.Response('<html>', 502),
        _json(<Object>[]),
      ]) {
        final s = _Server({_register: (_) => answer});
        final state = await s.auth().signUp(
          email: 'a@b.test',
          password: 'pw',
          consent: true,
        );
        expect(_error(state).code, isNot(SdkErrorCode.botChallengeFailed));
      }
    });

    test('botChallenge reads the configuration and keeps it', () async {
      var answer = _required();
      final s = _Server({_config: (_) => answer});
      final auth = s.auth();
      expect((await auth.botChallenge())?.siteKey, '0xSITE');
      answer = _json(<String, Object?>{'bot_challenge_required': false});
      expect((await auth.botChallenge())?.siteKey, '0xSITE');
      expect(s.count(_config), 1);
      expect(await auth.botChallenge(refresh: true), isNull);
      expect(s.count(_config), 2);
    });

    test(
      'botChallenge is null for an unusable answer, and asks again',
      () async {
        for (final answer in <http.Response>[
          http.Response('down', 503),
          http.Response('<html>', 200),
        ]) {
          final s = _Server({_config: (_) => answer});
          final auth = s.auth();
          expect(await auth.botChallenge(), isNull);
          expect(await auth.botChallenge(), isNull);
          expect(s.count(_config), 2);
        }
        for (final siteKey in <String>['', '"><script>', 'a' * 129]) {
          final s = _Server({_config: (_) => _required(siteKey)});
          expect(await s.auth().botChallenge(), isNull);
        }
      },
    );
  });

  group('RakomiSignInForm with a widget', () {
    late _Widget turnstile;
    setUp(() {
      turnstile = _Widget();
      debugSetTurnstileBuilder(turnstile.build);
    });
    tearDown(() => debugSetTurnstileBuilder(null));

    testWidgets('no challenge required: no widget, submit enabled', (
      tester,
    ) async {
      final s = _Server({
        _config: (_) => _json({'bot_challenge_required': false}),
      });
      await _open(tester, s.app());
      expect(s.count(_config), 1);
      expect(find.byKey(const Key('turnstile')), findsNothing);
      expect(_enabled(tester), isTrue);
    });

    testWidgets(
      'submit waits for the token, sends it, then asks for a new one',
      (tester) async {
        final s = _Server({
          _config: (_) => _required(),
          _login: (_) => _json({}, 401),
        });
        await _open(tester, s.app());
        expect(turnstile.siteKey, '0xSITE');
        expect(turnstile.action, BotChallengeAction.login);
        expect(_enabled(tester), isFalse);
        // The keyboard's "done" is held back too.
        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pumpAndSettle();
        expect(s.count(_login), 0);

        turnstile.onToken('tok-1');
        await tester.pump();
        expect(_enabled(tester), isTrue);
        await _tapSubmit(tester);
        expect(s.bodies(_login).single['turnstile_token'], 'tok-1');
        expect(find.text('Invalid email or password.'), findsOneWidget);
        expect(turnstile.attempts, <int>[0, 1]);
        expect(_enabled(tester), isFalse);
      },
    );

    testWidgets('an expired token disables submit again', (tester) async {
      final s = _Server({_config: (_) => _required()});
      await _open(tester, s.app());
      turnstile.onToken('tok-1');
      await tester.pump();
      turnstile.onToken(null);
      await tester.pump();
      expect(_enabled(tester), isFalse);
    });

    testWidgets('a widget that cannot run leaves the decision to the server', (
      tester,
    ) async {
      final s = _Server({
        _config: (_) => _required(),
        _login: (_) => _refused('bot/challenge_required'),
      });
      await _open(tester, s.app());
      turnstile.onUnavailable();
      await tester.pump();
      expect(_enabled(tester), isTrue);
      await _tapSubmit(tester);
      expect(
        find.text('The security check did not go through. Please try again.'),
        findsOneWidget,
      );
      expect(turnstile.attempts.last, 1);
    });

    testWidgets(
      'a challenge turned on after the form opened shows the widget',
      (tester) async {
        var on = false;
        final s = _Server({
          _config: (_) =>
              on ? _required() : _json({'bot_challenge_required': false}),
          _login: (_) => _refused('bot/challenge_required'),
        });
        await _open(tester, s.app());
        on = true;
        await _tapSubmit(tester);
        expect(find.byKey(const Key('turnstile')), findsOneWidget);
        expect(_enabled(tester), isFalse);
      },
    );

    testWidgets('an app-supplied provider replaces the widget', (tester) async {
      final asked = <BotChallengeAction>[];
      final s = _Server({
        _config: (_) => _required(),
        _login: (_) => _refused('bot/challenge_unavailable', 503),
      });
      await _open(
        tester,
        s.app(
          provider: (action) {
            asked.add(action);
            return 'tok-app-${asked.length}';
          },
        ),
      );
      expect(find.byKey(const Key('turnstile')), findsNothing);
      expect(s.count(_config), 0);
      await _tapSubmit(tester);
      await _tapSubmit(tester);
      expect(asked, <BotChallengeAction>[
        BotChallengeAction.login,
        BotChallengeAction.login,
      ]);
      expect(s.bodies(_login).map((b) => b['turnstile_token']), <String>[
        'tok-app-1',
        'tok-app-2',
      ]);
      expect(
        find.text(
          'The security check is not available right now. Try again in a moment.',
        ),
        findsOneWidget,
      );
    });
  });

  testWidgets('a provider that throws sends no token and does not hang', (
    tester,
  ) async {
    final s = _Server({_login: (_) => _refused('bot/challenge_required')});
    await _open(tester, s.app(provider: (_) => throw StateError('closed')));
    await _tapSubmit(tester);
    expect(s.bodies(_login).single.containsKey('turnstile_token'), isFalse);
    expect(_enabled(tester), isTrue);
  });

  testWidgets(
    'no widget on this platform: the configuration is not read',
    (tester) async {
      final s = _Server({_config: (_) => _required()});
      await _open(tester, s.app());
      expect(s.count(_config), 0);
      expect(_enabled(tester), isTrue);
    },
    skip: turnstileBuilder() != null,
  );
}

import 'dart:convert';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/storage_keys.dart'
    show magicLinkPendingKey, refreshTokenKey, userKey;

import 'helpers/fake_adapter.dart';
import 'helpers/test_rsa_key.dart';

const String _api = 'https://api.test.io';
const String _issuer = 'https://api.rakomi.test';
const String _audience = 'pk_test_demo';
const String _tenant = 'pk_test';
const String _landing = 'https://app.example.com/auth/magic';
const String _verify = '/v1/auth/magic-link/verify';
const String _victim = 'john@example.com';
const String _attacker = 'mallory@example.com';

/// The device secret of a request record a test writes itself (register row
/// magic-link-server-side-device-binding: a record without one is no request).
const String _seededSecret = 'SeededDeviceSecretSeededDeviceSecretSeedSec';

String _accessToken(String email, {String sub = 'usr_001'}) {
  final now = DateTime.now().toUtc();
  return djw
      .JWT(
        <String, Object?>{
          'iss': _issuer,
          'aud': _audience,
          'sub': sub,
          'email': email,
          'iat': now.millisecondsSinceEpoch ~/ 1000,
          'exp':
              now.add(const Duration(minutes: 15)).millisecondsSinceEpoch ~/
              1000,
        },
        header: <String, Object?>{'alg': 'RS256', 'typ': 'at+jwt', 'kid': 'k1'},
      )
      .sign(testRsaPrivateKey(), algorithm: djw.JWTAlgorithm.RS256);
}

http.Response _json(Object body, [int status = 200]) => http.Response(
  jsonEncode(body),
  status,
  headers: <String, String>{'content-type': 'application/json'},
);

http.Response _tokens(String email, {String sub = 'usr_001'}) =>
    _json(<String, Object?>{
      'next_step': 'authenticated',
      'access_token': _accessToken(email, sub: sub),
      'refresh_token': 'v1.refresh.$sub',
      'expires_in': 900,
      'token_type': 'Bearer',
    });

/// `RakomiProvider(magicLinkLandingUrl:)` completes a sign-in link that opens
/// the app — only a link this device asked for, only for the address it was
/// asked for, and never over a session of another account.
void main() {
  late FakeRakomiNativeAdapter adapter;
  late List<http.Request> requests;

  /// The answer of the verify endpoint; default: tokens for the victim.
  late http.Response Function(http.Request) verifyAnswer;

  /// The answer of the second-factor endpoint; default: tokens for the victim.
  late http.Response Function(http.Request) mfaAnswer;

  /// The answer of the refresh endpoint (cold-start restore).
  late http.Response Function(http.Request) refreshAnswer;

  setUp(() {
    adapter = FakeRakomiNativeAdapter();
    requests = <http.Request>[];
    verifyAnswer = (r) => _tokens(_victim);
    mfaAnswer = (r) => _tokens(_victim);
    refreshAnswer = (r) => _tokens(_victim);
    adapter.mockClient = http_test.MockClient((r) async {
      requests.add(r);
      switch (r.url.path) {
        case '/.well-known/jwks.json':
          return http.Response(testJwksBody(), 200);
        case _verify:
          return verifyAnswer(r);
        case '/v1/auth/mfa/verify-login':
          return mfaAnswer(r);
        case '/v1/auth/refresh':
          return refreshAnswer(r);
        case '/v1/auth/login':
          return _tokens(_victim);
        case '/v1/auth/me':
          return _json(<String, Object?>{'id': 'usr_001', 'email': _victim});
      }
      return _json(<String, Object?>{});
    });
  });

  Widget app({
    String? landing = _landing,
    Future<bool> Function(User to)? confirmAccountSwitch,
  }) => RakomiProvider(
    publishableKey: _tenant,
    issuer: _issuer,
    audience: _audience,
    apiBaseUrl: _api,
    jwksUrl: Uri.parse('$_api/.well-known/jwks.json'),
    redirectUri: 'com.rakomi.test://callback',
    magicLinkLandingUrl: landing,
    confirmAccountSwitch: confirmAccountSwitch,
    adapter: adapter,
    child: const SizedBox.shrink(),
  );

  RakomiAuth authOf(WidgetTester tester) =>
      RakomiProvider.of(tester.element(find.byType(SizedBox)));

  /// The tokens posted to the verify endpoint, in order, as `{"token":…}`.
  /// Each verify also presents the request's device secret (register row
  /// magic-link-server-side-device-binding), asserted here once for all.
  List<String> verified() =>
      requests.where((r) => r.url.path == _verify).map((r) {
        final body = jsonDecode(r.body) as Map<String, Object?>;
        expect(body.keys.toSet(), {'token', 'device_secret'});
        expect(body['device_secret'], matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
        return jsonEncode(<String, Object?>{'token': body['token']});
      }).toList();

  Future<RakomiAuth> mount(
    WidgetTester tester, {
    String? landing = _landing,
    Future<bool> Function(User to)? confirmAccountSwitch,
  }) async {
    await tester.pumpWidget(
      app(landing: landing, confirmAccountSwitch: confirmAccountSwitch),
    );
    await tester.pumpAndSettle();
    return authOf(tester);
  }

  Future<void> open(WidgetTester tester, String link) async {
    adapter.simulateDeepLink(Uri.parse(link));
    await tester.pumpAndSettle();
  }

  testWidgets('success: the requested link signs in (AuthStateAuthenticated)', (
    tester,
  ) async {
    final auth = await mount(tester);
    await auth.signInWithMagicLink(_victim);
    await open(tester, '$_landing?token=ml_1&tenant_id=t');
    expect(verified(), <String>['{"token":"ml_1"}']);
    expect(auth.authState, isA<AuthStateAuthenticated>());
    expect((auth.authState as AuthStateAuthenticated).user.email, _victim);
  });

  testWidgets('a link this device never asked for is not sent and changes '
      'nothing', (tester) async {
    final auth = await mount(tester);
    final before = auth.authState;
    await open(tester, '$_landing?token=ml_attacker');
    expect(verified(), isEmpty);
    expect(auth.authState, same(before));
  });

  testWidgets('a signed-in user who never asked for a link keeps the session '
      '(no login CSRF)', (tester) async {
    final auth = await mount(tester);
    await auth.signIn(email: _victim, password: 'correct-password');
    await tester.pumpAndSettle();
    expect(auth.authState, isA<AuthStateAuthenticated>());
    verifyAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
    await open(tester, '$_landing?token=ml_attacker');
    expect(verified(), isEmpty);
    expect((auth.authState as AuthStateAuthenticated).user.email, _victim);
    expect(
      await adapter.storageRead(refreshTokenKey(_tenant)),
      'v1.refresh.usr_001',
    );
  });

  testWidgets('a link for another account than the one asked for is refused '
      'and its tokens are ended, never stored (session swap)', (tester) async {
    final auth = await mount(tester);
    await auth.signInWithMagicLink(_victim);
    verifyAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
    final states = <AuthState>[];
    final sub = auth.authStateChanges.listen(states.add);
    await open(tester, '$_landing?token=ml_attacker');
    sub.cancel(); // not awaited: the cancel future belongs to the root zone
    expect(verified(), hasLength(1));
    expect(states.whereType<AuthStateAuthenticated>(), isEmpty);
    expect(auth.authState, isNot(isA<AuthStateAuthenticated>()));
    expect(await adapter.storageRead(refreshTokenKey(_tenant)), isNull);
    // The unused tokens were ended at the server.
    expect(requests.where((r) => r.url.path == '/v1/auth/logout'), isNotEmpty);
  });

  testWidgets('a session of another account is not swapped by a link, even '
      'one this device asked for, unless the app confirms', (tester) async {
    final auth = await mount(tester);
    await auth.signIn(email: _victim, password: 'correct-password');
    await tester.pumpAndSettle();
    await auth.signInWithMagicLink(_attacker);
    verifyAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
    await open(tester, '$_landing?token=ml_other');
    expect(verified(), hasLength(1));
    expect((auth.authState as AuthStateAuthenticated).user.email, _victim);
    expect(
      await adapter.storageRead(refreshTokenKey(_tenant)),
      'v1.refresh.usr_001',
    );
    expect(requests.where((r) => r.url.path == '/v1/auth/logout'), isNotEmpty);
  });

  testWidgets('confirmAccountSwitch returning true switches the account', (
    tester,
  ) async {
    final asked = <String>[];
    final auth = await mount(
      tester,
      confirmAccountSwitch: (to) async {
        asked.add(to.email);
        return true;
      },
    );
    await auth.signIn(email: _victim, password: 'correct-password');
    await tester.pumpAndSettle();
    await auth.signInWithMagicLink(_attacker);
    verifyAnswer = (r) => _tokens(_attacker, sub: 'usr_other');
    await open(tester, '$_landing?token=ml_other');
    expect(asked, <String>[_attacker]);
    expect(
      await adapter.storageRead(refreshTokenKey(_tenant)),
      'v1.refresh.usr_other',
    );
  });

  testWidgets('refusals carry MAGIC_LINK_REFUSED and the reason', (
    tester,
  ) async {
    final auth = await mount(tester);
    Future<SdkErrorReason> reason() async {
      final s = await auth.verifyMagicLink('ml_x');
      final e = (s as AuthStateError).error;
      expect(e.code, SdkErrorCode.magicLinkRefused);
      expect(e.code.wire, 'MAGIC_LINK_REFUSED');
      return e.reason;
    }

    expect(await reason(), SdkErrorReason.notRequested);
    await adapter.storageWrite(
      magicLinkPendingKey(_tenant),
      jsonEncode(<String, Object?>{
        'email': _victim,
        'secret': _seededSecret,
        'at': DateTime.now()
            .subtract(const Duration(minutes: 16))
            .millisecondsSinceEpoch,
      }),
    );
    expect(await reason(), SdkErrorReason.requestExpired);
    expect(verified(), isEmpty);
    await auth.signInWithMagicLink(_victim);
    verifyAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
    expect(await reason(), SdkErrorReason.otherAccount);
    expect(
      SdkErrorReason.accountSwitchDeclined.wire,
      'account_switch_declined',
    );
  });

  testWidgets('link_resent restarts the request clock', (tester) async {
    final auth = await mount(tester);
    final old = DateTime.now()
        .subtract(const Duration(minutes: 14))
        .millisecondsSinceEpoch;
    await adapter.storageWrite(
      magicLinkPendingKey(_tenant),
      jsonEncode(<String, Object?>{
        'email': _victim,
        'secret': _seededSecret,
        'at': old,
      }),
    );
    verifyAnswer = (r) => _json(<String, Object?>{
      'next_step': 'link_resent',
      'message': 'A new magic link has been sent',
    });
    await auth.verifyMagicLink('ml_scanned');
    final record =
        jsonDecode((await adapter.storageRead(magicLinkPendingKey(_tenant)))!)
            as Map<String, Object?>;
    expect(record['at'] as int, greaterThan(old));
  });

  testWidgets('the request is remembered in secure storage only, and ends '
      'with the sign-in', (tester) async {
    final auth = await mount(tester);
    await auth.signInWithMagicLink(' John@Example.com ');
    final stored = await adapter.storageRead(magicLinkPendingKey(_tenant));
    expect(stored, isNotNull);
    expect((jsonDecode(stored!) as Map<String, Object?>)['email'], _victim);
    expect(await adapter.markerRead(magicLinkPendingKey(_tenant)), isNull);
    await open(tester, '$_landing?token=ml_1');
    expect(auth.authState, isA<AuthStateAuthenticated>());
    expect(await adapter.storageRead(magicLinkPendingKey(_tenant)), isNull);
    // A second link after the sign-in is not sent.
    await open(tester, '$_landing?token=ml_2');
    expect(verified(), <String>['{"token":"ml_1"}']);
  });

  testWidgets('a request older than the link lifetime does not count', (
    tester,
  ) async {
    await adapter.storageWrite(
      magicLinkPendingKey(_tenant),
      jsonEncode(<String, Object?>{
        'email': _victim,
        'secret': _seededSecret,
        'at': DateTime.now()
            .subtract(const Duration(hours: 2))
            .millisecondsSinceEpoch,
      }),
    );
    await mount(tester);
    await open(tester, '$_landing?token=ml_old');
    expect(verified(), isEmpty);
  });

  testWidgets('neither the token nor the URL reaches events or errors', (
    tester,
  ) async {
    // Built at run time: a literal here reads as a credential to the release tree's secret scan.
    final secret = 'ml_${'s' * 13}';
    final link = '$_landing?token=$secret&tenant_id=t';
    final auth = await mount(tester);
    final events = <AuthEvent>[];
    final states = <AuthState>[];
    final s1 = auth.events.listen(events.add);
    final s2 = auth.authStateChanges.listen(states.add);
    // Not requested (silently ignored), then requested and refused (401).
    await open(tester, link);
    await auth.signInWithMagicLink(_victim);
    verifyAnswer = (r) => _json(<String, Object?>{}, 401);
    await open(tester, link);
    s1.cancel(); // not awaited: the cancel future belongs to the root zone
    s2.cancel(); // not awaited: the cancel future belongs to the root zone
    expect(verified(), hasLength(1));
    final texts = <String>[
      for (final e in events) ...<String>[
        '${e.errorMessage}',
        '${e.metadata}',
        '$e',
      ],
      for (final s in states.whereType<AuthStateError>()) ...<String>[
        '${s.error.errorMessage}',
        '${s.error}',
      ],
    ];
    expect(texts, isNotEmpty);
    for (final t in texts) {
      expect(t, isNot(contains(secret)));
      expect(t, isNot(contains('/auth/magic')));
      expect(t, isNot(contains('token=')));
    }
  });

  for (final failure in <String, http.Response Function(http.Request)>{
    '503': (r) => http.Response('down', 503),
    '429': (r) => http.Response('{}', 429, headers: {'retry-after': '1'}),
    'network': (r) => throw http.ClientException('offline', r.url),
  }.entries) {
    testWidgets('after a ${failure.key} the same link can be tried again', (
      tester,
    ) async {
      final auth = await mount(tester);
      await auth.signInWithMagicLink(_victim);
      verifyAnswer = failure.value;
      await open(tester, '$_landing?token=ml_1');
      verifyAnswer = (r) => _tokens(_victim);
      await open(tester, '$_landing?token=ml_1');
      expect(verified(), hasLength(2));
      expect(auth.authState, isA<AuthStateAuthenticated>());
    });
  }

  testWidgets('a refused (401) link is not sent again', (tester) async {
    final auth = await mount(tester);
    await auth.signInWithMagicLink(_victim);
    verifyAnswer = (r) => _json(<String, Object?>{}, 401);
    await open(tester, '$_landing?token=ml_1');
    await open(tester, '$_landing?token=ml_1');
    expect(verified(), hasLength(1));
  });

  testWidgets('the same link delivered twice is verified once', (tester) async {
    final auth = await mount(tester);
    await auth.signInWithMagicLink(_victim);
    final link = Uri.parse('$_landing?token=ml_1&tenant_id=t');
    adapter.simulateDeepLink(link);
    adapter.simulateDeepLink(link);
    await tester.pumpAndSettle();
    expect(verified(), <String>['{"token":"ml_1"}']);
  });

  testWidgets('links elsewhere, or without a token, are left alone', (
    tester,
  ) async {
    final auth = await mount(tester);
    await auth.signInWithMagicLink(_victim);
    for (final link in <String>[
      'https://evil.example.com/auth/magic?token=ml_1',
      'https://app.example.com/other?token=ml_1',
      'http://app.example.com/auth/magic?token=ml_1',
      'https://app.example.com:8443/auth/magic?token=ml_1',
      'com.rakomi.test://callback?token=ml_1',
      '$_landing?token=',
      _landing,
    ]) {
      adapter.simulateDeepLink(Uri.parse(link));
    }
    await tester.pumpAndSettle();
    expect(verified(), isEmpty);
  });

  testWidgets('without magicLinkLandingUrl no link is verified', (
    tester,
  ) async {
    final auth = await mount(tester, landing: null);
    await auth.signInWithMagicLink(_victim);
    await open(tester, '$_landing?token=ml_1');
    expect(verified(), isEmpty);
  });

  testWidgets('the link that started the app is verified after hydration', (
    tester,
  ) async {
    // The request was made before the app was closed.
    await adapter.storageWrite(
      magicLinkPendingKey(_tenant),
      jsonEncode(<String, Object?>{
        'email': _victim,
        'secret': _seededSecret,
        'at': DateTime.now().millisecondsSinceEpoch,
      }),
    );
    adapter.initialDeepLink = Uri.parse('$_landing?token=ml_cold');
    final auth = await mount(tester);
    expect(verified(), <String>['{"token":"ml_cold"}']);
    // Hydration (no stored session) ran first, the link's result last.
    expect(auth.authState, isA<AuthStateAuthenticated>());
  });

  http.Response mfaChallenge() => _json(<String, Object?>{
    'next_step': 'mfa_verify',
    'mfa_challenge_token': 'mct_link',
    'expires_in': 300,
    'available_methods': <String>['totp'],
  });

  group('a link with a second factor keeps its checks', () {
    testWidgets('the record waits for the second factor and is used up by '
        'its success', (tester) async {
      final auth = await mount(tester);
      await auth.signInWithMagicLink(_victim);
      verifyAnswer = (r) => mfaChallenge();
      await open(tester, '$_landing?token=ml_1');
      expect(
        (auth.authState as AuthStateError).error.code,
        SdkErrorCode.mfaStepUpRequired,
      );
      final s = await auth.verifyMfaImpl('123456', challengeId: 'mct_link');
      expect(s, isA<AuthStateAuthenticated>());
      // Used up: a second link is not sent.
      verifyAnswer = (r) => _tokens(_victim);
      await open(tester, '$_landing?token=ml_2');
      expect(verified(), hasLength(1));
    });

    testWidgets('otherAccount after the second factor: refused, ended, not '
        'stored', (tester) async {
      final auth = await mount(tester);
      await auth.signInWithMagicLink(_victim);
      verifyAnswer = (r) => mfaChallenge();
      await open(tester, '$_landing?token=ml_attacker');
      mfaAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
      final s = await auth.verifyMfaImpl('123456', challengeId: 'mct_link');
      final e = (s as AuthStateError).error;
      expect(e.code, SdkErrorCode.magicLinkRefused);
      expect(e.reason, SdkErrorReason.otherAccount);
      expect(await adapter.storageRead(refreshTokenKey(_tenant)), isNull);
      await tester.pumpAndSettle(); // the logout runs in the background
      expect(
        requests.where((r) => r.url.path == '/v1/auth/logout'),
        isNotEmpty,
      );
    });

    testWidgets('accountSwitchDeclined after the second factor keeps the '
        'signed-in session', (tester) async {
      final auth = await mount(tester);
      await auth.signIn(email: _victim, password: 'correct-password');
      await tester.pumpAndSettle();
      await auth.signInWithMagicLink(_attacker);
      verifyAnswer = (r) => mfaChallenge();
      await open(tester, '$_landing?token=ml_other');
      mfaAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
      final s = await auth.verifyMfaImpl('123456', challengeId: 'mct_link');
      expect(
        (s as AuthStateError).error.reason,
        SdkErrorReason.accountSwitchDeclined,
      );
      expect(
        await adapter.storageRead(refreshTokenKey(_tenant)),
        'v1.refresh.usr_001',
      );
    });

    testWidgets('a failed second factor keeps the binding for another try', (
      tester,
    ) async {
      final auth = await mount(tester);
      await auth.signInWithMagicLink(_victim);
      verifyAnswer = (r) => mfaChallenge();
      await open(tester, '$_landing?token=ml_1');
      mfaAnswer = (r) => _json(<String, Object?>{}, 401);
      await auth.verifyMfaImpl('000000', challengeId: 'mct_link');
      mfaAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
      final s = await auth.verifyMfaImpl('123456', challengeId: 'mct_link');
      expect((s as AuthStateError).error.reason, SdkErrorReason.otherAccount);
    });
  });

  testWidgets('cold start: a stored session of another account is not '
      'replaced by a link, even when its restore fails', (tester) async {
    for (final restore in <http.Response Function(http.Request)>[
      (r) => _tokens(_victim),
      (r) => http.Response('down', 503),
    ]) {
      adapter = FakeRakomiNativeAdapter()..mockClient = adapter.mockClient;
      refreshAnswer = restore;
      await adapter.storageWrite(
        refreshTokenKey(_tenant),
        'v1.refresh.usr_001',
      );
      await adapter.storageWrite(
        userKey(_tenant),
        jsonEncode(<String, Object?>{'sub': 'usr_001', 'email': _victim}),
      );
      await adapter.storageWrite(
        magicLinkPendingKey(_tenant),
        jsonEncode(<String, Object?>{
          'email': _attacker,
          'secret': _seededSecret,
          'at': DateTime.now().millisecondsSinceEpoch,
        }),
      );
      verifyAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
      adapter.initialDeepLink = Uri.parse('$_landing?token=ml_cold');
      await tester.pumpWidget(const SizedBox.shrink());
      await mount(tester);
      final stored = await adapter.storageRead(refreshTokenKey(_tenant));
      expect(stored, isNot('v1.refresh.usr_evil'));
    }
  });

  testWidgets('a hook answering false: accountSwitchDeclined', (tester) async {
    final auth = await mount(tester, confirmAccountSwitch: (to) async => false);
    await auth.signIn(email: _victim, password: 'correct-password');
    await tester.pumpAndSettle();
    await auth.signInWithMagicLink(_attacker);
    verifyAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
    final s = await auth.verifyMagicLink(
      'ml_x',
      confirmAccountSwitch: (to) async => false,
    );
    expect(
      (s as AuthStateError).error.reason,
      SdkErrorReason.accountSwitchDeclined,
    );
  });

  testWidgets('the refused session is ended with its access token as Bearer', (
    tester,
  ) async {
    final auth = await mount(tester);
    await auth.signInWithMagicLink(_victim);
    verifyAnswer = (r) => _tokens(_attacker, sub: 'usr_evil');
    await open(tester, '$_landing?token=ml_attacker');
    final logout = requests.lastWhere((r) => r.url.path == '/v1/auth/logout');
    final bearer = logout.headers['Authorization']!;
    expect(bearer, startsWith('Bearer '));
    final payload =
        jsonDecode(
              utf8.decode(
                base64Url.decode(base64Url.normalize(bearer.split('.')[1])),
              ),
            )
            as Map<String, Object?>;
    expect(payload['sub'], 'usr_evil');
  });

  testWidgets(
    'the request lifetime is 15 minutes, both sides of the boundary',
    (tester) async {
      expect(RakomiAuth.magicLinkRequestLifetime, const Duration(minutes: 15));
      final auth = await mount(tester);
      Future<void> requestedAgo(Duration ago) => adapter.storageWrite(
        magicLinkPendingKey(_tenant),
        jsonEncode(<String, Object?>{
          'email': _victim,
          'secret': _seededSecret,
          'at': DateTime.now().subtract(ago).millisecondsSinceEpoch,
        }),
      );
      await requestedAgo(const Duration(minutes: 15, seconds: 1));
      final late = await auth.verifyMagicLink('ml_late');
      expect(
        (late as AuthStateError).error.reason,
        SdkErrorReason.requestExpired,
      );
      expect(verified(), isEmpty);
      await requestedAgo(const Duration(minutes: 14, seconds: 59));
      expect(
        await auth.verifyMagicLink('ml_ok'),
        isA<AuthStateAuthenticated>(),
      );
    },
  );

  testWidgets('a link refused before any request can be opened again after '
      'a request', (tester) async {
    final auth = await mount(tester);
    await open(tester, '$_landing?token=ml_1'); // notRequested
    await adapter.storageWrite(
      magicLinkPendingKey(_tenant),
      jsonEncode(<String, Object?>{
        'email': _victim,
        'secret': _seededSecret,
        'at': DateTime.now()
            .subtract(const Duration(hours: 1))
            .millisecondsSinceEpoch,
      }),
    );
    await open(tester, '$_landing?token=ml_1'); // requestExpired
    expect(verified(), isEmpty);
    await auth.signInWithMagicLink(_victim);
    await open(tester, '$_landing?token=ml_1');
    expect(verified(), hasLength(1));
    expect(auth.authState, isA<AuthStateAuthenticated>());
  });

  testWidgets('sign-out forgets the request', (tester) async {
    final auth = await mount(tester);
    await auth.signInWithMagicLink(_victim);
    expect(await adapter.storageRead(magicLinkPendingKey(_tenant)), isNotNull);
    await auth.signOut(endBrowserSession: false);
    expect(await adapter.storageRead(magicLinkPendingKey(_tenant)), isNull);
  });

  test('magicLinkLandingUrl must be a claimable https URL', () {
    for (final bad in <String>[
      'http://app.example.com/m',
      'https://localhost/m',
      'https://10.0.0.1/m',
      'https://app.example.com/m?x=1',
      'https://app.example.com/m#f',
      'https://user@app.example.com/m',
      '/relative',
    ]) {
      expect(
        () => RakomiProvider(
          publishableKey: 'pk_test',
          issuer: _issuer,
          redirectUri: 'com.rakomi.test://callback',
          magicLinkLandingUrl: bad,
          child: const SizedBox.shrink(),
        ),
        throwsArgumentError,
        reason: bad,
      );
    }
  });
}

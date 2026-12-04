import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/rakomi_flutter.dart';

import 'helpers/fake_adapter.dart';

/// `RakomiProvider` hands the sign-out settings to the `RakomiAuth` it
/// mounts: the post-logout return URI defaults to the redirect URI, and the
/// end-session wait is the one configured.
void main() {
  Future<RakomiAuth> mount(WidgetTester tester, RakomiProvider p) async {
    RakomiAuth? seen;
    await tester.pumpWidget(
      Directionality(
        textDirection: TextDirection.ltr,
        child: RakomiProvider(
          publishableKey: p.publishableKey,
          issuer: p.issuer,
          redirectUri: p.redirectUri,
          postLogoutRedirectUri: p.postLogoutRedirectUri,
          endSessionTimeout: p.endSessionTimeout,
          adapter: FakeRakomiNativeAdapter(),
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
    return seen!;
  }

  RakomiProvider config({String? postLogout, Duration? timeout}) =>
      RakomiProvider(
        publishableKey: 'pk_test',
        issuer: 'https://api.rakomi.com',
        redirectUri: 'com.example.app:/callback',
        postLogoutRedirectUri: postLogout,
        endSessionTimeout: timeout ?? const Duration(seconds: 30),
        child: const SizedBox(),
      );

  testWidgets('postLogoutRedirectUri defaults to redirectUri', (t) async {
    final auth = await mount(t, config());
    expect(auth.postLogoutRedirectUri, 'com.example.app:/callback');
    expect(auth.endSessionTimeout, const Duration(seconds: 30));
  });

  testWidgets('a configured postLogoutRedirectUri and endSessionTimeout are '
      'used', (t) async {
    final auth = await mount(
      t,
      config(
        postLogout: 'com.example.app:/signed-out',
        timeout: const Duration(seconds: 5),
      ),
    );
    expect(auth.postLogoutRedirectUri, 'com.example.app:/signed-out');
    expect(auth.endSessionTimeout, const Duration(seconds: 5));
  });

  test('a postLogoutRedirectUri a native app cannot receive is refused', () {
    for (final uri in <String>[
      'http://app.example.com/signed-out',
      'https:///example.com/signed-out',
      'https://bücher.example/signed-out',
    ]) {
      expect(
        () => config(postLogout: uri),
        throwsA(isA<ArgumentError>()),
        reason: uri,
      );
    }
  });
}

// The redirect URI shape rules, over the same table as the JavaScript and
// Swift SDKs and the server's registration check.

import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/oauth/redirect_uri_shape.dart';

void main() {
  const accepted = <String>[
    'https://app.example.com/cb',
    'http://127.0.0.1:51234/cb',
    'http://[::1]/cb',
    'http://localhost:3000/cb',
    'com.cre8eve.forkhub:/logout',
    'com.example.app://callback',
    'Com.Example.App:/cb',
    'com.applesauce.app:/cb',
    'com.googleusercontent.apps.123-abc:/oauth2redirect',
    'msauth.com.example.app://auth',
    'org.example.windows:/cb',
  ];

  const refused = <String>[
    'not a url',
    'https://app.example.com/cb#x',
    'com.example.app:/cb#x',
    'https://*.example.com/cb',
    'http://app.example.com/cb',
    'http://127.0.0.2/cb',
    'myapp:/cb',
    'myapp:',
    'myapp://callback',
    'javascript:alert(1)',
    'data:text/html,x',
    'file:///etc/passwd',
    'com.example.app://',
    'com.example.app:/',
    'microsoft.windows.camera:/x',
    'Microsoft.Windows.Camera:/x',
    'microsoft.windows.photos.crop:/x',
    'com.microsoft.edge:/x',
    'windows.immersivecontrolpanel:/x',
    'ms-settings.display:/x',
    'com.apple.mobilenotes:/x',
    'x-apple.systempreferences:/x',
    'x-apple-reminderkit.x:/x',
    'com.google.android.gm:/x',
    'android.intent.action:/x',
    'android-app.example:/x',
    'org.chromium.chrome:/x',
    'org.mozilla.firefox:/x',
  ];

  // Look-alike loopback hosts: a loopback literal as a label prefix of
  // another host is no loopback host.
  const lookAlikeLoopback = <String>[
    'http://127.0.0.1@evil.example/cb',
    'http://localhost@evil.example/cb',
    'http://localhost./cb',
    'http://127.0.0.1.evil.com/cb',
    'http://localhost.evil.com/cb',
    'http://[::1].evil/cb',
    'http://[::ffff:127.0.0.1]/cb',
    'http://127.0.0.1.evil.example/cb',
    'http://localhost.evil/cb',
  ];

  group('redirectUriShapeError', () {
    for (final uri in accepted) {
      test('accepts $uri', () => expect(redirectUriShapeError(uri), isNull));
    }
    for (final uri in refused) {
      test('refuses $uri', () => expect(redirectUriShapeError(uri), isNotNull));
    }

    for (final uri in lookAlikeLoopback) {
      test(
        'refuses look-alike loopback $uri',
        () => expect(redirectUriShapeError(uri), isNotNull),
      );
    }

    // Every listed vendor namespace and handler prefix, not a hand table.
    test('every listed vendor namespace and prefix is refused', () {
      expect(kPlatformSchemeNamespaces, isNotEmpty);
      expect(kPlatformSchemeLabelPrefixes, isNotEmpty);
      for (final ns in kPlatformSchemeNamespaces) {
        expect(isPlatformReservedScheme(ns), isTrue, reason: ns);
        expect(
          redirectUriShapeError('$ns.app:/x'),
          contains('vendor'),
          reason: ns,
        );
        expect(redirectUriShapeError('com.example.$ns:/x'), isNull, reason: ns);
      }
      for (final prefix in kPlatformSchemeLabelPrefixes) {
        expect(
          redirectUriShapeError('${prefix}x.example:/x'),
          contains('vendor'),
          reason: prefix,
        );
      }
    });

    group('redirectMatches', () {
      final custom = Uri.parse('com.example.app:/callback');
      final https = Uri.parse('https://app.example.com/oauth/callback');
      for (final (raw, redirect, expected) in <(String, Uri, bool)>[
        ('com.example.app:/callback?code=c', custom, true),
        ('COM.EXAMPLE.APP:/callback?code=c', custom, true),
        ('https://APP.example.com/oauth/callback?code=c', https, true),
        ('com.example.app:/other?code=c', custom, false),
        ('com.example.app://evil/callback', custom, false),
        ('com.example.other:/callback', custom, false),
        ('https://evil.example/oauth/callback', https, false),
        ('https://app.example.com/oauth/callback/x', https, false),
        ('https://app.example.com:8443/oauth/callback', https, false),
        ('https://user@app.example.com/oauth/callback', https, false),
        ('http://app.example.com/oauth/callback', https, false),
      ]) {
        test('$raw → $expected', () {
          expect(redirectMatches(Uri.parse(raw), redirect), expected);
        });
      }
    });

    group('callbackMatches (the URL as the browser returned it)', () {
      final custom = Uri.parse('com.example.app://cb/x');
      final https = Uri.parse('https://app.example.com/oauth/callback');
      for (final (raw, redirect, expected) in <(String, Uri, bool)>[
        ('com.example.app://cb/x?code=c', custom, true),
        ('https://app.example.com/oauth/callback?code=c', https, true),
        // An empty user information is dropped by `Uri`, not here.
        ('com.example.app://@cb/x?code=c', custom, false),
        ('https://@app.example.com/oauth/callback', https, false),
        ('https://app.example.com\\@evil/oauth/callback', https, false),
        // `://` and `@` in the response are not the authority.
        (
          'https://app.example.com/oauth/callback?next=https://a@b',
          https,
          true,
        ),
      ]) {
        test('$raw → $expected', () {
          expect(callbackMatches(raw, redirect), expected);
        });
      }
    });

    test('a platform vendor scheme names the vendor rule', () {
      expect(
        redirectUriShapeError('microsoft.windows.camera:/x'),
        contains('vendor'),
      );
    });

    test('the platform vendor rule is case-insensitive', () {
      expect(isPlatformReservedScheme('Microsoft.Windows.Camera'), isTrue);
      expect(isPlatformReservedScheme('MS-Settings'), isTrue);
      expect(isPlatformReservedScheme('Com.Example.App'), isFalse);
    });

    test('a bare scheme names the reverse-DNS rule', () {
      expect(redirectUriShapeError('myapp:'), contains('reverse-DNS'));
    });

    test('every deny-set scheme is dotless and refused', () {
      for (final scheme in kPrivateUseSchemeDenylist) {
        expect(scheme.contains('.'), isFalse, reason: scheme);
        expect(redirectUriShapeError('$scheme:/x'), isNotNull, reason: scheme);
      }
    });
  });
}

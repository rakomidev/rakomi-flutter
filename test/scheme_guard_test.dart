import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/oauth/social_auth.dart';

void main() {
  group('redirectUri scheme guard', () {
    for (final uri in <String>[
      'javascript:alert(1)',
      'data:text/html,<x>',
      'file:///etc/passwd',
      'vbscript:msgbox',
      'about:blank',
    ]) {
      test('rejects $uri on every platform', () {
        expect(nativeRedirectUriError(uri, isWeb: false), isNotNull);
        expect(nativeRedirectUriError(uri, isWeb: true), isNotNull);
      });
    }

    test('accepts a reverse-DNS custom scheme on mobile', () {
      expect(
        nativeRedirectUriError('com.example.myapp://callback', isWeb: false),
        isNull,
      );
    });

    // RFC 8252 §7.2: a claimed https redirect (App Links / Universal Links).
    test('accepts a claimed https URI on mobile', () {
      expect(
        nativeRedirectUriError(
          'https://app.example.com/oauth/callback',
          isWeb: false,
        ),
        isNull,
      );
    });

    for (final uri in <String>[
      'http://app.example.com/callback',
      'http://127.0.0.1:8080/callback',
      'https://localhost/callback',
      'https://127.0.0.1/callback',
      'https://[::1]/callback',
      'https://user:pw@app.example.com/callback',
    ]) {
      test('rejects $uri on mobile', () {
        expect(nativeRedirectUriError(uri, isWeb: false), isNotNull);
      });
    }
  });
}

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
      // A domain an app can claim: a dotted DNS name on the default port.
      'https://app.example.com:8443/callback',
      'https://app.example.com:443/callback',
      'https://intranet/callback',
      'https://localhost./callback',
      'https://app.localhost/callback',
      'https://10.0.0.1/callback',
      'https://[2001:db8::1]/callback',
      'https://-app.example.com/callback',
      // Look-alikes: the host is the part after the user information.
      'https://127.0.0.1@evil.example/callback',
      'https://app.example.com@evil.example/callback',
      'https://app.example.com:@evil.example/callback',
      'https://evil.example\\@app.example.com/callback',
      // The authority as written: none, an empty user information, a host
      // that is not the ASCII (A-label) form of the name.
      'https:///example.com/cb',
      'https:example.com/cb',
      'https://@example.com/cb',
      'https://bücher.example/cb',
      'https://b%C3%BCcher.example/cb',
    ]) {
      test('rejects $uri on mobile', () {
        expect(nativeRedirectUriError(uri, isWeb: false), isNotNull);
      });
    }

    for (final uri in <String>[
      'https://xn--bcher-kva.example/cb',
      'https://EXAMPLE.com/cb',
      'HTTPS://app.example.com/cb',
    ]) {
      test('accepts $uri on mobile', () {
        expect(nativeRedirectUriError(uri, isWeb: false), isNull);
      });
    }

    test('accepts a claimable https name with a trailing root dot', () {
      expect(
        nativeRedirectUriError('https://app.example.com./cb', isWeb: false),
        isNull,
      );
    });

    group('isClaimableDnsName', () {
      for (final host in <String>['app.example.com', 'A-1.Example.co.uk']) {
        test('accepts $host', () => expect(isClaimableDnsName(host), isTrue));
      }
      for (final host in <String>[
        'localhost',
        'a.localhost',
        'intranet',
        '127.0.0.1',
        '::1',
        '',
        'a..b',
        'a.b-',
        'ünï.example',
      ]) {
        test(
          'refuses "$host"',
          () => expect(isClaimableDnsName(host), isFalse),
        );
      }
    });
  });
}

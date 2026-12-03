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
  ];

  group('redirectUriShapeError', () {
    for (final uri in accepted) {
      test('accepts $uri', () => expect(redirectUriShapeError(uri), isNull));
    }
    for (final uri in refused) {
      test('refuses $uri', () => expect(redirectUriShapeError(uri), isNotNull));
    }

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

// How `AuthenticationRequest` splits `prompt` and `acrValues` into values.

import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/oauth/authentication_request.dart';

void main() {
  test('canonicalResource gives the form an access token carries in aud', () {
    expect(
      AuthenticationRequest.canonicalResource('HTTPS://API.Example.COM:443'),
      'https://api.example.com/',
    );
    expect(
      AuthenticationRequest.canonicalResource('https://api.example.com./v1/'),
      'https://api.example.com/v1',
    );
    expect(
      AuthenticationRequest.canonicalResource(
        'https://api.example.com:8443/v1',
      ),
      'https://api.example.com:8443/v1',
    );
    for (final refused in <String>[
      'http://api.example.com',
      'https://api.example.com/v1#frag',
      'https://api.example.com/v1?x=1',
      'https://api.example.com/v1?',
      'https://user:pw@api.example.com',
      'api.example.com',
      '',
    ]) {
      expect(
        AuthenticationRequest.canonicalResource(refused),
        isNull,
        reason: refused,
      );
    }
  });

  test('resource is a parameter when valid and resource_invalid otherwise', () {
    expect(
      const AuthenticationRequest(
        resource: 'https://API.example.com/v1/',
      ).toParameters(),
      {'resource': 'https://api.example.com/v1'},
    );
    const bad = AuthenticationRequest(resource: 'http://api.example.com');
    expect(bad.invalidReason, 'resource_invalid');
    expect(bad.toParameters(), isNull);
  });

  test(
    'values are separated by exactly the characters JavaScript \\s matches',
    () {
      // WhiteSpace and LineTerminator of ECMAScript: the list the JavaScript,
      // Kotlin and Swift SDKs test their split against.
      final whitespace = <int>{
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, //
        for (var code = 0x2000; code <= 0x200A; code++) code,
        0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF,
      };
      for (var code = 0; code <= 0xFFFF; code++) {
        final c = String.fromCharCode(code);
        final label =
            'U+${code.toRadixString(16).toUpperCase().padLeft(4, '0')}';
        final sent = AuthenticationRequest(
          acrValues: ['aal2${c}aal1'],
          prompt: 'login${c}consent',
        ).toParameters();
        if (whitespace.contains(code)) {
          expect(sent?['prompt'], 'login consent', reason: label);
          expect(sent?['acr_values'], 'aal2 aal1', reason: label);
        } else {
          expect(sent?['prompt'], 'login${c}consent', reason: label);
          expect(sent?['acr_values'], 'aal2${c}aal1', reason: label);
        }
      }
      // U+FEFF separates, U+0085 does not: none with U+0085 is one unknown
      // value, not none with another.
      expect(
        const AuthenticationRequest(prompt: 'none\uFEFFlogin').invalidReason,
        'prompt_invalid',
      );
      expect(
        const AuthenticationRequest(prompt: 'none\u0085login').invalidReason,
        isNull,
      );
    },
  );
}

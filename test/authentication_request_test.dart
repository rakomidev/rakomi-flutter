// How `AuthenticationRequest` splits `prompt` and `acrValues` into values.

import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/oauth/authentication_request.dart';

void main() {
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

// The shared resource indicator vectors (RFC 8707): the canonical form the SDK
// sends and the values it refuses. The JavaScript SDKs run the same file.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/oauth/authentication_request.dart';

String _text(Object input) {
  if (input is String) return input;
  final map = input as Map<String, dynamic>;
  return (map['prefix'] as String) +
      (map['fill'] as String) * (map['count'] as int);
}

void main() {
  final vectors =
      jsonDecode(
            File('test/fixtures/resource-indicator.json').readAsStringSync(),
          )
          as Map<String, dynamic>;

  group('valid vectors', () {
    for (final v in (vectors['valid'] as List).cast<Map<String, dynamic>>()) {
      test(v['name'] as String, () {
        final input = _text(v['input']! as Object);
        expect(AuthenticationRequest.canonicalResource(input), v['canonical']);
        // idempotent: the canonical form is its own canonical form
        expect(
          AuthenticationRequest.canonicalResource(v['canonical'] as String),
          v['canonical'],
        );
        expect(AuthenticationRequest(resource: input).toParameters(), {
          'resource': v['canonical'],
        });
      });
    }
  });

  group('refused vectors', () {
    for (final v in (vectors['refused'] as List).cast<Map<String, dynamic>>()) {
      test(v['name'] as String, () {
        final input = _text(v['input']! as Object);
        expect(AuthenticationRequest.canonicalResource(input), isNull);
        final request = AuthenticationRequest(resource: input);
        expect(request.invalidReason, 'resource_invalid');
        expect(request.toParameters(), isNull);
      });
    }
  });
}

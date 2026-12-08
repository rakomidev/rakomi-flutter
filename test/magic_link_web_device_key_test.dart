// On the web the magic-link device secret is never stored: it is derived from
// a per-request nonce under a device key the browser keeps and never exposes
// (`MagicLinkDeviceSecrets`), and derived again at verify. These tests drive
// `RakomiAuth` with an in-memory source behind that interface on the Dart VM;
// the Web Crypto / IndexedDB source itself is covered by
// `test/web/magic_link_device_secrets_web_test.dart` (browser platform only).

import 'dart:convert';
import 'dart:math' show Random;

import 'package:crypto/crypto.dart' show Hmac, sha256;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';
import 'package:rakomi_flutter/src/internal/magic_link_device_secrets.dart';
import 'package:rakomi_flutter/src/internal/storage_keys.dart';

import 'helpers/fake_adapter.dart';

const String _kApiBase = 'https://api.test.io';
const String _kTenant = 'acme';
const String _kPublishableKey = 'pk_test_abc123';
const String _requestPath = '/v1/auth/magic-link';
const String _verifyPath = '/v1/auth/magic-link/verify';

String _b64NoPad(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// One HMAC-SHA-256 key per key id, in memory: the shape of the browser's
/// non-extractable IndexedDB keys.
class _MemoryDeviceSecrets implements MagicLinkDeviceSecrets {
  final Map<String, List<int>> keys = <String, List<int>>{};
  final Random _rng = Random.secure();
  bool unavailable = false;

  String _mac(List<int> key, String nonce) =>
      _b64NoPad(Hmac(sha256, key).convert(ascii.encode(nonce)).bytes);

  @override
  Future<({String nonce, String secret})> create(String keyId) async {
    if (unavailable) throw const MagicLinkDeviceKeyUnavailable();
    final key = keys.putIfAbsent(
      keyId,
      () => List<int>.generate(32, (_) => _rng.nextInt(256)),
    );
    final nonce = _b64NoPad(List<int>.generate(32, (_) => _rng.nextInt(256)));
    return (nonce: nonce, secret: _mac(key, nonce));
  }

  @override
  Future<String?> recompute(String keyId, String nonce) async {
    final key = keys[keyId];
    return key == null ? null : _mac(key, nonce);
  }
}

class _NullJwksStorage implements JwksStorage {
  final Map<String, String> _m = {};
  @override
  Future<String?> readKey(String key) async => _m[key];
  @override
  Future<void> writeKey(String key, String value) async => _m[key] = value;
  @override
  Future<void> deleteKey(String key) async => _m.remove(key);
}

/// A `RakomiAuth` on [adapter] whose verify answers `link_resent` (the
/// device secret it presented is what the tests check).
RakomiAuth _auth(FakeRakomiNativeAdapter adapter) => RakomiAuth(
  tenantId: _kTenant,
  publishableKey: _kPublishableKey,
  apiBaseUrl: _kApiBase,
  issuer: 'https://api.rakomi.test',
  audience: 'pk_test_demo',
  adapter: adapter,
  jwksCache: JwksCache(
    tenantId: _kTenant,
    jwksUrl: Uri.parse('$_kApiBase/.well-known/jwks.json'),
    storage: _NullJwksStorage(),
    httpClient: adapter.mockClient,
  ),
);

({FakeRakomiNativeAdapter adapter, List<http.Request> requests}) _adapter() {
  final requests = <http.Request>[];
  final adapter = FakeRakomiNativeAdapter();
  adapter.mockClient = http_test.MockClient((http.Request r) async {
    requests.add(r);
    if (r.url.path == _verifyPath) {
      return http.Response(
        jsonEncode(<String, Object?>{
          'next_step': 'link_resent',
          'message': 'A new magic link has been sent',
        }),
        200,
        headers: <String, String>{'content-type': 'application/json'},
      );
    }
    return http.Response(
      '{}',
      200,
      headers: <String, String>{'content-type': 'application/json'},
    );
  });
  return (adapter: adapter, requests: requests);
}

Map<String, Object?> _bodyOf(http.Request r) =>
    jsonDecode(r.body) as Map<String, Object?>;

List<Map<String, Object?>> _bodies(List<http.Request> requests, String path) =>
    requests.where((r) => r.url.path == path).map(_bodyOf).toList();

Future<List<String>> _stored(FakeRakomiNativeAdapter adapter) async =>
    (await adapter.storageReadByPrefix(kStorageNamespace)).values.toList();

void main() {
  late _MemoryDeviceSecrets source;
  setUp(() {
    source = _MemoryDeviceSecrets();
    debugSetMagicLinkDeviceSecrets(source);
  });
  tearDown(() => debugSetMagicLinkDeviceSecrets(null, reset: true));

  group('web: the device secret is derived, never stored', () {
    test(
      'the record holds email, time and nonce; no stored value holds the secret or its hash, before or after verify',
      () async {
        final b = _adapter();
        final auth = _auth(b.adapter);
        await auth.signInWithMagicLink('john@example.com');
        final record =
            jsonDecode(
                  (await b.adapter.storageRead(magicLinkPendingKey(_kTenant)))!,
                )
                as Map<String, Object?>;
        expect(record.keys.toSet(), {'email', 'at', 'nonce'});
        final before = await _stored(b.adapter);

        await auth.verifyMagicLink('mlk');
        final secret =
            _bodies(b.requests, _verifyPath).single['device_secret']! as String;
        final binding =
            _bodies(b.requests, _requestPath).single['device_binding']!
                as String;
        expect(secret, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
        expect(binding, _b64NoPad(sha256.convert(utf8.encode(secret)).bytes));
        for (final value in [...before, ...await _stored(b.adapter)]) {
          expect(value, isNot(contains(secret)));
          expect(value, isNot(contains(binding)));
        }
      },
    );

    test(
      'a new tab (another RakomiAuth on the same storage and keys) presents the same secret',
      () async {
        final b = _adapter();
        await _auth(b.adapter).signInWithMagicLink('john@example.com');
        await _auth(b.adapter).verifyMagicLink('mlk');
        final secret =
            _bodies(b.requests, _verifyPath).single['device_secret']! as String;
        expect(
          _bodies(b.requests, _requestPath).single['device_binding'],
          _b64NoPad(sha256.convert(utf8.encode(secret)).bytes),
        );
      },
    );

    test(
      'a scanner re-send keeps the nonce, so the fresh link gets the same secret',
      () async {
        final b = _adapter();
        final auth = _auth(b.adapter);
        await auth.signInWithMagicLink('john@example.com');
        await auth.verifyMagicLink('mlk');
        await auth.verifyMagicLink('mlk2');
        final secrets = _bodies(
          b.requests,
          _verifyPath,
        ).map((m) => m['device_secret']).toList();
        expect(secrets, hasLength(2));
        expect(secrets[0], secrets[1]);
      },
    );

    test(
      'the device key gone (site data cleared, another browser) → refused before any API call',
      () async {
        final b = _adapter();
        final auth = _auth(b.adapter);
        await auth.signInWithMagicLink('john@example.com');
        source.keys.clear();
        final state = await auth.verifyMagicLink('mlk');
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.magicLinkRefused);
        expect(error.reason, SdkErrorReason.notRequested);
        expect(b.requests.any((r) => r.url.path == _verifyPath), isFalse);
      },
    );

    test(
      'no usable device key (no IndexedDB or Web Crypto) → the request fails closed: nothing sent, nothing kept',
      () async {
        source.unavailable = true;
        final b = _adapter();
        final state = await _auth(
          b.adapter,
        ).signInWithMagicLink('john@example.com');
        final error = (state as AuthStateError).error;
        expect(error.code, SdkErrorCode.invalidConfig);
        expect(error.errorMessage, 'magic_link_device_key_unavailable');
        expect(b.requests.any((r) => r.url.path == _requestPath), isFalse);
        expect(await _stored(b.adapter), isEmpty);
      },
    );

    test(
      'a record that holds a secret (written before it was derived) is removed and refused',
      () async {
        final b = _adapter();
        await b.adapter.storageWrite(
          magicLinkPendingKey(_kTenant),
          jsonEncode(<String, Object?>{
            'email': 'john@example.com',
            'at': DateTime.now().millisecondsSinceEpoch,
            'secret': 'A' * 43,
          }),
        );
        final state = await _auth(b.adapter).verifyMagicLink('mlk');
        expect(
          (state as AuthStateError).error.reason,
          SdkErrorReason.notRequested,
        );
        expect(
          await b.adapter.storageRead(magicLinkPendingKey(_kTenant)),
          isNull,
        );
        expect(b.requests.any((r) => r.url.path == _verifyPath), isFalse);
      },
    );
  });

  group('iOS / Android: unchanged, the record stays in secure storage', () {
    test('without a derived source the record keeps the secret', () async {
      debugSetMagicLinkDeviceSecrets(null);
      final b = _adapter();
      final auth = _auth(b.adapter);
      await auth.signInWithMagicLink('john@example.com');
      final record =
          jsonDecode(
                (await b.adapter.storageRead(magicLinkPendingKey(_kTenant)))!,
              )
              as Map<String, Object?>;
      expect(record.keys.toSet(), {'email', 'at', 'secret'});
      await auth.verifyMagicLink('mlk');
      expect(
        _bodies(b.requests, _verifyPath).single['device_secret'],
        record['secret'],
      );
    });

    test('the VM build uses no derived source (conditional import)', () {
      debugSetMagicLinkDeviceSecrets(null, reset: true);
      expect(magicLinkDeviceSecrets(), isNull);
    });
  });
}

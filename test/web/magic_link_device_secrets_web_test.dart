// The Web Crypto / IndexedDB device-secret source, in a real browser:
// `flutter test --platform chrome test/web/`. Skipped on the Dart VM.
@TestOn('browser')
library;

import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/src/internal/magic_link_device_secrets.dart';
import 'package:rakomi_flutter/src/internal/magic_link_device_secrets_web.dart';

final RegExp _secretShape = RegExp(r'^[A-Za-z0-9_-]{43}$');

JSObject get _object => globalContext.getProperty<JSObject>('Object'.toJS);
JSObject get _reflect => globalContext.getProperty<JSObject>('Reflect'.toJS);

/// Hides a global (`indexedDB`, `crypto`); call the returned function to
/// put back its original property descriptor.
void Function() _hide(String name) {
  final original = _object.callMethod<JSAny?>(
    'getOwnPropertyDescriptor'.toJS,
    globalContext,
    name.toJS,
  );
  _object.callMethod<JSAny?>(
    'defineProperty'.toJS,
    globalContext,
    name.toJS,
    <String, Object?>{'value': null, 'configurable': true}.jsify(),
  );
  return () {
    if (original == null) {
      _reflect.callMethod<JSAny?>(
        'deleteProperty'.toJS,
        globalContext,
        name.toJS,
      );
    } else {
      _object.callMethod<JSAny?>(
        'defineProperty'.toJS,
        globalContext,
        name.toJS,
        original,
      );
    }
  };
}

Future<void> _dropDeviceKeys() {
  final done = Completer<void>();
  final idb = globalContext.getProperty<JSObject>('indexedDB'.toJS);
  final req = idb.callMethod<JSObject>(
    'deleteDatabase'.toJS,
    'rakomi-magic-link'.toJS,
  );
  req.setProperty('onsuccess'.toJS, ((JSAny? _) => done.complete()).toJS);
  req.setProperty(
    'onerror'.toJS,
    ((JSAny? _) => done.completeError('delete failed')).toJS,
  );
  return done.future;
}

/// The key stored for [keyId], read straight from IndexedDB.
Future<JSObject?> _storedKey(String keyId) {
  final done = Completer<JSObject?>();
  final idb = globalContext.getProperty<JSObject>('indexedDB'.toJS);
  final open = idb.callMethod<JSObject>('open'.toJS, 'rakomi-magic-link'.toJS);
  open.setProperty(
    'onsuccess'.toJS,
    ((JSAny? _) {
      final db = open.getProperty<JSObject>('result'.toJS);
      final tx = db.callMethod<JSObject>(
        'transaction'.toJS,
        'device-keys'.toJS,
      );
      final get = tx
          .callMethod<JSObject>('objectStore'.toJS, 'device-keys'.toJS)
          .callMethod<JSObject>('get'.toJS, keyId.toJS);
      get.setProperty(
        'onsuccess'.toJS,
        ((JSAny? _) {
          db.callMethod<JSAny?>('close'.toJS);
          done.complete(get.getProperty<JSObject?>('result'.toJS));
        }).toJS,
      );
    }).toJS,
  );
  return done.future;
}

void main() {
  const source = WebCryptoMagicLinkDeviceSecrets();
  setUp(_dropDeviceKeys);

  test('the platform source on the web is the Web Crypto one', () {
    expect(magicLinkDeviceSecrets(), isA<WebCryptoMagicLinkDeviceSecrets>());
  });

  test(
    'a secret is derived again from its nonce, also by a new source (another tab)',
    () async {
      final d = await source.create('pk_a');
      expect(d.secret, matches(_secretShape));
      expect(d.nonce, isNot(d.secret));
      expect(
        await const WebCryptoMagicLinkDeviceSecrets().recompute(
          'pk_a',
          d.nonce,
        ),
        d.secret,
      );
    },
  );

  test(
    'the stored key is a non-extractable HMAC key; exporting it fails',
    () async {
      await source.create('pk_a');
      final key = (await _storedKey('pk_a'))!;
      expect((key.getProperty<JSBoolean>('extractable'.toJS)).toDart, isFalse);
      expect(
        key
            .getProperty<JSObject>('algorithm'.toJS)
            .getProperty<JSString>('name'.toJS)
            .toDart,
        'HMAC',
      );
      final subtle = globalContext
          .getProperty<JSObject>('crypto'.toJS)
          .getProperty<JSObject>('subtle'.toJS);
      await expectLater(
        subtle
            .callMethod<JSPromise<JSAny?>>('exportKey'.toJS, 'raw'.toJS, key)
            .toDart,
        throwsA(anything),
      );
    },
  );

  test('one key per publishable key', () async {
    final a = await source.create('pk_a');
    await source.create('pk_b');
    expect(await source.recompute('pk_b', a.nonce), isNot(a.secret));
    expect(await source.recompute('pk_a', a.nonce), a.secret);
  });

  test(
    'two tabs asking at once end with one key; both secrets derive again',
    () async {
      final both = await Future.wait([
        source.create('pk_r'),
        source.create('pk_r'),
      ]);
      expect(await source.recompute('pk_r', both[0].nonce), both[0].secret);
      expect(await source.recompute('pk_r', both[1].nonce), both[1].secret);
    },
  );

  test('the key gone → no secret', () async {
    final d = await source.create('pk_a');
    await _dropDeviceKeys();
    expect(await source.recompute('pk_a', d.nonce), isNull);
  });

  test('no IndexedDB → create fails closed, recompute gives none', () async {
    final d = await source.create('pk_a');
    final restore = _hide('indexedDB');
    try {
      await expectLater(
        source.create('pk_a'),
        throwsA(isA<MagicLinkDeviceKeyUnavailable>()),
      );
      expect(await source.recompute('pk_a', d.nonce), isNull);
    } finally {
      restore();
    }
  });

  test('no Web Crypto → create fails closed', () async {
    final restore = _hide('crypto');
    try {
      await expectLater(
        source.create('pk_a'),
        throwsA(isA<MagicLinkDeviceKeyUnavailable>()),
      );
    } finally {
      restore();
    }
  });
}

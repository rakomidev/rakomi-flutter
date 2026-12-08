import 'dart:async';
import 'dart:convert' show base64Url;
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data' show Uint8List;

import '../oauth/pkce.dart' show generateVerifier;
import 'magic_link_device_secrets.dart';

/// The web's device-secret source: one non-extractable HMAC-SHA-256 Web Crypto
/// key per publishable key, kept in IndexedDB (stored by structured clone, so
/// the key material never becomes a script-readable value).
MagicLinkDeviceSecrets? platformMagicLinkDeviceSecrets() =>
    const WebCryptoMagicLinkDeviceSecrets();

const String _dbName = 'rakomi-magic-link';
const String _storeName = 'device-keys';

class WebCryptoMagicLinkDeviceSecrets implements MagicLinkDeviceSecrets {
  const WebCryptoMagicLinkDeviceSecrets();

  @override
  Future<({String nonce, String secret})> create(String keyId) async {
    try {
      final (:idb, :subtle) = _platform();
      final fresh = await subtle
          .callMethod<JSPromise<JSObject>>(
            'generateKey'.toJS,
            <String, Object>{
              'name': 'HMAC',
              'hash': 'SHA-256',
              'length': 256,
            }.jsify(),
            false.toJS,
            <JSString>['sign'.toJS].toJS,
          )
          .toDart;
      final key = await _deviceKey(idb, keyId, fresh);
      if (key == null) throw const MagicLinkDeviceKeyUnavailable();
      final nonce = generateVerifier();
      return (nonce: nonce, secret: await _secretFor(subtle, key, nonce));
    } on MagicLinkDeviceKeyUnavailable {
      rethrow;
    } catch (e) {
      throw MagicLinkDeviceKeyUnavailable(e);
    }
  }

  @override
  Future<String?> recompute(String keyId, String nonce) async {
    try {
      final (:idb, :subtle) = _platform();
      final key = await _deviceKey(idb, keyId, null);
      return key == null ? null : await _secretFor(subtle, key, nonce);
    } catch (_) {
      return null;
    }
  }
}

({JSObject idb, JSObject subtle}) _platform() {
  final idb = globalContext.getProperty<JSObject?>('indexedDB'.toJS);
  final crypto = globalContext.getProperty<JSObject?>('crypto'.toJS);
  final subtle = crypto?.getProperty<JSObject?>('subtle'.toJS);
  if (idb == null || subtle == null) {
    throw const MagicLinkDeviceKeyUnavailable();
  }
  return (idb: idb, subtle: subtle);
}

Future<String> _secretFor(JSObject subtle, JSObject key, String nonce) async {
  final ascii = Uint8List.fromList(nonce.codeUnits);
  final mac = await subtle
      .callMethod<JSPromise<JSArrayBuffer>>(
        'sign'.toJS,
        'HMAC'.toJS,
        key,
        ascii.toJS,
      )
      .toDart;
  return base64Url.encode(mac.toDart.asUint8List()).replaceAll('=', '');
}

Future<JSObject> _openDb(JSObject idb) {
  final done = Completer<JSObject>();
  var blocked = false;
  final req = idb.callMethod<JSObject>('open'.toJS, _dbName.toJS, 1.toJS);
  req.setProperty(
    'onupgradeneeded'.toJS,
    ((JSAny? _) {
      final db = req.getProperty<JSObject>('result'.toJS);
      final names = db.getProperty<JSObject>('objectStoreNames'.toJS);
      if (!names
          .callMethod<JSBoolean>('contains'.toJS, _storeName.toJS)
          .toDart) {
        db.callMethod<JSAny?>('createObjectStore'.toJS, _storeName.toJS);
      }
    }).toJS,
  );
  req.setProperty(
    'onsuccess'.toJS,
    ((JSAny? _) {
      final db = req.getProperty<JSObject>('result'.toJS);
      // An open that was blocked has already failed: close what it yields.
      if (blocked) {
        db.callMethod<JSAny?>('close'.toJS);
      } else if (!done.isCompleted) {
        done.complete(db);
      }
    }).toJS,
  );
  req.setProperty(
    'onerror'.toJS,
    ((JSAny? _) {
      if (!done.isCompleted) {
        done.completeError(const MagicLinkDeviceKeyUnavailable());
      }
    }).toJS,
  );
  req.setProperty(
    'onblocked'.toJS,
    ((JSAny? _) {
      blocked = true;
      if (!done.isCompleted) {
        done.completeError(const MagicLinkDeviceKeyUnavailable());
      }
    }).toJS,
  );
  return done.future;
}

bool _isHmacSigningKey(JSAny? value) {
  if (value == null || !value.isA<JSObject>()) return false;
  final k = value as JSObject;
  final type = k.getProperty<JSAny?>('type'.toJS);
  final extractable = k.getProperty<JSAny?>('extractable'.toJS);
  final algorithm = k.getProperty<JSAny?>('algorithm'.toJS);
  final usages = k.getProperty<JSAny?>('usages'.toJS);
  if (type == null || !type.isA<JSString>()) return false;
  if (extractable == null || !extractable.isA<JSBoolean>()) return false;
  if (algorithm == null || !algorithm.isA<JSObject>()) return false;
  if (usages == null || !usages.isA<JSArray>()) return false;
  final name = (algorithm as JSObject).getProperty<JSAny?>('name'.toJS);
  return (type as JSString).toDart == 'secret' &&
      !(extractable as JSBoolean).toDart &&
      name != null &&
      name.isA<JSString>() &&
      (name as JSString).toDart == 'HMAC' &&
      (usages as JSArray<JSAny?>).toDart.any(
        (u) =>
            u != null && u.isA<JSString>() && (u as JSString).toDart == 'sign',
      );
}

/// The device key of [keyId]. With [fresh], a missing key is stored as
/// [fresh] in the same transaction as the read, so two tabs asking at once
/// end with one key; without it, a missing key is `null`.
Future<JSObject?> _deviceKey(
  JSObject idb,
  String keyId,
  JSObject? fresh,
) async {
  final db = await _openDb(idb);
  try {
    final done = Completer<JSObject?>();
    final tx = db.callMethod<JSObject>(
      'transaction'.toJS,
      _storeName.toJS,
      (fresh != null ? 'readwrite' : 'readonly').toJS,
    );
    final store = tx.callMethod<JSObject>('objectStore'.toJS, _storeName.toJS);
    JSObject? found;
    final read = store.callMethod<JSObject>('get'.toJS, keyId.toJS);
    read.setProperty(
      'onsuccess'.toJS,
      ((JSAny? _) {
        final result = read.getProperty<JSAny?>('result'.toJS);
        if (_isHmacSigningKey(result)) {
          found = result! as JSObject;
        } else if (fresh != null) {
          store.callMethod<JSAny?>('put'.toJS, fresh, keyId.toJS);
          found = fresh;
        }
      }).toJS,
    );
    void fail(JSAny? _) {
      if (!done.isCompleted) {
        done.completeError(const MagicLinkDeviceKeyUnavailable());
      }
    }

    tx.setProperty(
      'oncomplete'.toJS,
      ((JSAny? _) {
        if (!done.isCompleted) done.complete(found);
      }).toJS,
    );
    tx.setProperty('onerror'.toJS, fail.toJS);
    tx.setProperty('onabort'.toJS, fail.toJS);
    return await done.future;
  } finally {
    db.callMethod<JSAny?>('close'.toJS);
  }
}

/// Where the magic-link device secret comes from on this platform.
///
/// On iOS and Android the request record, secret included, is kept in the
/// platform's secure storage (Keychain / Keystore) and this source is `null`.
/// On the web there is no such storage: the secret is never stored. It is
/// derived from a per-request nonce under a non-extractable Web Crypto key
/// kept in IndexedDB (one per publishable key), and derived again at verify;
/// only the nonce is kept with the request record.
library;

import 'package:meta/meta.dart' show visibleForTesting;

import 'magic_link_device_secrets_stub.dart'
    if (dart.library.js_interop) 'magic_link_device_secrets_web.dart'
    as platform;

/// Derives magic-link device secrets from a key this device keeps and never
/// exposes.
abstract interface class MagicLinkDeviceSecrets {
  /// A device secret for a new request under the key of [keyId] (created on
  /// first use): a fresh nonce and the secret derived from it, a 43-character
  /// base64url string. Throws [MagicLinkDeviceKeyUnavailable] when the key
  /// cannot be kept or used.
  Future<({String nonce, String secret})> create(String keyId);

  /// The secret of [nonce] under the key of [keyId], or `null` when that key
  /// is gone or cannot be used.
  Future<String?> recompute(String keyId, String nonce);
}

/// This device cannot keep a device key (no IndexedDB or no Web Crypto):
/// magic-link sign-in fails closed.
class MagicLinkDeviceKeyUnavailable implements Exception {
  const MagicLinkDeviceKeyUnavailable([this.cause]);

  final Object? cause;

  @override
  String toString() => 'MagicLinkDeviceKeyUnavailable';
}

MagicLinkDeviceSecrets? _override;
bool _overridden = false;

/// Replaces the platform's source in tests; `reset: true` restores it.
@visibleForTesting
void debugSetMagicLinkDeviceSecrets(
  MagicLinkDeviceSecrets? source, {
  bool reset = false,
}) {
  _override = source;
  _overridden = !reset;
}

/// The platform's device-secret source: `null` on iOS and Android.
MagicLinkDeviceSecrets? magicLinkDeviceSecrets() =>
    _overridden ? _override : platform.platformMagicLinkDeviceSecrets();

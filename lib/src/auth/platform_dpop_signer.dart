// rakomi_flutter — the built-in DPoP signer on Android and iOS.
//
// The key is created and used inside the platform keystore: Android Keystore
// (StrongBox when the device has it) and the iOS Secure Enclave (a Keychain key
// where the device has no Secure Enclave, as on the iOS Simulator). Only the
// public point, signatures and where the key is kept cross the channel.

import 'dart:typed_data' show Uint8List;

import 'package:flutter/services.dart' show MethodChannel;
import 'package:meta/meta.dart';

import 'dpop_prover.dart';

/// The method channel the plugin's Android and iOS code answers on.
const String dpopChannelName = 'rakomi_flutter/dpop';

/// Every key this signer creates lives under an alias with this prefix; the
/// native side refuses any other alias.
const String dpopKeyAliasPrefix = 'com.rakomi.dpop.';

/// Where the DPoP key is kept, read from the key itself.
enum DpopKeyBacking {
  /// Android StrongBox (a separate secure chip).
  strongBox,

  /// The Android keystore's trusted execution environment, also where
  /// StrongBox refused the key.
  trustedEnvironment,

  /// Secure hardware Android does not name (before Android 12, or an unknown
  /// secure level).
  secureHardware,

  /// An Android keystore without secure hardware (some emulators).
  software,

  /// The iOS Secure Enclave.
  secureEnclave,

  /// An iOS Keychain key, where there is no Secure Enclave (the iOS
  /// Simulator).
  keychain,

  /// A level the platform reports that this version does not know.
  unknown,
}

/// A [NativeDpopSigner] backed by the platform keystore.
///
/// One P-256 key per [tenantId], kept under a stable alias across app
/// restarts until [destroyKey]. The key cannot be exported, and it stays on
/// this device: it is not included in backups or restored to another device.
///
/// Available on Android and iOS. On other platforms every call fails, and the
/// SDK reports the prover as unavailable.
class PlatformDpopSigner implements NativeDpopSigner {
  /// [tenantId] is the same value passed to `RakomiProvider` (`tenantId`, or
  /// the publishable key when no tenant id is set).
  PlatformDpopSigner({required String tenantId})
    : this.withChannel(
        tenantId: tenantId,
        channel: const MethodChannel(dpopChannelName),
      );

  /// For tests: talk to [channel] instead of the plugin's channel.
  @visibleForTesting
  PlatformDpopSigner.withChannel({
    required String tenantId,
    required MethodChannel channel,
  }) : alias = '$dpopKeyAliasPrefix$tenantId',
       _channel = channel {
    if (tenantId.isEmpty) {
      throw ArgumentError.value(tenantId, 'tenantId', 'must not be empty');
    }
  }

  /// The keystore alias of this tenant's key.
  final String alias;
  final MethodChannel _channel;

  @override
  Future<({String x, String y})> publicCoordinates() async {
    final point = await _channel.invokeMapMethod<String, String>(
      'generateSessionKey',
      <String, Object>{'alias': alias},
    );
    final x = point?['x'];
    final y = point?['y'];
    if (x == null || y == null || x.isEmpty || y.isEmpty) {
      throw StateError('the platform keystore returned no public key');
    }
    return (x: x, y: y);
  }

  @override
  Future<Uint8List> signEs256(Uint8List signingInput) async {
    final signature = await _channel.invokeMethod<Uint8List>(
      'sign',
      <String, Object>{'alias': alias, 'signingInput': signingInput},
    );
    if (signature == null) {
      throw StateError('the platform keystore returned no signature');
    }
    return signature;
  }

  /// Where this tenant's key is kept, read from the key itself; null while
  /// there is no key (before the first proof, and after [destroyKey]). An app
  /// that needs hardware-held keys checks this value: on Android a key goes to
  /// the trusted environment when the device has no StrongBox or StrongBox
  /// refuses it. It is the device's own report, not an attestation: a server
  /// cannot rely on it; use key attestation for that.
  Future<DpopKeyBacking?> keyBacking() async {
    final backing = await _channel.invokeMethod<String>(
      'keyBacking',
      <String, Object>{'alias': alias},
    );
    if (backing == null) return null;
    for (final value in DpopKeyBacking.values) {
      if (value.name == backing) return value;
    }
    return DpopKeyBacking.unknown;
  }

  @override
  Future<void> destroyKey() async {
    await _channel.invokeMethod<void>('destroySessionKey', <String, Object>{
      'alias': alias,
    });
  }
}

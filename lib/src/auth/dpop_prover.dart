// rakomi_flutter — RFC 9449 DPoP proof prover.
//
// The canonical cross-port prover contract, mirroring the equivalent
// `DpopProver` contract in the Rakomi React Native and Node SDKs and the
// `@rakomi/node` `createDpopProver` conformance oracle byte-for-byte in
// STRUCTURE.
//
// SECURITY — key custody:
//   The prover ([NativeKeystoreDpopProver]) never holds or signs with the
//   private key in Dart. It routes signing to a [NativeDpopSigner]; the built-in
//   one ([PlatformDpopSigner], `NativeKeystoreDpopProver.platform`) talks over
//   the `rakomi_flutter/dpop` method channel to the plugin's Android Keystore
//   (StrongBox when available) and iOS Secure Enclave code, which:
//     1. creates a non-extractable P-256 key under a stable per-tenant alias;
//     2. returns only the public JWK coordinates (`x`, `y`);
//     3. signs caller-supplied signing-input bytes and returns the raw
//        P1363/JOSE 64-byte `R‖S` signature (never the DER form).
//   The private key bytes never cross the channel. A pure-Dart in-heap signing
//   key is forbidden.
//
// The prover OWNS every security-relevant proof field: `typ` (`dpop+jwt`), the
// pinned `alg` (`ES256` — the Secure-Enclave-eligible cross-port baseline, NEVER
// derived from a key or any input), the public-only `jwk`, `jti` (CSPRNG UUID v4,
// fresh per call), and `iat` (seconds NumericDate). The caller supplies ONLY the
// canonical request binding (`htm`/`htu`) + an optional server `nonce`; it can
// never influence the algorithm or inject claims. The proof carries NO PII
// (exactly `{htm, htu, jti, iat}` + optional `nonce`).
//
// HOST-TESTABILITY: `flutter test` on the host has no platform keystore. The
// host suite injects a pointycastle-backed test signer that implements the same
// [NativeDpopSigner] seam, so the prover's assembly and structure are verified
// without a device; the keystore code itself is exercised on a simulator,
// emulator or device.

import 'dart:convert' show base64Url, jsonEncode, utf8;
import 'dart:math' show Random;
import 'dart:typed_data' show Uint8List;

import 'package:crypto/crypto.dart' show sha256;
import 'package:meta/meta.dart';

import 'platform_dpop_signer.dart';

/// RFC 9449 DPoP proof generator — the canonical cross-port prover contract.
///
/// Mirrors the RN/Swift/Node ports. The prover OWNS `jti`/`iat`/`typ`/`jwk`/`alg`;
/// the caller supplies ONLY `htm`/`htu`/optional `nonce` via [DpopProofInput].
///
/// Implementations MUST reject (throw) — never return an empty/falsy string — if
/// the native signer is unavailable, so the SDK surfaces `dpop_prover_unavailable`
/// instead of a silent Bearer call.
abstract interface class DpopProver {
  /// Build a compact-serialized DPoP-proof JWT for the bound request. Resolves to
  /// the `DPoP` header value. Signs with the session's single keypair (one keypair
  /// per session — never re-generated per call).
  Future<String> createProof(DpopProofInput input);

  /// RFC 7638 SHA-256 thumbprint of the prover's public JWK (base64url-no-pad).
  /// Lets the SDK pair `token_type == "DPoP"` with a `jkt` continuity check.
  /// Resolves the SAME value for the life of the session's keypair.
  Future<String> jktHint();

  /// Delete the session keypair. The next [createProof] or [jktHint] uses a
  /// new key. Called at sign-out and when a refresh ends the session.
  Future<void> destroyKey();
}

/// The caller-supplied inputs to [DpopProver.createProof]. The caller provides
/// ONLY the request binding; the prover owns every other claim.
@immutable
class DpopProofInput {
  const DpopProofInput({required this.htm, required this.htu, this.nonce})
    : ath = null;

  /// The input of a request that presents an access token: `ath` is derived
  /// from [accessToken] (RFC 9449 §4.2), so such a proof cannot be built
  /// without it.
  DpopProofInput.forAccessToken({
    required this.htm,
    required this.htu,
    required String accessToken,
    this.nonce,
  }) : ath = accessTokenHash(accessToken);

  /// RFC 9449 §4.2 `ath` of [accessToken]: base64url SHA-256 of its ASCII
  /// form, without padding.
  static String accessTokenHash(String accessToken) =>
      base64UrlNoPad(sha256.convert(utf8.encode(accessToken)).bytes);

  /// HTTP method of the bound request — `"POST"` for the refresh call.
  final String htm;

  /// The ALREADY-canonical `htu` (RFC 9449 §4.3). The decision layer
  /// canonicalizes; the prover signs it verbatim and MUST NOT re-derive it.
  final String htu;

  /// Optional RFC 9449 §8 server nonce, echoed into the proof on a retry.
  final String? nonce;

  /// RFC 9449 §4.2 `ath`: base64url SHA-256 of the access token the request
  /// presents (built by [DpopProofInput.forAccessToken]); `null` when it
  /// presents none (a sign-in or token-endpoint call). A request that presents
  /// an access token always carries it.
  final String? ath;
}

/// The native-keystore signing seam. The PRODUCTION impl bridges to a
/// `MethodChannel`; the host TEST impl is a pointycastle fake. Either way the
/// private key never leaves the signer — [DpopProver] only ever sees the public
/// JWK members + a raw `R‖S` signature.
abstract interface class NativeDpopSigner {
  /// The PUBLIC EC point of the session keypair, base64url-no-pad, as the JWK
  /// `x`/`y` members. MUST NOT include the private scalar `d`.
  Future<({String x, String y})> publicCoordinates();

  /// Sign [signingInput] (the ASCII `b64url(header).b64url(payload)` bytes) with
  /// the session private key in the secure element. MUST return the raw P1363 /
  /// JOSE 64-byte `R‖S` signature (NOT DER), so the prover base64url-no-pads it
  /// directly into the JWS.
  Future<Uint8List> signEs256(Uint8List signingInput);

  /// Delete the session keypair from the keystore. A later
  /// [publicCoordinates] creates a new one.
  ///
  /// The keypair MUST persist across an app restart under one stable alias
  /// until this is called: a bound session keeps its refresh token, and the
  /// server accepts it only with a proof from the same key. The SDK stores the
  /// bound key's thumbprint with the session and, when the keypair that comes
  /// back after a restart has another thumbprint, ends the session.
  Future<void> destroyKey();
}

/// Base64url WITHOUT padding (RFC 7515 §2 / RFC 7638). Never use the padded form
/// in a JWS/JWK.
String base64UrlNoPad(List<int> bytes) {
  final s = base64Url.encode(bytes);
  final pad = s.indexOf('=');
  return pad == -1 ? s : s.substring(0, pad);
}

/// The production DPoP prover. Routes all signing to [signer]; never holds the
/// private key in Dart heap.
///
/// On Android and iOS use [NativeKeystoreDpopProver.platform], which signs with
/// a key in the platform keystore. To keep the key somewhere else, pass your
/// own [NativeDpopSigner]. It must keep the key under one stable alias across
/// an app restart until [NativeDpopSigner.destroyKey]: a bound session is
/// restored only when the key that comes back has the thumbprint stored with
/// the session.
class NativeKeystoreDpopProver implements DpopProver {
  NativeKeystoreDpopProver({required NativeDpopSigner signer, Random? random})
    : _signer = signer,
      _random = random ?? Random.secure();

  /// A prover whose key lives in the platform keystore: Android Keystore
  /// (StrongBox when the device has it) or the iOS Secure Enclave (a
  /// device-only Keychain key where there is no Secure Enclave, such as the
  /// iOS Simulator). [tenantId] is the value passed to `RakomiProvider`
  /// (`tenantId`, or the publishable key when no tenant id is set).
  factory NativeKeystoreDpopProver.platform({required String tenantId}) =>
      NativeKeystoreDpopProver(signer: PlatformDpopSigner(tenantId: tenantId));

  final NativeDpopSigner _signer;

  /// CSPRNG for `jti`. MUST be a [Random.secure] (default) — NEVER `Random()`.
  final Random _random;

  // The public JWK is fetched once from the signer and memoized — it is stable
  // for the life of the session keypair. The private scalar is never present.
  Map<String, String>? _publicJwk;
  String? _jkt;

  Future<Map<String, String>> _ensurePublicJwk() async {
    final cached = _publicJwk;
    if (cached != null) return cached;
    final ({String x, String y}) coords = await _signer.publicCoordinates();
    // Public-only EC JWK — exactly `{kty, crv, x, y}`, NEVER a private `d`.
    final jwk = <String, String>{
      'kty': 'EC',
      'crv': 'P-256',
      'x': coords.x,
      'y': coords.y,
    };
    _publicJwk = jwk;
    return jwk;
  }

  /// CSPRNG UUID v4 (RFC 4122 §4.4) from [Random.secure]. 122 bits of entropy;
  /// well above the >22-char floor the ports share.
  String _newJtiV4() {
    final b = Uint8List(16);
    for (var i = 0; i < 16; i++) {
      b[i] = _random.nextInt(256);
    }
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant 10xx
    String hex(int x) => x.toRadixString(16).padLeft(2, '0');
    final h = b.map(hex).join();
    return '${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}'
        '-${h.substring(16, 20)}-${h.substring(20)}';
  }

  @override
  Future<String> createProof(DpopProofInput input) async {
    final jwk = await _ensurePublicJwk();

    // Protected header — STRUCTURED encoder (jsonEncode over an ordered map),
    // NEVER string concatenation of claim values. `typ`/`alg` are prover-owned
    // and pinned; `alg` is NEVER derived from a key or any caller input.
    final header = <String, Object?>{
      'typ': 'dpop+jwt',
      'alg': 'ES256',
      'jwk': jwk, // public-only
    };

    // Payload — exactly `{htm, htu, iat, jti}` (+ `nonce` and `ath` when
    // present). No PII.
    final payload = <String, Object?>{
      'htm': input.htm,
      'htu': input.htu,
      'iat':
          DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000, // seconds int
      'jti': _newJtiV4(),
      if (input.nonce != null) 'nonce': input.nonce,
      if (input.ath != null) 'ath': input.ath,
    };

    final headerB64 = base64UrlNoPad(utf8.encode(jsonEncode(header)));
    final payloadB64 = base64UrlNoPad(utf8.encode(jsonEncode(payload)));
    final signingInput = '$headerB64.$payloadB64';

    // The native keystore signs the bytes and returns the raw R‖S (JOSE) form.
    final rawSig = await _signer.signEs256(
      Uint8List.fromList(utf8.encode(signingInput)),
    );
    if (rawSig.length != 64) {
      // A correct ES256 JOSE signature is exactly 64 bytes (R‖S, 32 each). A
      // DER-wrapped or empty signature is a native-bridge contract violation —
      // reject so the SDK surfaces `dpop_prover_unavailable`, never a bad proof.
      throw StateError(
        'native ES256 signer returned a non-JOSE signature '
        '(${rawSig.length} bytes; expected 64 raw R‖S)',
      );
    }
    final sigB64 = base64UrlNoPad(rawSig);

    return '$signingInput.$sigB64';
  }

  @override
  Future<void> destroyKey() async {
    // The cached public JWK and thumbprint belong to the key being deleted.
    _publicJwk = null;
    _jkt = null;
    await _signer.destroyKey();
  }

  @override
  Future<String> jktHint() async {
    final cached = _jkt;
    if (cached != null) return cached;
    final jwk = await _ensurePublicJwk();
    // RFC 7638 thumbprint: SHA-256 over the canonical JSON of the REQUIRED EC
    // members in LEXICOGRAPHIC order (`crv`,`kty`,`x`,`y`), no whitespace.
    final canonical = jsonEncode(<String, String>{
      'crv': jwk['crv']!,
      'kty': jwk['kty']!,
      'x': jwk['x']!,
      'y': jwk['y']!,
    });
    final digest = sha256.convert(utf8.encode(canonical)).bytes;
    final jkt = base64UrlNoPad(digest);
    _jkt = jkt;
    return jkt;
  }
}

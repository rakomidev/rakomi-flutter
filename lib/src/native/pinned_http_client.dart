// Certificate-pinned HTTP client.
//
// `dart:io` `HttpClient.badCertificateCallback` only fires when the OS REJECTS a
// certificate, so it is NOT a sufficient place to implement pinning: a chain the
// OS accepts never reaches it.
//
// This client opens every connection itself (`HttpClient.connectionFactory`):
// for an `https://` URL to a non-loopback host it completes the TLS handshake,
// hashes the peer certificate and hands the socket to the HTTP stack only if
// the SHA-256 fingerprint matches one of the configured pins. The request then
// travels on that same, checked connection, and every new connection (a second
// one to the same host included) is checked again. On mismatch the socket is
// destroyed before a byte of the request is written and the request fails with
// a `HandshakeException` carrying the wire-level reason `cert_pin_mismatch`.
//
// Notes (documented for adversarial review):
// - Connections are always direct (`findProxy` returns DIRECT): a proxy tunnel
//   would be upgraded to TLS by the HTTP stack, outside this check.
// - Pin format: base64(SHA-256(cert.der)), matching the published
//   `certificateFingerprints` API contract. SPKI-based pinning
//   (MASVS-NETWORK-2 preferred) is planned for a later release.
// - Mobile only: local-development hosts (`localhost`/`127.0.0.1`/`::1`) and
//   `http://` URLs are not pin-checked.
// - Web platform: this client is never instantiated under `kIsWeb` — the
//   browser TLS stack handles transport security.

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:meta/meta.dart';

/// Opens the TLS connection to `host`:`port` (replaced in tests to reach a
/// local server).
typedef SecureConnect =
    Future<ConnectionTask<SecureSocket>> Function(String host, int port);

/// HTTP client that checks the SHA-256 certificate pin on the TLS connection
/// that carries each `https://` request to a non-loopback host, before the
/// request is written.
class PinnedHttpClient extends http.BaseClient {
  PinnedHttpClient({
    required this.pins,
    @visibleForTesting SecureConnect? secureConnect,
  }) : assert(pins.isNotEmpty, 'PinnedHttpClient requires at least one pin'),
       _normalisedPins = pins.map(_normalisePin).toSet() {
    pins.forEach(_assertUsablePin);
    final SecureConnect connect = secureConnect ?? SecureSocket.startConnect;
    _inner = IOClient(
      HttpClient()
        ..findProxy = ((_) => 'DIRECT')
        ..connectionFactory = (uri, proxyHost, proxyPort) =>
            _openConnection(uri, connect),
    );
  }

  /// Configured SHA-256 fingerprints (raw — accepts hex-no-colons,
  /// hex-with-colons, or base64).
  final List<String> pins;

  late final http.Client _inner;
  final Set<String> _normalisedPins;

  /// Public test seam — exposes the normalised pin set for assertion.
  Set<String> get debugNormalisedPins => Set.unmodifiable(_normalisedPins);

  static const _loopbackHosts = <String>{'localhost', '127.0.0.1', '::1'};

  static String _normalisePin(String raw) {
    final trimmed = raw.replaceAll(':', '').trim();
    // Accept hex (64 chars), base64 (44 chars), or base64-without-padding (43).
    //
    // Case folding is scoped to the HEX branch ONLY, and MUST stay that way:
    // base64 is case-SENSITIVE, so folding a base64 pin decodes different
    // bytes and re-encodes to a value that can never equal the runtime digest
    // compared in `_verifyPin`. Hex is case-insensitive and folds safely.
    final lower = trimmed.toLowerCase();
    if (RegExp(r'^[0-9a-f]{64}$').hasMatch(lower)) {
      // Hex → bytes → base64.
      final bytes = <int>[];
      for (var i = 0; i < lower.length; i += 2) {
        bytes.add(int.parse(lower.substring(i, i + 2), radix: 16));
      }
      return base64.encode(bytes);
    }
    // Already base64-ish — re-encode to canonical (with `=` padding) form.
    try {
      final bytes = base64.decode(_padBase64(trimmed));
      return base64.encode(bytes);
    } catch (_) {
      // Unreachable: `_assertUsablePin` rejects anything that cannot normalise.
      return trimmed;
    }
  }

  /// A pin that cannot be normalised can never match, so every request to a
  /// pinned host fails with `cert_pin_mismatch` — a configuration typo
  /// reported to the operator as an active MITM. Reject it where it is
  /// entered instead.
  static void _assertUsablePin(String raw) {
    final trimmed = raw.replaceAll(':', '').trim();
    if (RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(trimmed)) return;
    try {
      if (base64.decode(_padBase64(trimmed)).length == 32) return;
    } catch (_) {
      // fall through to the throw below
    }
    throw ArgumentError.value(
      raw,
      'certificateFingerprints',
      'each pin MUST be a SHA-256 digest: 64 hex chars (colons optional) or '
          'base64 of 32 bytes',
    );
  }

  static String _padBase64(String s) {
    final pad = (4 - s.length % 4) % 4;
    return s + '=' * pad;
  }

  /// Matches 127.0.0.0/8 written as a dotted quad, and NOTHING else.
  ///
  /// A `startsWith('127.')` prefix test accepted `127.evil.com` — an
  /// attacker-controlled hostname — and skipped the pin check for it silently.
  /// `0.0.0.0` was accepted too: it is the unspecified address, not loopback,
  /// and it was never in the documented set.
  static final RegExp _loopbackV4 = RegExp(r'^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$');

  static bool _isLoopback(String host) =>
      _loopbackHosts.contains(host) || _loopbackV4.hasMatch(host);

  /// The connection for `uri`: plain for `http://`, TLS for `https://`, and
  /// for a non-loopback `https://` host a TLS socket released to the HTTP
  /// stack only after its peer certificate matched a pin.
  Future<ConnectionTask<Socket>> _openConnection(
    Uri uri,
    SecureConnect connect,
  ) async {
    if (uri.scheme != 'https') return Socket.startConnect(uri.host, uri.port);
    final task = await connect(uri.host, uri.port);
    if (_isLoopback(uri.host)) return task;
    return ConnectionTask.fromSocket(task.socket.then(_checkPin), task.cancel);
  }

  SecureSocket _checkPin(SecureSocket socket) {
    final cert = socket.peerCertificate;
    if (cert == null) {
      socket.destroy();
      throw const HandshakeException('cert_pin_mismatch (no peer certificate)');
    }
    final hash = base64.encode(sha256.convert(cert.der).bytes);
    if (!_normalisedPins.contains(hash)) {
      socket.destroy();
      throw const HandshakeException('cert_pin_mismatch');
    }
    return socket;
  }

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    // Redirects are NOT followed. `package:http` follows them by default, and
    // a followed redirect never re-enters this method — so a pinned host could
    // 302 to an unpinned one and the SDK would fetch it with no pin check at
    // all. The SDK talks to its own API and does not expect redirects; a
    // 3xx is surfaced to the caller rather than chased.
    request.followRedirects = false;
    return _inner.send(request);
  }

  @override
  void close() => _inner.close();
}

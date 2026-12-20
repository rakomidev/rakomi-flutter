// Regression tests for the cert-pinning HTTP client. Covers:
//   - pin normalisation and pin-format parity,
//   - the pin is checked on the TLS connection that carries the request, on
//     every new connection, against local TLS servers (real handshakes),
//   - a mismatch fails before the request reaches the server,
//   - dev-loopback hosts and http:// URLs are not pin-checked.
//
// The servers' certificates are generated per run with `openssl` (no key is
// committed); the test fails, never skips, when `openssl` is missing.

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:rakomi_flutter/src/native/pinned_http_client.dart';

void main() {
  group('PinnedHttpClient — pin normalisation', () {
    test('hex pin (no colons) normalises to canonical 44-char base64', () {
      final hex = List<String>.generate(
        32,
        (i) => i.toRadixString(16).padLeft(2, '0'),
      ).join();
      final c = PinnedHttpClient(pins: [hex]);
      expect(c.debugNormalisedPins.length, 1);
      expect(c.debugNormalisedPins.first.length, 44);
      c.close();
    });

    test('hex pin with colons is accepted equivalently', () {
      final raw = List<int>.generate(32, (i) => i);
      final hexPlain = raw
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join();
      final hexColon = raw
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join(':');
      final c1 = PinnedHttpClient(pins: [hexPlain]);
      final c2 = PinnedHttpClient(pins: [hexColon]);
      expect(c1.debugNormalisedPins, equals(c2.debugNormalisedPins));
      c1.close();
      c2.close();
    });

    test('base64 pin survives normalisation idempotently', () {
      final b64 = base64.encode(List<int>.filled(32, 0xab));
      final c = PinnedHttpClient(pins: [b64]);
      expect(c.debugNormalisedPins, contains(b64));
      c.close();
    });

    test('multiple pins are deduplicated post-normalisation', () {
      final raw = List<int>.generate(32, (i) => i);
      final hexA = raw.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      final hexB = raw
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join(':');
      final c = PinnedHttpClient(pins: [hexA, hexB]);
      expect(
        c.debugNormalisedPins.length,
        1,
        reason: 'colon and no-colon forms collide',
      );
      c.close();
    });

    test('empty pin list is rejected via assert (construction-time)', () {
      expect(() => PinnedHttpClient(pins: []), throwsA(isA<AssertionError>()));
    });
  });

  group('PinnedHttpClient — the pin is checked on the connection itself', () {
    late _TlsServer serverA;
    late _TlsServer serverB;
    late HttpServer plain;
    late SecurityContext clientContext;

    setUpAll(() async {
      final dir = await Directory.systemTemp.createTemp('rakomi-pin-test');
      addTearDown(() => dir.delete(recursive: true));
      final ca = await _testCa(dir);
      final a = await _leaf(dir, ca, 'a');
      final b = await _leaf(dir, ca, 'b');
      serverA = await _TlsServer.start(a);
      serverB = await _TlsServer.start(b);
      plain = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      plain.listen(
        (r) => r.response
          ..statusCode = 200
          ..close(),
      );
      clientContext = SecurityContext(withTrustedRoots: false)
        ..setTrustedCertificatesBytes(ca.certPem);
    });

    tearDownAll(() async {
      await serverA.close();
      await serverB.close();
      await plain.close(force: true);
    });

    setUp(() {
      serverA.requests = 0;
      serverB.requests = 0;
    });

    /// Connects every TLS connection to the next server of `targets`.
    SecureConnect via(List<_TlsServer> targets) {
      var next = 0;
      return (host, port) {
        final target = targets[next++ % targets.length];
        return SecureSocket.startConnect(
          InternetAddress.loopbackIPv4.address,
          target.port,
          context: clientContext,
        );
      };
    }

    Future<int> get(PinnedHttpClient c, String url) async {
      final req = http.Request('GET', Uri.parse(url))
        ..persistentConnection = false;
      final res = await c.send(req);
      await res.stream.drain<void>();
      return res.statusCode;
    }

    test(
      'a matching pin lets the request through on the checked connection',
      () async {
        final c = PinnedHttpClient(
          pins: [serverA.pin],
          secureConnect: via([serverA]),
        );
        addTearDown(c.close);
        expect(await get(c, 'https://api.example.test/v1/x'), 200);
        expect(serverA.requests, 1);
      },
    );

    test(
      'a wrong pin fails with cert_pin_mismatch before the request reaches the server',
      () async {
        final c = PinnedHttpClient(
          pins: [serverA.pin],
          secureConnect: via([serverB]),
        );
        addTearDown(c.close);
        await expectLater(
          get(c, 'https://api.example.test/v1/x'),
          throwsA(
            isA<HandshakeException>().having(
              (e) => e.message,
              'message',
              contains('cert_pin_mismatch'),
            ),
          ),
        );
        expect(serverB.requests, 0);
      },
    );

    test(
      'a second connection to the same host is checked again (no probe, no host cache)',
      () async {
        final c = PinnedHttpClient(
          pins: [serverA.pin],
          secureConnect: via([serverA, serverB]),
        );
        addTearDown(c.close);
        expect(await get(c, 'https://api.example.test/v1/x'), 200);
        await expectLater(
          get(c, 'https://api.example.test/v1/x'),
          throwsA(isA<HandshakeException>()),
        );
        expect(serverA.requests, 1);
        expect(serverB.requests, 0);
      },
    );

    for (final host in ['localhost', '127.0.0.1', '[::1]']) {
      test('https://$host is not pin-checked (dev loopback)', () async {
        final c = PinnedHttpClient(
          pins: [serverA.pin],
          secureConnect: via([serverB]),
        );
        addTearDown(c.close);
        expect(await get(c, 'https://$host:9999/'), 200);
        expect(serverB.requests, 1);
      });
    }

    test('http:// is not pin-checked', () async {
      final c = PinnedHttpClient(
        pins: [serverA.pin],
        secureConnect: via([serverB]),
      );
      addTearDown(c.close);
      expect(await get(c, 'http://127.0.0.1:${plain.port}/'), 200);
      expect(serverB.requests, 0);
    });
  });

  group('PinnedHttpClient — pin-derivation parity', () {
    test('SHA-256(cert.der) → base64 matches the documented pin format', () {
      // Sanity check: the documented pin format is base64(SHA-256(cert.der)).
      // Verify the math against a known input.
      final fakeDer = utf8.encode('hello world');
      final hash = sha256.convert(fakeDer).bytes;
      final pin = base64.encode(hash);
      expect(pin, 'uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=');
    });
  });
}

class _Cert {
  _Cert(this.certPem, this.keyPem);
  final List<int> certPem;
  final List<int> keyPem;

  /// base64(SHA-256(DER)), the documented pin format.
  String get pin {
    final body = utf8
        .decode(certPem)
        .split('\n')
        .where((l) => l.isNotEmpty && !l.startsWith('-----'))
        .join();
    return base64.encode(sha256.convert(base64.decode(body)).bytes);
  }
}

Future<void> _openssl(List<String> args) async {
  final r = await Process.run('openssl', args);
  if (r.exitCode != 0) {
    fail('openssl ${args.first} failed: ${r.stderr}');
  }
}

/// A throwaway CA for this run; the servers' leaves chain to it.
Future<_Cert> _testCa(Directory dir) async {
  final key = '${dir.path}/ca.key';
  final cert = '${dir.path}/ca.crt';
  await _openssl([
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-keyout',
    key,
    '-out',
    cert,
    '-days',
    '2',
    '-subj',
    '/CN=rakomi-pin-test-ca',
    '-addext',
    'basicConstraints=critical,CA:TRUE',
    '-addext',
    'keyUsage=critical,keyCertSign',
  ]);
  return _Cert(await File(cert).readAsBytes(), await File(key).readAsBytes());
}

/// A server leaf for 127.0.0.1 / localhost with its own key, signed by `ca`.
Future<_Cert> _leaf(Directory dir, _Cert ca, String name) async {
  final key = '${dir.path}/$name.key';
  final csr = '${dir.path}/$name.csr';
  final cert = '${dir.path}/$name.crt';
  final ext = '${dir.path}/$name.ext';
  await File(ext).writeAsString(
    'basicConstraints=critical,CA:FALSE\n'
    'keyUsage=critical,digitalSignature\n'
    'extendedKeyUsage=serverAuth\n'
    'subjectAltName=IP:127.0.0.1,DNS:localhost\n',
  );
  await _openssl([
    'req',
    '-new',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-keyout',
    key,
    '-out',
    csr,
    '-subj',
    '/CN=rakomi-pin-test-$name',
  ]);
  await _openssl([
    'x509',
    '-req',
    '-in',
    csr,
    '-CA',
    '${dir.path}/ca.crt',
    '-CAkey',
    '${dir.path}/ca.key',
    '-CAcreateserial',
    '-out',
    cert,
    '-days',
    '2',
    '-extfile',
    ext,
  ]);
  return _Cert(await File(cert).readAsBytes(), await File(key).readAsBytes());
}

class _TlsServer {
  _TlsServer._(this._server, this.pin);
  final HttpServer _server;
  final String pin;
  int requests = 0;

  int get port => _server.port;

  static Future<_TlsServer> start(_Cert cert) async {
    final ctx = SecurityContext()
      ..useCertificateChainBytes(cert.certPem)
      ..usePrivateKeyBytes(cert.keyPem);
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      ctx,
    );
    final s = _TlsServer._(server, cert.pin);
    server.listen((r) {
      s.requests++;
      r.response
        ..statusCode = 200
        ..close();
    });
    return s;
  }

  Future<void> close() => _server.close(force: true);
}

import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/rakomi_flutter.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel('rakomi_flutter/dpop');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <MethodCall>[];
  final x = base64UrlNoPad(List<int>.filled(32, 1));
  final y = base64UrlNoPad(List<int>.filled(32, 2));
  final signature = Uint8List.fromList(List<int>.generate(64, (i) => i));

  setUp(() {
    calls.clear();
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      switch (call.method) {
        case 'generateSessionKey':
          return <String, String>{'x': x, 'y': y};
        case 'sign':
          return signature;
        case 'destroySessionKey':
          return null;
      }
      throw MissingPluginException();
    });
  });

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('the key alias is per tenant and carries the DPoP prefix', () {
    expect(
      PlatformDpopSigner(tenantId: 'tenant-a').alias,
      'com.rakomi.dpop.tenant-a',
    );
    expect(() => PlatformDpopSigner(tenantId: ''), throwsArgumentError);
  });

  test('each call names the alias; signing sends the input bytes', () async {
    final signer = PlatformDpopSigner(tenantId: 'tenant-a');
    expect(await signer.publicCoordinates(), (x: x, y: y));
    final input = Uint8List.fromList(utf8.encode('header.payload'));
    expect(await signer.signEs256(input), signature);
    await signer.destroyKey();

    expect(calls.map((c) => c.method), [
      'generateSessionKey',
      'sign',
      'destroySessionKey',
    ]);
    for (final call in calls) {
      expect((call.arguments as Map)['alias'], 'com.rakomi.dpop.tenant-a');
    }
    expect((calls[1].arguments as Map)['signingInput'], input);
  });

  test(
    'the platform prover puts the keystore point and signature in the proof',
    () async {
      final prover = NativeKeystoreDpopProver.platform(tenantId: 'tenant-a');
      final proof = await prover.createProof(
        const DpopProofInput(
          htm: 'POST',
          htu: 'https://auth.example/oauth/token',
        ),
      );
      final parts = proof.split('.');
      final header =
          jsonDecode(
                utf8.decode(base64Url.decode(base64Url.normalize(parts[0]))),
              )
              as Map<String, Object?>;
      expect(header['alg'], 'ES256');
      expect(header['jwk'], {'kty': 'EC', 'crv': 'P-256', 'x': x, 'y': y});
      expect(parts[2], base64UrlNoPad(signature));
      // The signed bytes are exactly the JWS signing input.
      expect(
        (calls.last.arguments as Map)['signingInput'],
        utf8.encode('${parts[0]}.${parts[1]}'),
      );
    },
  );

  test('a keystore without a key point or signature fails the call', () async {
    messenger.setMockMethodCallHandler(channel, (call) async => null);
    final signer = PlatformDpopSigner(tenantId: 'tenant-a');
    await expectLater(signer.publicCoordinates(), throwsStateError);
    await expectLater(signer.signEs256(Uint8List(1)), throwsStateError);
  });

  test('a key point with an empty coordinate fails the call', () async {
    for (final point in <Map<String, String>>[
      <String, String>{'x': '', 'y': y},
      <String, String>{'x': x, 'y': ''},
    ]) {
      messenger.setMockMethodCallHandler(channel, (call) async => point);
      final signer = PlatformDpopSigner(tenantId: 'tenant-a');
      await expectLater(signer.publicCoordinates(), throwsStateError);
    }
  });

  test(
    'the key backing names the alias; unknown level is unknown, no key is null',
    () async {
      String? answer;
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return answer;
      });
      final signer = PlatformDpopSigner(tenantId: 'tenant-a');
      for (final value in DpopKeyBacking.values) {
        answer = value.name;
        expect(await signer.keyBacking(), value);
      }
      answer = 'quantumVault';
      expect(await signer.keyBacking(), DpopKeyBacking.unknown);
      answer = null;
      expect(await signer.keyBacking(), isNull);
      expect(calls.map((c) => c.method).toSet(), {'keyBacking'});
      for (final call in calls) {
        expect((call.arguments as Map)['alias'], 'com.rakomi.dpop.tenant-a');
      }
    },
  );

  test('without the plugin (web, desktop) every call fails', () async {
    messenger.setMockMethodCallHandler(channel, null);
    final prover = NativeKeystoreDpopProver.platform(tenantId: 'tenant-a');
    await expectLater(
      prover.createProof(
        const DpopProofInput(htm: 'POST', htu: 'https://auth.example/t'),
      ),
      throwsA(isA<MissingPluginException>()),
    );
    await expectLater(
      PlatformDpopSigner(tenantId: 'tenant-a').keyBacking(),
      throwsA(isA<MissingPluginException>()),
    );
  });
}

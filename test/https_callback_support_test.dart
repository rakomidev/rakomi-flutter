import 'dart:io' show Platform;

import 'package:flutter/foundation.dart'
    show
        TargetPlatform,
        debugDefaultTargetPlatformOverride,
        defaultTargetPlatform;
import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/rakomi_flutter.dart'
    show DefaultRakomiNativeAdapter;
import 'package:rakomi_flutter/src/native/https_callback.dart';

void main() {
  adapterWiring();
  bool supported(TargetPlatform p, String v, {bool isWeb = false}) =>
      httpsCallbackSupported(
        platform: p,
        isWeb: isWeb,
        operatingSystemVersion: v,
      );

  group('iOS: https callback from 17.4', () {
    for (final v in <String>[
      'Version 16.7.10 (Build 20H350)',
      'Version 17.0 (Build 21A329)',
      'Version 17.3.1 (Build 21D61)',
      'Version 3.0',
      '',
      'unknown',
    ]) {
      test('"$v" is refused', () {
        expect(supported(TargetPlatform.iOS, v), isFalse);
      });
    }
    for (final v in <String>[
      'Version 17.4 (Build 21E219)',
      'Version 17.4.1 (Build 21E236)',
      'Version 18.0 (Build 22A3354)',
      'Version 26.1 (Build 23B85)',
    ]) {
      test('"$v" is accepted', () {
        expect(supported(TargetPlatform.iOS, v), isTrue);
      });
    }
  });

  group('macOS: https callback from 14.4', () {
    for (final v in <String>[
      'Version 13.6.9 (Build 22G830)',
      'Version 14.3.1 (Build 23D60)',
    ]) {
      test('"$v" is refused', () {
        expect(supported(TargetPlatform.macOS, v), isFalse);
      });
    }
    for (final v in <String>[
      'Version 14.4 (Build 23E214)',
      'Version 15.1 (Build 24B83)',
    ]) {
      test('"$v" is accepted', () {
        expect(supported(TargetPlatform.macOS, v), isTrue);
      });
    }
  });

  test('Android, desktop and web are not affected by the OS version', () {
    for (final p in <TargetPlatform>[
      TargetPlatform.android,
      TargetPlatform.linux,
      TargetPlatform.windows,
      TargetPlatform.fuchsia,
    ]) {
      expect(supported(p, ''), isTrue, reason: '$p');
    }
    expect(supported(TargetPlatform.iOS, '', isWeb: true), isTrue);
  });
}

/// The adapter's own wiring: `supportsHttpsCallback` of the real
/// `DefaultRakomiNativeAdapter` reads `defaultTargetPlatform` and the OS
/// version, so an iPhone on 17.3 gets `false` from the adapter itself.
void adapterWiring() {
  group('DefaultRakomiNativeAdapter.supportsHttpsCallback', () {
    TestWidgetsFlutterBinding.ensureInitialized();
    tearDown(() => debugDefaultTargetPlatformOverride = null);

    for (final (version, expected) in <(String, bool)>[
      ('Version 17.3.1 (Build 21D61)', false),
      ('Version 17.4 (Build 21E219)', true),
    ]) {
      test('iOS "$version" → $expected', () {
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
        final adapter = DefaultRakomiNativeAdapter(
          operatingSystemVersion: version,
        );
        expect(adapter.supportsHttpsCallback, expected);
      });
    }

    for (final (platform, expected) in <(TargetPlatform, bool)>[
      (TargetPlatform.iOS, true),
      (TargetPlatform.macOS, true),
      (TargetPlatform.android, false),
    ]) {
      test(
        'ephemeralBrowserSessionGuaranteed on ${platform.name} → $expected',
        () {
          debugDefaultTargetPlatformOverride = platform;
          expect(
            DefaultRakomiNativeAdapter().ephemeralBrowserSessionGuaranteed,
            expected,
          );
        },
      );
    }

    test('Android on any version → true', () {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      final adapter = DefaultRakomiNativeAdapter(operatingSystemVersion: '7');
      expect(adapter.supportsHttpsCallback, isTrue);
    });

    test('without an override it reads this host\'s real OS version', () {
      final adapter = DefaultRakomiNativeAdapter();
      expect(
        adapter.supportsHttpsCallback,
        httpsCallbackSupported(
          platform: defaultTargetPlatform,
          isWeb: false,
          operatingSystemVersion: Platform.operatingSystemVersion,
        ),
      );
    });
  });
}

import 'dart:async';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';

/// In-memory fake `RakomiNativeAdapter` for tests.
class FakeRakomiNativeAdapter extends RakomiNativeAdapter {
  FakeRakomiNativeAdapter({
    this.biometricResult = const BiometricSuccess(),
    this.systemBrowserResult,
    this.connectivityInitial = true,
    this.httpsCallback = true,
    this.ephemeralGuaranteed = true,
  });

  /// What [ephemeralBrowserSessionGuaranteed] answers (`true` = iOS, `false`
  /// = Android, where an ephemeral tab depends on the browser).
  bool ephemeralGuaranteed;

  @override
  bool get ephemeralBrowserSessionGuaranteed => ephemeralGuaranteed;

  BiometricResult biometricResult;
  String? systemBrowserResult;
  bool connectivityInitial;

  /// What [supportsHttpsCallback] answers (`false` = iOS before 17.4 or
  /// macOS before 14.4).
  bool httpsCallback;

  final Map<String, String> _secure = <String, String>{};
  final Map<String, String> _marker = <String, String>{};
  final StreamController<Uri> _deepLink = StreamController<Uri>.broadcast();
  final StreamController<void> _resumed = StreamController<void>.broadcast();
  final StreamController<bool> _connectivity =
      StreamController<bool>.broadcast();

  /// Takes the place of [mockClient], which reads every request whole.
  http.Client? client;

  http_test.MockClient mockClient = http_test.MockClient((
    http.Request r,
  ) async {
    return http.Response(
      '{}',
      200,
      headers: <String, String>{'content-type': 'application/json'},
    );
  });

  @override
  Future<String?> storageRead(String key) async {
    await beforeRead?.call(key);
    return _secure[key];
  }

  /// Awaited before every read (throw to fail the read).
  Future<void> Function(String key)? beforeRead;

  /// Awaited before every write (throw to fail the write).
  Future<void> Function(String key, String value)? beforeWrite;

  @override
  Future<void> storageWrite(String key, String value) async {
    await beforeWrite?.call(key, value);
    _secure[key] = value;
  }

  /// Awaited before every delete (hold it, or throw to fail the delete).
  Future<void> Function(String key)? beforeDelete;

  @override
  Future<void> storageDelete(String key) async {
    await beforeDelete?.call(key);
    _secure.remove(key);
  }

  @override
  Future<Map<String, String>> storageReadByPrefix(String prefix) async {
    return Map.fromEntries(
      _secure.entries.where((e) => e.key.startsWith(prefix)),
    );
  }

  @override
  Future<String?> markerRead(String key) async => _marker[key];

  @override
  Future<void> markerWrite(String key, String value) async {
    _marker[key] = value;
  }

  /// Every browser launch, in order.
  final List<({Uri url, Uri callbackUri, bool preferEphemeral})> launches =
      <({Uri url, Uri callbackUri, bool preferEphemeral})>[];

  /// When set, answers a launch instead of [systemBrowserResult].
  Future<String> Function(Uri url, Uri callbackUri)? onLaunch;

  @override
  Future<String> launchSystemBrowser(
    Uri url, {
    required Uri callbackUri,
    required bool preferEphemeral,
  }) async {
    launches.add((
      url: url,
      callbackUri: callbackUri,
      preferEphemeral: preferEphemeral,
    ));
    final handler = onLaunch;
    if (handler != null) return handler(url, callbackUri);
    final r = systemBrowserResult;
    if (r == null) throw Exception('CANCELED');
    return r;
  }

  @override
  bool get supportsHttpsCallback => httpsCallback;

  /// How many times [dismissSystemBrowser] was called.
  int dismissCount = 0;

  /// [dismissSystemBrowser] throws (the platform has nothing to close).
  bool dismissThrows = false;

  @override
  Future<void> dismissSystemBrowser() async {
    dismissCount++;
    if (dismissThrows) throw StateError('no browser to dismiss');
  }

  @override
  Stream<Uri> get deepLinkStream => _deepLink.stream;

  @override
  Future<Uri?> getInitialDeepLink() async => initialDeepLink;

  /// The link that started the app (cold start), if any.
  Uri? initialDeepLink;

  @override
  Future<bool> get biometricAvailable async => true;

  @override
  Future<bool> get supportsNativePasskey async => false;

  /// How many times a biometric prompt was requested.
  int biometricRequestCount = 0;

  @override
  Future<BiometricResult> requestBiometric({required String reason}) async {
    biometricRequestCount++;
    return biometricResult;
  }

  @override
  Stream<void> get appResumed => _resumed.stream;

  void simulateAppResume() => _resumed.add(null);
  void simulateDeepLink(Uri u) => _deepLink.add(u);
  void simulateConnectivity(bool online) => _connectivity.add(online);

  @override
  Future<bool> get online async => connectivityInitial;

  @override
  Stream<bool> get connectivityChanges => _connectivity.stream;

  @override
  Object get httpClient => client ?? mockClient;

  @override
  Future<void> dispose() async {
    await _deepLink.close();
    await _resumed.close();
    await _connectivity.close();
  }
}

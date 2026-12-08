import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:rakomi_flutter/rakomi_flutter.dart';

/// The SDK's dictionaries: every shipped locale carries the English key set
/// with the same placeholders, and the English fallback in code mirrors
/// `assets/i18n/en.json`.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Map<String, String> read(String locale) =>
      (jsonDecode(File('assets/i18n/$locale.json').readAsStringSync())
              as Map<String, Object?>)
          .map((k, v) => MapEntry(k, v as String));

  Set<String> placeholders(String s) =>
      RegExp(r'\{(\w+)\}').allMatches(s).map((m) => m.group(1)!).toSet();

  final en = read('en');

  test('ships exactly en, pl, de, fr, es', () {
    final files = Directory('assets/i18n')
        .listSync()
        .map((f) => f.uri.pathSegments.last.replaceAll('.json', ''))
        .toSet();
    expect(files, RakomiI18n.supportedLocales.toSet());
  });

  for (final locale in RakomiI18n.supportedLocales) {
    test('$locale: same keys and placeholders as en, nothing empty', () {
      final dict = read(locale);
      expect(dict.keys.toSet(), en.keys.toSet());
      for (final key in en.keys) {
        expect(dict[key]!.trim(), isNotEmpty, reason: '$locale $key');
        expect(
          placeholders(dict[key]!),
          placeholders(en[key]!),
          reason: '$locale $key',
        );
      }
    });
  }

  test('the English fallback in code mirrors en.json', () {
    expect(RakomiI18n.fallbackEn, en);
  });

  test('load picks the language of a regional locale', () async {
    final i18n = await RakomiI18n.load('pl_PL');
    expect(i18n.t('sign_in.title'), read('pl')['sign_in.title']);
    expect(
      i18n.t('sign_in.email_code.sent', params: {'email': 'a@b.eu'}),
      'Wysłaliśmy 6-cyfrowy kod na adres a@b.eu.',
    );
  });

  test('an unsupported locale loads English', () async {
    final i18n = await RakomiI18n.load('ja');
    expect(i18n.t('sign_in.title'), en['sign_in.title']);
  });
}

/// Lightweight i18n helper for the SDK's own strings. Loads the JSON
/// dictionaries the package ships in `assets/i18n/<locale>.json` (`en`, `pl`,
/// `de`, `fr`, `es`); `RakomiSignInForm` renders through it.
///
/// The keys are this SDK's own (`sign_in.*`, `mfa.*`, `errors.*`, …); every
/// shipped locale carries the same key set and placeholders (asserted by
/// `test/i18n_test.dart`).
///
/// This is NOT a full i18n framework — only enough for SDK strings.
/// Consumers SHOULD use `intl` or `easy_localization` for app-level strings.
library;

import 'dart:convert';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter/services.dart' show rootBundle;

class RakomiI18n {
  RakomiI18n._(this._dict);

  final Map<String, String> _dict;

  /// The locales the package ships a dictionary for.
  static const List<String> supportedLocales = <String>[
    'en',
    'pl',
    'de',
    'fr',
    'es',
  ];

  /// Loads the dictionary of [locale] (a language code such as `pl`; a
  /// region suffix such as `pl_PL` or `pl-PL` is ignored). An unsupported
  /// locale loads English.
  static Future<RakomiI18n> load(String locale) async {
    final language = locale.split(RegExp('[-_]')).first.toLowerCase();
    final code = supportedLocales.contains(language) ? language : 'en';
    try {
      // `load`, not `loadString`: the string cache would hand a later
      // caller a future completed in an earlier zone (a widget test of an
      // app embedding the form then never sees the dictionary).
      final bytes = await rootBundle.load(
        'packages/rakomi_flutter/assets/i18n/$code.json',
      );
      final json = utf8.decode(
        bytes.buffer.asUint8List(bytes.offsetInBytes, bytes.lengthInBytes),
      );
      final dict = (jsonDecode(json) as Map<String, Object?>).map(
        (k, v) => MapEntry(k, v as String),
      );
      return RakomiI18n._(dict);
    } catch (_) {
      // The asset bundle could not be read: English from code.
      return RakomiI18n._(fallbackEn);
    }
  }

  /// Synchronous in-memory factory used by tests + the fallback path. Tests
  /// pass `RakomiI18n.fromMap({...})` to avoid asset bundle setup.
  factory RakomiI18n.fromMap(Map<String, String> dict) => RakomiI18n._(dict);

  /// English from code, used before a dictionary has loaded and when the
  /// asset bundle cannot be read.
  factory RakomiI18n.english() => RakomiI18n._(fallbackEn);

  String t(String key, {Map<String, Object?>? params}) {
    var s = _dict[key] ?? fallbackEn[key] ?? key;
    if (params != null) {
      params.forEach((k, v) {
        s = s.replaceAll('{$k}', '$v');
      });
    }
    return s;
  }

  /// Mirrors `assets/i18n/en.json` key for key (asserted by
  /// `test/i18n_test.dart`).
  @visibleForTesting
  static const Map<String, String> fallbackEn = <String, String>{
    'sign_in.title': 'Sign in',
    'sign_in.email_label': 'Email',
    'sign_in.password_label': 'Password',
    'sign_in.submit': 'Sign in',
    'sign_in.continue_with': 'Continue with {provider}',
    'sign_in.magic_link_sent': 'We sent you a magic link.',
    'sign_in.otp_sent': 'We sent you a one-time code.',
    'sign_in.otp_label': 'Code',
    'mfa.totp.title': 'Verify',
    'mfa.totp.label': 'Authentication code',
    'mfa.totp.hint': 'Enter the 6-digit code from your authenticator app.',
    'mfa.unavailable.title': 'Multi-factor not available',
    'mfa.unavailable.message': 'Sign in via your registered passwordless flow.',
    'user_avatar.signed_in_as': 'Signed in as {email}',
    'user_avatar.session_expires': 'Session expires {time}',
    'user_avatar.sign_out': 'Sign out',
    'biometric.prompt': 'Unlock',
    'errors.network': 'Network error. Please try again.',
    'errors.invalid_credentials': 'Invalid email or password.',
    'errors.rate_limited': 'Too many attempts. Try again later.',
    'errors.unknown': 'Something went wrong.',
    'sign_in.or': 'or',
    'sign_in.email_required': 'Enter your email address.',
    'sign_in.back': 'Use another sign-in method',
    'sign_in.email_code.request': 'Email me a sign-in code',
    'sign_in.email_code.title': 'Enter your code',
    'sign_in.email_code.sent': 'We sent a 6-digit code to {email}.',
    'sign_in.email_code.already_sent':
        'A code was sent to {email} moments ago and is still valid. Enter it below.',
    'sign_in.email_code.label': '6-digit code',
    'sign_in.email_code.resend': 'Send a new code',
    'sign_in.email_code.resend_in': 'Send a new code in {seconds}\u00a0s',
    'sign_in.magic_link.request': 'Email me a sign-in link',
    'sign_in.magic_link.title': 'Check your email',
    'sign_in.magic_link.sent':
        'We sent a sign-in link to {email}. Open it on this device to finish signing in.',
    'sign_in.magic_link.resend': 'Send a new link',
    'sign_in.magic_link.resend_in': 'Send a new link in {seconds}\u00a0s',
    'mfa.totp.submit': 'Verify',
    'errors.rate_limited_retry':
        'Too many attempts. Try again in {seconds}\u00a0s.',
    'errors.otp_format': 'Enter the 6-digit code.',
    'errors.otp_invalid':
        'This code is wrong or has expired. Check it or request a new one.',
    'errors.totp_invalid':
        'This code is wrong. Enter the current code from your authenticator app.',
    'errors.magic_link_invalid':
        'This sign-in link is invalid or has expired. Request a new one.',
    'errors.magic_link_resent':
        'For your security, we sent a new sign-in link. Open the newest email.',
    'errors.sign_in_failed': 'Sign-in failed. Try again or use another method.',
    'errors.magic_link_not_requested':
        'This sign-in link was not requested on this device, or the request has expired. Request a new one.',
    'errors.magic_link_other_account':
        'This sign-in link is for a different email address. Request a new one.',
    'errors.magic_link_account_switch':
        'Another account is signed in on this device. Sign out first, then open the link again.',
    'errors.bot_challenge_failed':
        'The security check did not go through. Please try again.',
    'errors.bot_challenge_unavailable':
        'The security check is not available right now. Try again in a moment.',
  };
}

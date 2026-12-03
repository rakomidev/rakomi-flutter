import 'package:flutter/foundation.dart' show TargetPlatform;

/// Whether `flutter_web_auth_2` can return a claimed `https` redirect
/// (RFC 8252 §7.2) on [platform] at [operatingSystemVersion]
/// (`Platform.operatingSystemVersion`, e.g. `Version 17.4.1 (Build 21E236)`).
///
/// iOS before 17.4 and macOS before 14.4 have no
/// `ASWebAuthenticationSession.Callback.https`; `flutter_web_auth_2` then
/// passes `https` as a custom callback scheme, the sheet never intercepts the
/// redirect and sign-in never returns. A version that does not parse counts
/// as unsupported. Android (App Links, verified since API 23; Flutter's
/// minimum is 24), the web and the desktop platforms are not affected.
bool httpsCallbackSupported({
  required TargetPlatform platform,
  required bool isWeb,
  required String operatingSystemVersion,
}) {
  if (isWeb) return true;
  final (int, int) minimum;
  switch (platform) {
    case TargetPlatform.iOS:
      minimum = (17, 4);
    case TargetPlatform.macOS:
      minimum = (14, 4);
    case TargetPlatform.android:
    case TargetPlatform.fuchsia:
    case TargetPlatform.linux:
    case TargetPlatform.windows:
      return true;
  }
  final match = RegExp(r'(\d+)(?:\.(\d+))?').firstMatch(operatingSystemVersion);
  if (match == null) return false;
  final major = int.tryParse(match.group(1)!);
  final minor = int.tryParse(match.group(2) ?? '0');
  if (major == null || minor == null) return false;
  return major > minimum.$1 || (major == minimum.$1 && minor >= minimum.$2);
}

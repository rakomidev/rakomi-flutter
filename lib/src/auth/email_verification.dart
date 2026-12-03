import 'package:meta/meta.dart';

import 'errors.dart';

/// What `RakomiAuth.verifyEmail` reports.
///
/// Verification does not sign anyone in. [error] is set when the call failed
/// (the same error is also emitted as the auth state, like every other flow);
/// the other fields are then their defaults.
@immutable
class EmailVerificationResult {
  const EmailVerificationResult({
    this.email,
    this.alreadyVerified = false,
    this.credentialsReset = false,
    this.error,
  });

  /// The verified address, when the API names it.
  final String? email;

  /// The address was verified before this call.
  final bool alreadyVerified;

  /// The verification was the first proof of the address and carried no
  /// matching sign-up binding (another device or browser): every credential set
  /// before it ended, the registration password included. Tell the user to set
  /// a new password (forgot password).
  final bool credentialsReset;

  /// Set when the call failed.
  final SdkError? error;

  bool get ok => error == null;
}

/// The registering-device bindings of one sign-up flow.
///
/// `/v1/auth/register` answers a `signup_binding`; every
/// `/v1/auth/resend-verification` answers a new one. They go back with the
/// verification token, so the password chosen at registration survives the
/// first verification on this device (and only there).
///
/// The client cannot tell a real binding from a decoy (a same-shape random value
/// when no mail went out), so it keeps a LIST: a resend appends and never
/// replaces, otherwise a resend that mailed no link would drop the binding of
/// the still-valid earlier link. The list keeps the five newest values (the most
/// the API accepts). In memory only, per controller (one controller, one
/// publishable key); never written to secure storage, preferences or a file.
@internal
class SignupBindings {
  static const int maximum = 5;
  static final RegExp _shape = RegExp(r'^[0-9a-f]{64}$');

  final List<String> _values = <String>[];

  /// Appends [value]; a missing or malformed value is ignored, a repeat moves
  /// to the newest position, the oldest values beyond [maximum] drop.
  void append(Object? value) {
    if (value is! String || !_shape.hasMatch(value)) return;
    _values.remove(value);
    _values.add(value);
    while (_values.length > maximum) {
      _values.removeAt(0);
    }
  }

  void clear() => _values.clear();

  /// The request field: the whole list, or `null` (field omitted) when empty.
  List<String>? get requestValue =>
      _values.isEmpty ? null : List<String>.unmodifiable(_values);
}

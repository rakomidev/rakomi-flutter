/// Bot challenge (Cloudflare Turnstile) on password sign-in and sign-up.
///
/// An environment can require that `POST /v1/auth/login` and
/// `POST /v1/auth/register`, called with a publishable key, carry a
/// `turnstile_token`: a single-use Turnstile token solved with the
/// environment's own site key, for the action of the call, on a host of one of
/// the environment's allowed redirect URIs.
library;

import 'dart:async' show FutureOr;

import 'package:http/http.dart' as http;

import '../internal/http_client.dart' show decodeJsonBody;
import 'errors.dart';

/// The Turnstile action a token must be solved for; [name] is the value the
/// widget is rendered with.
enum BotChallengeAction { register, login }

/// Supplies a Turnstile token for one call. Asked once per call, just before
/// the request is sent; return a fresh token each time, or `null` when there is
/// none.
typedef BotChallengeTokenProvider =
    FutureOr<String?> Function(BotChallengeAction action);

/// The Turnstile widget configuration of an environment that requires a bot
/// challenge.
class BotChallengeConfig {
  const BotChallengeConfig({required this.siteKey});

  /// The environment's Turnstile site key (public).
  final String siteKey;
}

/// Site keys are short opaque strings; anything else is not rendered.
final RegExp _siteKeyShape = RegExp(r'^[A-Za-z0-9_-]{1,128}$');

/// Reads the bot-challenge fields of a `GET /v1/auth/config` answer.
BotChallengeConfig? parseBotChallengeConfig(Map<String, Object?> body) {
  if (body['bot_challenge_required'] != true) return null;
  final siteKey = body['bot_challenge_site_key'];
  return siteKey is String && _siteKeyShape.hasMatch(siteKey)
      ? BotChallengeConfig(siteKey: siteKey)
      : null;
}

const Map<String, SdkErrorReason> _reasonByCode = <String, SdkErrorReason>{
  'bot/challenge_required': SdkErrorReason.challengeMissing,
  'bot/challenge_failed': SdkErrorReason.challengeInvalid,
  'bot/challenge_unavailable': SdkErrorReason.challengeUnavailable,
};

/// The [SdkErrorCode.botChallengeFailed] error of an answer that refuses the
/// bot challenge; `null` for any other answer.
SdkError? botChallengeError(http.Response r) {
  if (r.statusCode < 400) return null;
  final Object? code;
  try {
    code = decodeJsonBody(r)['code'];
  } catch (_) {
    return null; // Not a JSON object: some other failure.
  }
  final reason = _reasonByCode[code];
  if (reason == null) return null;
  return SdkError(
    code: SdkErrorCode.botChallengeFailed,
    reason: reason,
    errorMessage: '$code',
    httpStatus: r.statusCode,
  );
}

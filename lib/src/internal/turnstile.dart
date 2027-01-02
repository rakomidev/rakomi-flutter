/// The Cloudflare Turnstile widget of the pre-built form, on the web only: iOS
/// and Android have no browser page to solve a challenge on, so there the app
/// supplies the token.
library;

import 'package:flutter/foundation.dart' show ValueChanged, visibleForTesting;
import 'package:flutter/widgets.dart' show VoidCallback, Widget;

import '../auth/bot_challenge.dart' show BotChallengeAction;
import 'turnstile_stub.dart'
    if (dart.library.js_interop) 'turnstile_web.dart'
    as platform;

/// Builds the widget for one site key and action.
///
/// `onToken` gets each solved token, and `null` when the current one expires.
/// `onUnavailable` is called when the widget cannot run (its script did not
/// load). A higher `attempt` discards the token and asks for a new one, or
/// loads the script again after a failure.
typedef TurnstileBuilder =
    Widget Function({
      required String siteKey,
      required BotChallengeAction action,
      required int attempt,
      required ValueChanged<String?> onToken,
      required VoidCallback onUnavailable,
    });

TurnstileBuilder? _override;

/// Replaces the platform's widget in tests; `null` restores it.
@visibleForTesting
void debugSetTurnstileBuilder(TurnstileBuilder? builder) => _override = builder;

/// This platform's widget builder; `null` where the SDK renders none.
TurnstileBuilder? turnstileBuilder() =>
    _override ?? platform.platformTurnstileBuilder();

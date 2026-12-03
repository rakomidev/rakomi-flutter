import 'package:flutter/cupertino.dart';
import 'package:flutter/foundation.dart'
    show TargetPlatform, defaultTargetPlatform;
import 'package:flutter/material.dart';

import '../auth/social_provider.dart';
import '../oauth/social_auth.dart';
import 'provider.dart';

/// One-tap social sign-in button. Wraps `RakomiAuth.signInWithProvider`.
class RakomiSignInButton extends StatelessWidget {
  const RakomiSignInButton({
    super.key,
    required this.provider,
    this.label,
    this.style,
  });

  final SocialProvider provider;
  final String? label;
  final ButtonStyle? style;

  bool get _isCupertino => defaultTargetPlatform == TargetPlatform.iOS;

  @override
  Widget build(BuildContext context) {
    final auth = RakomiProvider.maybeOf(context);
    if (auth == null) return const SizedBox.shrink();
    // Fail closed: without a configured `clientId`, the browser/PKCE flow
    // can never complete — see `oauth/social_auth.dart`'s doc comment.
    final clientId = auth.clientId;
    if (clientId == null || clientId.isEmpty) return const SizedBox.shrink();
    final providerWidget = context
        .findAncestorWidgetOfExactType<RakomiProvider>();
    // Fail closed, like a missing clientId: with no RakomiProvider above there is no registered redirect URI (a
    // made-up fallback is a URI the server never registered).
    if (providerWidget == null) return const SizedBox.shrink();
    final redirectUri = providerWidget.redirectUri;
    final text = label ?? 'Continue with ${provider.wire}';
    return Semantics(
      button: true,
      label: text,
      child: _isCupertino
          ? CupertinoButton(
              onPressed: () =>
                  performSocialSignIn(auth, provider, redirectUri: redirectUri),
              child: Text(text),
            )
          : OutlinedButton(
              style: style,
              onPressed: () =>
                  performSocialSignIn(auth, provider, redirectUri: redirectUri),
              child: Text(text),
            ),
    );
  }
}

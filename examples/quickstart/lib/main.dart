// SPDX-License-Identifier: MIT

import 'package:flutter/material.dart';
import 'package:rakomi_flutter/rakomi_flutter.dart';

import 'config.dart';

/// A single-screen Flutter app that signs a user in with Rakomi, shows the
/// resulting session, refreshes it and signs out. The integration is one
/// widget — `RakomiProvider` — plus `RakomiAuthGate`: everything else on
/// screen is the SDK's own UI.
void main() {
  runApp(const QuickstartApp());
}

class QuickstartApp extends StatelessWidget {
  const QuickstartApp({super.key});

  @override
  Widget build(BuildContext context) {
    const config = QuickstartConfig.fromEnvironment;
    return MaterialApp(
      title: 'Rakomi quickstart',
      theme: ThemeData(useMaterial3: true, colorSchemeSeed: Colors.indigo),
      home: RakomiProvider(
        publishableKey: config.publishableKey,
        apiBaseUrl: config.apiBaseUrl,
        redirectUri: kRedirectUri,
        clientId: config.oauthClientId.isEmpty ? null : config.oauthClientId,
        issuer: config.issuer,
        child: const _HomeScreen(),
      ),
    );
  }
}

class _HomeScreen extends StatelessWidget {
  const _HomeScreen();

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Rakomi quickstart'),
        actions: const <Widget>[
          Padding(
            padding: EdgeInsets.symmetric(horizontal: 12),
            child: RakomiUserAvatar(),
          ),
        ],
      ),
      body: RakomiAuthGate(
        signedIn: (context, user) => _ProfileView(user: user),
        signedOut: (context) => const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: RakomiSignInForm(
              providers: <SocialProvider>[
                SocialProvider.google,
                SocialProvider.github,
              ],
            ),
          ),
        ),
        loading: (context) => const Center(child: CircularProgressIndicator()),
      ),
    );
  }
}

class _ProfileView extends StatefulWidget {
  const _ProfileView({required this.user});

  final User user;

  @override
  State<_ProfileView> createState() => _ProfileViewState();
}

class _ProfileViewState extends State<_ProfileView> {
  bool _busy = false;
  String? _status;

  Future<void> _refresh(RakomiAuth auth) async {
    setState(() {
      _busy = true;
      _status = null;
    });
    try {
      await auth.refreshTokens();
      setState(() => _status = 'Session refreshed.');
    } catch (e) {
      setState(() => _status = 'Refresh failed: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _signOut(RakomiAuth auth) async {
    setState(() => _busy = true);
    await auth.signOut();
  }

  @override
  Widget build(BuildContext context) {
    final auth = RakomiProvider.of(context);
    final user = widget.user;
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Text(
              'Signed in as ${user.displayName ?? user.email}',
              style: Theme.of(context).textTheme.headlineSmall,
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 12),
            Text('User ID: ${user.id}', textAlign: TextAlign.center),
            Text(
              'Email verified: ${user.emailVerified}',
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 24),
            OutlinedButton.icon(
              icon: const Icon(Icons.fingerprint),
              label: const Text('Unlock with biometric'),
              onPressed: _busy
                  ? null
                  : () async {
                      final ok = await auth.unlockWithBiometric(
                        reason: 'Confirm it is you',
                      );
                      setState(
                        () => _status = ok
                            ? 'Biometric unlock succeeded.'
                            : 'Biometric unlock failed or unavailable.',
                      );
                    },
            ),
            const SizedBox(height: 8),
            OutlinedButton.icon(
              icon: const Icon(Icons.refresh),
              label: const Text('Refresh session'),
              onPressed: _busy ? null : () => _refresh(auth),
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              icon: const Icon(Icons.logout),
              label: const Text('Sign out'),
              onPressed: _busy ? null : () => _signOut(auth),
            ),
            if (_status != null) ...<Widget>[
              const SizedBox(height: 16),
              Text(_status!, textAlign: TextAlign.center),
            ],
          ],
        ),
      ),
    );
  }
}

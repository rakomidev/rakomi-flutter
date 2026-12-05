// SPDX-License-Identifier: MIT

/// Quickstart configuration, read at build time via `--dart-define`.
///
/// `RAKOMI_ISSUER` is required: the app has no default issuer, and
/// `RakomiProvider` refuses to start without one. Run with:
///
/// ```sh
/// flutter run \
///   --dart-define=RAKOMI_API_BASE_URL=https://api.rakomi.com \
///   --dart-define=RAKOMI_PUBLISHABLE_KEY=pk_live_... \
///   --dart-define=RAKOMI_OAUTH_CLIENT_ID=oauth_client_... \
///   --dart-define=RAKOMI_ISSUER=https://api.rakomi.com/t/tn_...
/// ```
class QuickstartConfig {
  const QuickstartConfig({
    required this.apiBaseUrl,
    required this.publishableKey,
    required this.oauthClientId,
    required this.issuer,
  });

  final String apiBaseUrl;
  final String publishableKey;

  /// OAuth 2.1 public-client id for the browser/PKCE social sign-in buttons
  /// `RakomiSignInForm` renders — a DIFFERENT credential from
  /// [publishableKey] (see `RakomiAuth.clientId`'s doc comment). Empty by
  /// default: with no client id configured, the SDK fails closed and the
  /// form simply renders no provider buttons rather than ones that can
  /// never complete a sign-in.
  final String oauthClientId;

  /// The issuer of the environment this app signs in to — the exact `iss`
  /// its tokens carry: `https://api.rakomi.com/t/tn_...` for the default
  /// environment, `https://api.rakomi.com/t/tn_.../<environment slug>` for
  /// any other. Tokens are verified only against the keys named in this
  /// issuer's discovery document. Required: there is no default, and an
  /// empty value makes `RakomiProvider` throw at construction.
  final String issuer;

  static const QuickstartConfig fromEnvironment = QuickstartConfig(
    apiBaseUrl: String.fromEnvironment(
      'RAKOMI_API_BASE_URL',
      defaultValue: 'http://localhost:3001',
    ),
    publishableKey: String.fromEnvironment(
      'RAKOMI_PUBLISHABLE_KEY',
      defaultValue: 'pk_test_demo',
    ),
    oauthClientId: String.fromEnvironment('RAKOMI_OAUTH_CLIENT_ID'),
    issuer: String.fromEnvironment('RAKOMI_ISSUER'),
  );
}

/// The custom-scheme redirect URI this app registers on every platform, and
/// the value an OAuth client on the tenant must carry byte for byte
/// (RFC 8252 §7.1 reverse-DNS private-use scheme).
const String kRedirectUri = 'com.rakomi.quickstart://callback';

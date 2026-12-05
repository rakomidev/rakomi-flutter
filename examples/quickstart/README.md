<!-- SPDX-License-Identifier: MIT -->

# Rakomi Flutter quickstart

A single-screen Flutter app that signs a user in with Rakomi, shows the resulting session,
refreshes it and signs out. The integration is one widget — `RakomiProvider` — plus
`RakomiAuthGate`: everything else on screen is the SDK's own UI.

## Run it

```sh
flutter pub get
flutter run -d ios --dart-define=RAKOMI_ISSUER=https://api.rakomi.com/t/tn_...   # or -d macos, or -d chrome
```

The app needs the issuer of your environment and has no default for it, so pass it with
`--dart-define` (the other values default to a local API and a placeholder publishable key):

```sh
flutter run \
  --dart-define=RAKOMI_API_BASE_URL=https://api.rakomi.com \
  --dart-define=RAKOMI_PUBLISHABLE_KEY=pk_live_... \
  --dart-define=RAKOMI_OAUTH_CLIENT_ID=oauth_client_... \
  --dart-define=RAKOMI_ISSUER=https://api.rakomi.com/t/tn_...
```

`RAKOMI_ISSUER` is required. It is your environment's issuer — every environment is its own issuer with its own
signing keys (`https://api.rakomi.com/t/tn_...` for the default environment,
`https://api.rakomi.com/t/tn_.../<environment slug>` for any other). The SDK requires a token's
`iss` to equal it exactly and verifies only against the keys at the `jwks_uri` in that issuer's
discovery document.

Requires Flutter 3.41 or later. For iOS, Xcode and a simulator or device; for macOS, Xcode; the
web target needs no native toolchain. The app depends on `rakomi_flutter` by relative path, so a
breaking SDK change fails this app's build in the same commit.

## How it works

1. **One widget installs auth.** `RakomiProvider` in `lib/main.dart` creates the auth controller,
   restores any session already in platform secure storage, and starts listening for the
   custom-scheme redirect that ends a browser sign-in.
2. **The gate replaces your own "am I signed in" flag.** `RakomiAuthGate` renders one of three
   branches — signed in, signed out, loading — from the SDK's auth state.
3. **The sign-in UI is the SDK's.** `RakomiSignInForm` is the whole of the signed-out branch:
   email and password, the social providers, and the TOTP step when the tenant asks for one.
4. **A profile with no extra request.** The signed-in screen reads the user the SDK already
   decoded from the verified access token. Nothing is fetched to draw it.
5. **Refresh, sign-out, biometric unlock.** Three buttons, three SDK calls.

## Setup

`lib/config.dart` holds the publishable key, the OAuth client id, the API base URL and the issuer, all
overridable at build time through `--dart-define` (see above) — how the same build is pointed at
a different tenant.

The publishable key identifies a tenant and carries no authority of its own; it is not a secret
and does not belong in a secrets store. The tokens that do carry authority are minted by the
server and kept in platform secure storage by the SDK.

The OAuth client id is a SEPARATE credential from the publishable key — it identifies a public
OAuth client registered for the browser/PKCE hosted-login flow the social sign-in buttons use.
Leave it unset and the SDK fails closed: no provider buttons render, and calling the flow
programmatically returns a typed "not configured" error instead of opening a browser session
that can never complete.

The app registers `com.rakomi.quickstart` as a custom URL scheme on iOS and macOS
(`ios/Runner/Info.plist`, `macos/Runner/Info.plist`), and `lib/config.dart`'s `kRedirectUri`
points at `com.rakomi.quickstart://callback`. Register the same URI, byte for byte, on the OAuth
client you sign in against.

## Caveats

- Not a passkey, biometric-unlock-at-launch, or Sign in with Apple demo. The SDK supports
  biometric unlock (see the button on the signed-in screen) and TOTP; this app deliberately shows
  the shortest path to a session and nothing else.
- The social buttons the sign-in form renders are the providers the SDK knows about, not the ones
  your tenant has configured.
- Android is not included in this quickstart; the SDK itself targets it (see `rakomi_flutter`'s
  own `README.md`).

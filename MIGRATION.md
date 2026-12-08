# Migrating `rakomi_flutter`

Every minor release on the `0.x` line that changes the public API has a section here.

## 0.5 → 0.6

Update the dependency to `rakomi_flutter: 0.6.1` (exact pin on the 0.x line).

### A sign-in link opens only on the device that asked for it

`signInWithMagicLink()` now binds the request to a secret kept on the requesting device, and
`verifyMagicLink(token)` completes a link only on that device, for the address that asked, within
15 minutes. Any other link resolves to the new `SdkErrorCode.magicLinkRefused`
(`MAGIC_LINK_REFUSED`) with reason `notRequested`, `requestExpired`, `otherAccount` or
`accountSwitchDeclined`; handle it where you handle other sign-in errors.

- Set `RakomiProvider(magicLinkLandingUrl:)` to your environment's magic-link landing URL and claim
  it as a Universal Link / App Link. Without a landing URL the request answers 400
  `auth/magic_link_landing_required`.
- Pass `RakomiProvider(confirmAccountSwitch:)` if a link may sign in a user other than the one
  signed in; without it, or when it does not return `true`, such a link is refused
  (`accountSwitchDeclined`). A link that signs in an address other than the requested one is always
  refused (`otherAccount`).
- On Flutter Web the browser needs IndexedDB and Web Crypto; without them `signInWithMagicLink()`
  resolves to `invalidConfig` (`magic_link_device_key_unavailable`).

### The issuer is compared exactly

The discovery document's `issuer` and the authorization response's `iss` must equal the configured
`issuer` character for character; a trailing slash on one side is no longer accepted. Configure
`issuer` exactly as your discovery document names it.

### Email codes of 6 or 10 digits

`verifyEmailOtp` accepts a code of 6 or 10 digits and refuses any other length before a request
(`invalidCredentials`, `otp_format`). No change is needed unless your app checks the length itself.

## 0.4 → 0.5

Update the dependency to `rakomi_flutter: 0.5.0` (exact pin on the 0.x line).

### `signOut()` returns a `SignOutResult` and waits for the server

`await auth.signOut()` still compiles; it now returns once the server end is confirmed or its
retries ran out. Read `serverSession` / `browserSession` to tell the user when an end could not be
confirmed. The revocation endpoint comes from the issuer's discovery document.

### Persistent browser sessions end at sign-out

With `preferEphemeralBrowserSession: false`, and on Android in every mode, sign-out opens the
issuer's logout page. Register `postLogoutRedirectUri` (default: `redirectUri`) on the OAuth client
as a post-logout redirect URI, or call `signOut(endBrowserSession: false)`.

### A claimed `https` redirect URI is a domain name on the default port

A `redirectUri` of scheme `https` with a port, on an IP address, on a single label or on
`localhost` now throws an `ArgumentError`. So does one not written `https://<host>/…` with the
host in ASCII: write an internationalised domain as its `xn--` form.

### Custom native adapters

Override `bool get ephemeralBrowserSessionGuaranteed` with `true` when your browser is sure to keep
no cookie in an ephemeral session; with the default `false`, sign-out also opens the logout page.
Override `Future<void> dismissSystemBrowser()` when your browser can be closed from code: sign-out
calls it when the logout page has not returned within `endSessionTimeout`.

## 0.3 → 0.4

Update the dependency to `rakomi_flutter: 0.4.0` (exact pin on the 0.x line).

### Claimed `https` redirect URIs

`redirectUri` may be a claimed `https` URI (RFC 8252 §7.2). Register the exact URI on the OAuth
client, then:

- iOS 17.4+ / macOS 14.4+ (earlier versions refuse an `https` `redirectUri` with
  `redirect_uri_https_unsupported_os`; use a custom scheme there): serve `https://<your domain>/.well-known/apple-app-site-association` with a
  `webcredentials` entry naming your app (`<Team ID>.<bundle id>`) and add the Associated Domains
  entitlement `webcredentials:<your domain>`.
- Android: serve `https://<your domain>/.well-known/assetlinks.json` naming your package and signing
  certificate, and declare the `flutter_web_auth_2` `CallbackActivity` with an
  `android:autoVerify="true"` intent filter for `https://<your domain>/<path>`.

### Custom native adapters

`launchSystemBrowser(url, callbackScheme:)` is now
`launchSystemBrowser(url, callbackUri:, preferEphemeral:)`; it receives the whole redirect URI and
whether to run an ephemeral session (`RakomiAuth.preferEphemeralBrowserSession`, default `true`).
Implement `bool get supportsHttpsCallback`: `true` when your browser can return a claimed `https`
redirect on the device (for `ASWebAuthenticationSession`: iOS 17.4+ / macOS 14.4+). Sign-in with
an `https` `redirectUri` fails closed with `redirect_uri_https_unsupported_os` where it is `false`.

## 0.2 → 0.3

Update the dependency to `rakomi_flutter: 0.3.0` (exact pin on the 0.x line).

### `RakomiProvider` takes a required `issuer`

`issuer` is the exact `iss` of the environment whose tokens your app receives. It no longer has a
default and is never derived from `apiBaseUrl`: the old default for a `rakomi.com` host was the
platform issuer, which is not the issuer of your environment. Signing keys come from the discovery
document of the issuer you name, and a token with any other `iss` is rejected.

```dart
// 0.2
RakomiProvider(publishableKey: 'pk_live_…', redirectUri: 'com.example.myapp://callback', child: app);

// next: the issuer of your environment (or its bound custom domain)
RakomiProvider(
  publishableKey: 'pk_live_…',
  issuer: 'https://api.rakomi.com/t/tn_…',
  redirectUri: 'com.example.myapp://callback',
  child: app,
);
```

A blank, non-absolute or non-`https://` issuer (loopback `http://` excepted) throws `ArgumentError`
at construction. `RakomiAuth` applies the same check to the issuer it is built with. The issuer of an
environment is the `issuer` field of its `/.well-known/openid-configuration`.

### `completeSignIn` takes a required `oauthClientId`

The API refreshes a session issued to an OAuth client only at `/oauth/token`, with that client named,
so the SDK has to know where tokens you hand it came from:

```dart
// 0.2
await auth.completeSignIn(body);

// next: tokens from your own authorization-code exchange at /oauth/token
await auth.completeSignIn(body, oauthClientId: clientId);
// next: tokens from a /v1/auth/* endpoint (password, magic link, OTP, MFA)
await auth.completeSignIn(body, oauthClientId: null);
```

A browser sign-in session stored by 0.2 has no client recorded and is refused at its next refresh; the
user signs in again once.

## 0.1 → 0.2

### `signUp()` takes a required `consent` argument

`/v1/auth/register` requires the person's consent, and the SDK cannot give it on their behalf. Pass
what your sign-up screen collected:

```dart
// 0.1
await auth.signUp(email: email, password: password);

// 0.2
await auth.signUp(email: email, password: password, consent: termsAccepted);
```

`signUp()` no longer reports an authenticated session: registration returns no tokens until the
address is verified, so it settles on `AuthStateUnauthenticated` (unless the response does carry
tokens, in which case sign-in completes as before).

### Signing keys come from the issuer's own `jwks_uri`

Unless you set `jwksUrl`, the SDK reads the issuer's discovery document and verifies tokens only
against the keys it names. If you set `jwksUrl` to a key set published by a different issuer, tokens
from your issuer will no longer verify — remove the override or point it at your issuer's key set.

### Browser and social sign-in need `clientId`

`RakomiProvider` / `RakomiAuth` take an optional `clientId` (your public OAuth client). Without it the
provider buttons are not rendered and `signInWithProvider` returns
`SdkError(code: SdkErrorCode.invalidConfig)` without opening a browser.

### Refresh failures

Only a definitive rejection (`invalid_grant`, `invalid_client`, `invalid_token`,
`unauthorized_client`, `access_denied`, or a bare `401`) signs the user out. If your app treated every
`AuthStateError` after a refresh as "signed out", check `error.code`: a `networkError` with
`httpStatus` and `retryAfter` means the session is still there and the SDK will retry.

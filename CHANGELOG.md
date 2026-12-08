# Changelog

All notable changes to `rakomi_flutter` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Stability policy

- **0.x line**: adapter-interface changes are **additive-only**. Breaking adapter changes
  bump the **minor** version (`0.1.x` → `0.2.0`) and ship with a `MIGRATION.md` entry.
- **1.0**: full SemVer applies. No breaking adapter changes within a major. Public API
  changes that would break consumers go into the next major (`1.x` → `2.0`).
- **Pinning while on the 0.x line**: because 0.x minors may change the adapter
  interface, pin an exact version (no caret) if your change-management process
  requires a reviewed, deliberate upgrade for every dependency bump — this is
  the usual expectation in regulated sectors. Caret pinning is appropriate for
  workloads without that constraint.
- **Migration discipline**: every minor bump ships with a one-page migration note in
  `MIGRATION.md`; every major bump ships with a full migration guide.
- **Vulnerability disclosure**: `security@rakomi.com` is the coordinated-disclosure
  inbox. The disclosure process and the timelines we commit to are described in
  `SECURITY.md`.
- **Every entry below states the API version this release targets** (`API version: /v1`) — this SDK
  is versioned independently of the Rakomi API and of every other Rakomi SDK, pinned to the API
  surface it was built and tested against.

## [Unreleased]

## [0.6.1] - 2026-12-08

API version: /v1

First release of the 0.6 line on pub.dev: version 0.6.0 was never published, and 0.6.1 carries its changes.

### Changed

- `verifyEmailOtp` accepts a code of 6 or 10 digits; any other length is refused before any request
  (`invalidCredentials`, `otp_format`). A wrong code of either length answers `otp_invalid` like any
  wrong code. The `RakomiSignInForm` email-code field takes up to 10 digits; the authenticator (TOTP)
  field stays at 6. Codes sent by email keep 6 digits.

### Added

- `RakomiSignInForm` offers the passwordless sign-in it promised: "Email me a sign-in code" sends a
  six-digit code and shows the code entry (`verifyEmailOtp`); a request inside the server's resend
  cooldown shows the entry for the code already sent and counts the resend button down from the
  server's `retryAfter`; wrong, malformed and rate-limited codes each get their own message; a
  second factor moves to the authenticator step. "Email me a sign-in link" appears when the provider
  has a `magicLinkLandingUrl`. Social buttons name the provider by its brand ("Continue with
  Google"), report the sign-in result to `onAuthenticated` and stay silent when the user closes the
  browser.
- `RakomiSignInForm` renders in English, Polish, German, French or Spanish: the new `locale`
  parameter, else the app's `Localizations` language, else English. Fields are labelled, step titles
  are headers, messages are live regions, code fields take focus, and an error colour below 4.5:1
  against the theme's surface is replaced by one that reaches it (WCAG 2.1 AA).
- `RakomiAuth.verifyMagicLink(token)` completes a sign-in link (`POST /v1/auth/magic-link/verify`):
  `AuthStateAuthenticated`, or `mfaStepUpRequired` with the challenge id; an invalid, expired or
  used link is `invalidCredentials` (`magic_link_invalid`); a link a mail scanner opened first is
  `signInFailed` (`magic_link_resent`, a new link was sent). It completes only a link this device
  asked for with `signInWithMagicLink` (remembered in secure storage, 15 minutes), for that address,
  and never replaces a different signed-in account unless `confirmAccountSwitch` returns `true`;
  a refusal is the new `SdkErrorCode.magicLinkRefused` (`MAGIC_LINK_REFUSED`) with reason
  `notRequested`, `requestExpired`, `otherAccount` or `accountSwitchDeclined`, and a session the
  server created for a refused link is ended (`POST /v1/auth/logout`).
- `RakomiProvider(confirmAccountSwitch:)`, passed to `verifyMagicLink` for links that open the app.
- A magic link answered with a second factor keeps its checks: `verifyMfaImpl` (new
  `confirmAccountSwitch` parameter) keeps the session only for the requested address and never over
  a different account, signed in or stored (a stored session whose restore failed counts).
- `RakomiSignInForm` names a refused sign-in link (another address, another signed-in account, not
  requested or expired).
- `RakomiProvider(magicLinkLandingUrl:)`: the environment's magic-link landing URL, claimed by the
  app as a Universal Link / App Link. A link to it that opens the app (cold or warm start) is
  verified with `verifyMagicLink`, after the stored session was restored; other links are left
  alone. Must be an absolute `https` URL on a dotted host without user information, query or
  fragment.
- `RakomiI18n` (the SDK's dictionaries, `RakomiI18n.load(locale)`) and `RakomiSignInFormStyle` are
  exported.

- `RakomiAuth.verifyEmailOtp(email:, code:)` completes the email-code sign-in that
  `signInWithEmailOtp()` starts (`POST /v1/auth/email-otp/verify`); until now the SDK could send a
  code but not sign in with it. It resolves to `AuthStateAuthenticated` once the tokens verify and
  are stored, or to `mfaStepUpRequired` with the challenge id for `verifyMfaImpl`. A code that is
  not six digits is refused before any request (`invalidCredentials`, `otp_format`); a wrong,
  expired or spent code and a locked address answer `invalidCredentials` (`otp_invalid`); a 429 is
  `rateLimited` with `retryAfter`; a 403 is `signInFailed` with the server's problem code.
- `SdkErrorReason.resendCooldown` (wire `resend_cooldown`): `signInWithEmailOtp()` answered with
  the server code `ratelimit/resend_cooldown` emits a `RATE_LIMITED` error with this reason when a
  sign-in code was requested for the same address moments ago. No new code was sent and the one
  already sent stays valid, so ask the user to enter it; `SdkError.retryAfter` is the time left
  before a new one can be requested. The server used to answer such a request with a `200` as if a
  new code had been sent. Any other 429 keeps `SdkErrorReason.network`.

### Fixed

- `signInWithEmailOtp` and `signInWithMagicLink` no longer throw on a transport failure (they
  resolve to `networkError`), report a 403 as `signInFailed` with the server's problem code (was
  `networkError`), and no longer resolve to the error of an earlier attempt after a request the
  server accepted.
- `RakomiI18n.load` no longer reads the dictionary through the asset bundle's string cache, which
  left a later load (such as the next widget test) waiting forever.

### Security

- **Breaking:** a magic link is also bound on the server to the device that asked for it (login CSRF /
  session swap). `signInWithMagicLink()` sends `device_binding`, the SHA-256 of a fresh device secret
  (32 bytes from `Random.secure`) kept with the request record in secure storage, and `verifyMagicLink`
  presents it as `device_secret`; the API refuses a request without the binding (400) and completes the
  link only for that secret, so a link someone else asked for opens nowhere else. A request record
  without a secret is no request (`magicLinkRefused`, `not_requested`). On Flutter Web the secret is
  never stored: it is the HMAC-SHA-256 of a fresh per-request nonce under a non-extractable Web Crypto
  key kept in IndexedDB (one per publishable key), derived again at verify, and the request record keeps
  only the address, the time and the nonce; a link still opens in a new tab of the same browser. Without
  IndexedDB or Web Crypto, `signInWithMagicLink()` sends nothing and resolves to `invalidConfig`
  (`magic_link_device_key_unavailable`). iOS and Android keep the record in Keychain / Keystore. The environment needs its own
  magic-link landing URL (a link that opens your app): without one the request answers 400
  `auth/magic_link_landing_required` (`networkError`, `httpStatus` 400).
- **Breaking:** the discovery document's `issuer` and the authorization response's `iss` are compared
  with the configured `issuer` exactly (RFC 8414 §3.3, RFC 9207 §2.4); one trailing slash is no longer
  tolerated. A document naming the issuer with a trailing slash is refused (`IssuerMismatchException`,
  `discovery_untrusted` at sign-out), and so is a callback whose `iss` differs by one (`iss_mismatch`).

## [0.5.0] - 2026-12-05

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.4 → 0.5 upgrade steps.

### Added

- `RakomiAuth.signOut({endBrowserSession})` returns a `SignOutResult` (`serverSession`:
  `ServerSessionEnd.ended` / `notConfirmed` with `serverError` / `none`; `browserSession`:
  `BrowserSessionEnd.ended` / `notRequested` / `notNeeded` / `notEnded` with `browserReason`).
- RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): with
  `preferEphemeralBrowserSession: false`, and on Android, where an ephemeral Custom Tab depends on
  the browser, `signOut()` opens the issuer's `end_session_endpoint` with `client_id`,
  `post_logout_redirect_uri`, a fresh `state` and, when the session holds an ID token,
  `id_token_hint` (a session without one, such as one refreshed without an ID token, is ended
  through `client_id`, OpenID Connect RP-Initiated Logout 1.0 §2), so the hosted login no longer
  signs the user back in without a prompt. New `RakomiProvider(postLogoutRedirectUri:)` (default
  `redirectUri`) and `RakomiAuth(endSessionTimeout:)` (default 30 s).
- The ID token of a browser sign-in is verified (signature, issuer, `aud` = the client, `sub` =
  the access token's) and kept as the logout hint; a token that fails fails the sign-in
  (`id_token_verify_failed`) and the issued refresh token is revoked. The authorization request
  asks for `scope=openid profile email`.
- `RakomiNativeAdapter.ephemeralBrowserSessionGuaranteed` (default `false`; the default adapter
  answers `true` on iOS and macOS).
- `RakomiNativeAdapter.dismissSystemBrowser()` (default: does nothing), called when the logout
  page has not returned within `endSessionTimeout`; the default adapter releases the pending
  browser call (the browser plugin cannot close a sheet or tab already on screen).
- `RakomiProvider(endSessionTimeout:)` (default 30 s), passed to `RakomiAuth`.
- RFC 9207: when the issuer's discovery document announces
  `authorization_response_iss_parameter_supported`, an authorization response without `iss` fails
  the sign-in with `iss_missing` (an `iss` that is present was already checked).

### Changed

- `signInWithEmailOtp` and `signInWithMagicLink` report an HTTP 429 as `SdkError` with `code: SdkErrorCode.rateLimited`, `httpStatus: 429` and `retryAfter` (the `Retry-After` header, else the response body's `details.retryAfter` seconds; `null` when the server sends neither). **Breaking:** these calls reported a 429 as `SdkErrorCode.networkError`.

- **Breaking:** `signOut()` returns `Future<SignOutResult>` and waits for the server end (it was
  fire-and-forget). The revocation goes to the `revocation_endpoint` of the issuer's discovery
  document, not `<apiBaseUrl>/oauth/revoke`; a transport failure, a 429 or a 5xx is retried twice
  (a `Retry-After` up to five seconds is honoured), and an end it cannot confirm is reported.
- **Breaking:** a claimed `https` `redirectUri` must name a dotted DNS name an app can claim, on
  the default port: `localhost` and names below it, IP literals, single-label hosts, any explicit
  port, user information and a backslash are refused with an `ArgumentError`.
- The URL the browser returns must be the `redirectUri` the flow sent (scheme, host, port and
  path); another one fails the sign-in with `callback_redirect_mismatch` before the state is
  consumed.
- `flutter_web_auth_2` lower bound `^5.1.0`.
- The ID token's `azp` must be the client when `aud` names several parties, and whenever `azp` is
  present.
- **Breaking:** a claimed `https` `redirectUri` (and `postLogoutRedirectUri`) is read as written:
  it must start with `https://` followed by the host, the host must be the ASCII form of the name
  (an internationalised name is written as its `xn--` label), and an empty user information
  (`https://@host/…`) is refused.
- A browser callback whose authority carries `@` or a backslash is never the flow's answer
  (`callback_redirect_mismatch`).
- An `iss` in the authorization response is compared with the configured issuer ignoring one
  trailing slash, like the issuer of the discovery document, and before an `error` in the response
  is reported: an error from another issuer fails with `iss_mismatch`.

### Fixed

- A sign-in whose tokens fail verification no longer touches the live session: the session is
  replaced only once the new tokens verified. Before, a refresh of the live session in flight was
  treated as ended (its rotated tokens ended on the server, the consumed refresh token left in
  storage), and the next refresh was a reuse that revoked every session of the user.
  Only an explicit sign-out while the new tokens verify refuses the sign-in
  (`session_ended_during_sign_in`); the previous session ending on its own refresh meanwhile
  does not, and its local clear finishes before the new session is written (a clear that fails
  does not fail the sign-in).

- A refresh that never answered (a sign-out stopped waiting for it after `signOutRefreshWait`) is
  no longer shared with the next session: that session's refresh sends its own request instead of
  failing with `session_ended_during_refresh` or waiting forever, and its sign-out no longer waits
  for the old refresh and reports `refresh_outcome_unknown`.

- A refresh refused for the publishable key (`missing_api_key`, `invalid_api_key`,
  `api_key_disabled`, `api_key_expired`, `api_key_over_plan_limit`, …) keeps the session and
  fails with `invalidConfig`, `httpStatus` and the server's code as `errorMessage`; it no longer
  ends the session as if the refresh token were revoked.

- An unreadable discovery document fails closed for RFC 9207 (an authorization response then needs
  its `iss`); a response with two `iss` values is refused (`iss_duplicate`); an ID token with an
  explicit `azp: null` is refused, as in the other SDKs. A refresh is not retried after a sign-out
  started.

- `signOut()` waits at most `signOutRefreshWait` (10 s) for a refresh in flight; past it the end is
  `notConfirmed` (`refresh_outcome_unknown`). A refresh answer that fails verification, cannot be
  stored or throws after the session ended clears nothing, sets no error state and ends its tokens.
  A sign-in that a sign-out overtakes while it verifies or stores its tokens publishes nothing and
  ends the tokens it got.

- A refresh answered after `signOut()` started no longer stores its rotated refresh token or
  publishes `AuthStateAuthenticated`; the tokens the server rotated to are ended (revoked, or
  `/v1/auth/logout` for a first-party session), and `signOut()` waits for that end, so
  `SignOutResult.serverSession` is `ended` only when it was confirmed. No refresh starts while a
  sign-out runs.

- A refresh answer the SDK clears the session for (its access token fails verification, or a 2xx
  carries no access token), on a cold-start restore too, now also ends that answer's tokens on the
  server after the local clear: an OAuth client session revokes the rotated refresh token (or,
  when the server did not rotate, the one presented), a first-party session calls
  `/v1/auth/logout` with the answer's access token. Before, they stayed valid until they expired.
  A sign-in answer whose access token fails verification, or that lacks a token, ends what it
  carries the same way. A first-party 2xx without an access token cannot be ended (the logout
  needs the access token); the session is cleared locally.

## [0.4.0] - 2026-12-03

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.3 → 0.4 upgrade steps.

### Added

- A claimed `https` URI (RFC 8252 §7.2, e.g. `https://app.example.com/oauth/callback`) is accepted
  as the `redirectUri` on iOS and Android: an `https` callback of `ASWebAuthenticationSession` on
  iOS 17.4+ / macOS 14.4+ (`apple-app-site-association` with a `webcredentials` entry) and a
  verified App Link on Android (`assetlinks.json`). It is the recommended choice: the server reuses
  the user's stored consent for a claimed `https` redirect, so the consent screen no longer shows at
  every sign-in, which it does for a private-use scheme (RFC 8252 §8.6).
- `RakomiProvider(preferEphemeralBrowserSession:)` and `RakomiAuth(preferEphemeralBrowserSession:)`
  (default `true`, as before, like React Native's `browserPreferEphemeralSession` and Swift's
  `prefersEphemeralWebBrowserSession`): pass `false` for a browser session that shares cookies with
  the system browser.

### Changed

- **Breaking:** `RakomiNativeAdapter.launchSystemBrowser(url, callbackScheme:)` is
  `launchSystemBrowser(url, callbackUri:, preferEphemeral:)`: the adapter receives the whole redirect URI, because an
  `https` callback is matched on host and path. A custom adapter must adopt the new signature.
- **Breaking:** on mobile and desktop, plain `http`, an `https` URI on a loopback or `localhost` host
  and an `https` URI with user information are refused as `redirectUri` (`ArgumentError`).
- **Breaking:** `RakomiNativeAdapter` has a `supportsHttpsCallback` getter; a custom adapter must
  implement it (`true` when its browser can return a claimed `https` redirect on the device).

### Fixed

- An `https` `redirectUri` on iOS before 17.4 or macOS before 14.4 fails closed with
  `SdkError(code: invalidConfig, reason: oauthRedirectMismatch, errorMessage:
  "redirect_uri_https_unsupported_os")` before the browser opens, as in the Swift SDK. Before, the
  browser took `https` as a custom callback scheme and sign-in never returned.

## [0.3.0] - 2026-12-03

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.2 → 0.3 upgrade steps.

### Changed

- **Breaking:** `RakomiProvider(issuer:)` is required. There is no default issuer any more, and it is no longer
  derived from `apiBaseUrl`. Name the exact `iss` of the environment whose tokens your app receives, for example
  `https://api.rakomi.com/t/tn_…`. See `MIGRATION.md`.
- **Breaking:** a blank, non-absolute or non-`https://` issuer (loopback `http://` excepted) throws `ArgumentError`
  when `RakomiProvider` or `RakomiAuth` is constructed.

### Security

- Token verification no longer falls back to the platform issuer for an app pointed at a `rakomi.com` or local host,
  so a token issued for the platform or for another environment is not accepted as one of your environment's.

### Added

- `RakomiAuth.verifyEmail(token)` and `resendVerification(email)`, with the registering-device binding
  (PEER-01): `signUp` keeps the `signup_binding` it is answered, a resend appends the one it is answered
  (the five newest are kept, malformed values ignored, memory only), and `verifyEmail` sends the list as
  `signup_binding: [...]`, forgets it after a successful answer and reports `alreadyVerified`,
  `credentialsReset` (tell the user to set a new password) and `email` in `EmailVerificationResult`.

### Fixed

- `performSocialSignIn` (and the sign-in widgets) throw an `ArgumentError` naming the reason for a
  `redirectUri` the server would not register, before any request or browser: the scheme must be a
  reverse-DNS name (RFC 8252 §7.1, e.g. `com.example.app://callback`), never a bare scheme such as
  `myapp://`, nor one in an operating-system or browser vendor's namespace (`microsoft.windows.camera:`,
  `com.apple.…`, `ms-…`, `x-apple…`, case-insensitive), and the URI needs a host or a path and carries
  no fragment and no `*`; on the web,
  `https`, or `http` on a loopback host. Before, such a URI reached the hosted login, which refused it.
  The server never registers such a URI, so no working configuration changes.
- `RakomiSignInButton` and `RakomiSignInForm` with no `RakomiProvider` above them no longer fall back to
  `rakomi://callback` (a URI the server never registers): the button renders nothing and the form starts no
  social sign-in, as with a missing `clientId`.

## [0.2.0] - 2026-11-22

This release contains breaking changes; see `MIGRATION.md` for the 0.1 → 0.2 upgrade steps.

Found and fixed while building `examples/quickstarts/flutter/`, a minimal app that authenticates
against a live Rakomi API: every call this SDK makes against the API was broken on at least one of
path, header or field name, so no combination of sign-in, sign-up, refresh, sign-out or MFA had ever
completed end to end against a real server.

API version: /v1

### Added

- **Opt-in biometric lock in front of the stored credential.** New `RakomiProvider` /
  `RakomiAuth` parameters `requireBiometricUnlock` (default `false`, no change for existing apps)
  and `biometricPromptReason`. When on, the SDK prompts BEFORE it reads or uses the stored refresh
  credential — on `hydrate()`, on `getToken()` when it has to refresh, and on every refresh —
  unless a prompt succeeded within `freshAuthWindow`. A cancelled, failed or unavailable prompt
  yields no token (`null`) and an `AuthStateError` with `SdkErrorCode.biometricError`; the stored
  credential is kept for a retry. `freshAuthWindow` previously had no effect and is now the length
  of that window. Previously the only biometric path was `unlockWithBiometric`, which the app had
  to call itself; it was not a gate, and `hydrate()` / `getToken()` used the stored credential
  without prompting. Apps that turn the lock on see a prompt on cold start and when a refresh needs
  the stored credential outside the window.

### Fixed

- **A transient failure during refresh no longer signs the user out.** A DPoP-bound session was
  cleared — refresh token, user snapshot and session — on a `5xx` from the refresh endpoint, and a
  `5xx` carrying a `DPoP-Nonce` header was read as a proof rejection. Now only a definitive
  rejection ends the session: a `4xx` whose OAuth `error` is `invalid_grant`, `invalid_client`,
  `invalid_token`, `unauthorized_client` or `access_denied`, a `403` whose `code` is
  `auth/user_blocked` or `auth/pending_parental_consent` (the API's error `code` is now read,
  with or without its `auth/` prefix), or a bare `401`. A `2xx` the SDK cannot read also ends
  it, and the refresh token is not sent again: the server has already consumed it, and presenting
  it again would count as reuse. A `5xx`, `429`,
  `408` or a network failure keeps the session, the stored refresh token
  and the DPoP key, and surfaces as `SdkErrorCode.networkError` with the new `httpStatus` and
  `retryAfter` fields. `Retry-After` (delta-seconds or HTTP-date) is honoured: no refresh is sent
  before it has passed, for at most two minutes. A `403` without one of those codes (for example
  from a proxy) no longer signs out; a `400 invalid_grant` now does. A cold start whose refresh
  fails transiently keeps the stored credential, settles on a typed `AuthStateError`, and the next
  successful `getToken()` completes the restore (`restoreSucceeded`).
- **Offline JWT verification hardcoded the expected `iss` to the frozen platform constant
  regardless of the SDK's own configured `apiBaseUrl`.** Now that a tenant's issuer can be its own
  bound custom-domain host, the default expected `iss` is derived FROM `apiBaseUrl`
  (`deriveDefaultIssuer`, RFC 8414 §3.3 style, trailing-slash normalized, tenant-path-suffix aware)
  instead of hardcoded — mirrors the same generalization `@rakomi/react-native` shipped for
  `expectedIssuer`. A PLATFORM host (`rakomi.com` or any subdomain of it, or a local-dev host)
  ALWAYS expects the frozen constant regardless of which platform host `apiBaseUrl` names — the
  server's own issuer identity is frozen there in every environment, so deriving the expectation
  from the host itself would reject every real token a staging/dev deployment mints; only a
  genuinely different (custom-domain) host expects `apiBaseUrl` itself. `expectedAudience` stays
  the frozen platform constant (confirmed server-side: user-flow token `aud` never varies with the
  resolved per-tenant `iss`). **Zero behaviour change for a platform-hosted tenant, on ANY platform
  host** (proven by a dedicated should-PASS/backward-compat test pair, plus should-FAIL plants for
  a confusable non-platform host such as `evilrakomi.com`). The persisted JWKS cache storage slot
  is now also scoped per-host (in addition to per-tenant), so a tenant's issuer-host change across
  app upgrades never silently reuses a stale cross-host JWKS document as "fresh".
- **The publishable key was never sent on any `apiKeyAuth()`-protected call** (`/v1/auth/login`,
  `/v1/auth/register`, `/v1/auth/refresh`, `/v1/auth/magic-link`, `/v1/auth/email-otp`,
  `/v1/auth/mfa/verify-login`) — every one of those requests was answered `401 auth/missing_api_key`
  before credentials were even checked.
- **`signOut()` posted a `refresh_token` body to `/v1/auth/logout` and no `Authorization` header** —
  that route is `jwtAuth()`-guarded and reads nothing from the body, so server-side session
  revocation silently never happened (the failure was swallowed as best-effort).
- **The passwordless send paths pointed at endpoints that do not exist**: `/v1/auth/magic-link/send`
  and `/v1/auth/email-otp/send` have no `/send` suffix on the real routes
  (`/v1/auth/magic-link`, `/v1/auth/email-otp`).
- **The MFA challenge was read from fields the login response never sends** (`next_action`,
  `challenge_id`) instead of the real discriminated-union shape (`next_step: "mfa_verify"`,
  `mfa_challenge_token`) — an MFA-enforcing tenant's users could never reach the TOTP step.
  `verifyMfaImpl` itself posted to a nonexistent `/v1/auth/mfa/totp/verify` with `challenge_id`/
  `tenant_id`; the real route is `/v1/auth/mfa/verify-login` with `mfa_challenge_token`/`code`.
- **`RakomiMfaFlow` (`verifyMfaImpl`) was never exported from the public `rakomi_flutter` barrel**,
  even though `RakomiAuth.verifyMfa()`'s own stub error told callers to use it — there was no public
  import path to the method it named.
- **`signUp` claimed an authenticated session `/v1/auth/register` never grants.** Registration
  returns `{message, next_step?}` with no tokens (email verification gates the session); `signUp`
  decoded that body as a token envelope and always failed with `signInFailed(token_missing)`, even
  on a successful registration. It now settles on `unauthenticated` and still completes sign-in on
  the rarer case where a tenant's response does carry tokens.
- **A 200 response with an undecodable refresh body could escape as a raw, untyped exception**
  instead of the typed `SdkError` every other failure path already produces. A concurrent caller
  sharing an in-flight refresh (`RakomiAuth`'s single-flight completer) received the raw decode
  exception directly — a contract violation of this SDK's own "errors never throw across the
  public API surface" invariant. Both the request-post path and the outer refresh handler now
  convert any unexpected failure into a typed, audited (`AuthEventType.refreshFailed`) `SdkError`;
  an unreadable `2xx` refresh response ends the session locally (see above).
- **`restoreSucceeded` was emitted after a sign-in.** When a cold-start restore failed
  transiently and the user then signed in, the next successful refresh reported
  `restoreSucceeded` for a session that came from the sign-in. A sign-in now settles the pending
  restore.
- **The social/browser sign-in flow called endpoints that do not exist** — `/v1/auth/oauth/
  <provider>/start` and `/v1/auth/oauth/callback` — so every provider button led to a dead end.
  Rewritten to the standard RFC 8252 browser + RFC 7636 PKCE contract `@rakomi/react-native`'s
  `startSocialSignIn` already uses: an authorization request to a resolved `authorization_endpoint`
  (live OIDC discovery, falling back to the platform's `api.`/`accounts.` host-naming convention),
  and a form-urlencoded RFC 6749 §4.1.3 code exchange at `POST {apiBaseUrl}/oauth/token`. The
  callback handler no longer reads a `one_time_id` off the (attacker-influenced) callback URL —
  that was this SDK's own since-removed bespoke endpoint's invention; the in-flight correlation id
  is now a local variable, never trusted from the wire.

### Changed

- **Breaking: a browser sign-in session refreshes at `/oauth/token`.** The API no longer refreshes a
  session issued to an OAuth client at `/v1/auth/refresh`, so the SDK records which client made the
  session (stored with the refresh token, kept across launches, cleared on sign-out) and refreshes it
  with `grant_type=refresh_token` and that `client_id` (a DPoP proof, when bound, names
  `/oauth/token`). Password, magic link, OTP and MFA sessions keep `/v1/auth/refresh`. A browser
  session stored by an earlier version has no client recorded and is refused at its next refresh: the
  user signs in again once.
- **Breaking: `RakomiAuth.completeSignIn(body, oauthClientId: ...)`** takes a required named
  `oauthClientId`: the `client_id` the tokens were issued to at `/oauth/token`, or `null` for tokens
  from a `/v1/auth/*` endpoint.
- **`signOut()` of a browser sign-in session revokes its refresh token at `/oauth/revoke`** (RFC 7009,
  with its `client_id`), so the server session ends even when no access token is held. A first-party
  session still calls `/v1/auth/logout` with its access token, now as `DPoP` with a proof when the
  session is DPoP-bound.
- **A refresh answered with a `5xx` other than `503` and `521`–`523` is retried once, immediately.**
  The server may have rotated the refresh token before it failed; it hands the rotation back only to an
  identical retry (same device, same DPoP key) within 10 seconds. The SDK now sends that retry at once —
  with a fresh proof from the same key on a DPoP-bound session — when the first answer arrived within
  8 seconds. If the retry is neither a success nor a definitive rejection, the outcome is unknown: the
  SDK ends the session locally (`AuthStateUnauthenticated`, `SdkErrorCode.refreshFailed` with
  `httpStatus` and `errorMessage: 'refresh_outcome_unknown'`) and the user signs in again. Before, the
  failure was transient and the stored token was presented again later; if the server had rotated it,
  that later use was a reuse, which revokes every session of the user. A `503`, `521`–`523`, `429` or
  `408` is unchanged: transient, the session kept.
- **A refresh that gets no response (a transport failure) gets the same one immediate retry.** The
  answer can be lost after the server rotated the token, so a transport failure is no longer transient
  on its own: the SDK retries once at once (fresh proof, same DPoP key); a success continues, a
  definitive rejection signs out, and anything else ends the session with
  `errorMessage: 'refresh_outcome_unknown'` and no `httpStatus`. Before, the session was kept and the
  stored token was presented again later.

- **Breaking: signing keys are read from the expected issuer's own `jwks_uri`.**
  Unless `jwksUrl` is set, `RakomiProvider` resolves the issuer's discovery
  document (OAuth 2.0 Authorization Server Metadata first, then OpenID Connect
  Discovery, both path-aware) and verifies tokens only against the keys it
  names, so a key published by any other issuer is never trusted. RS256, PS256
  and ES256 (P-256) are accepted, and the token header must name the same `alg`
  as its key.

- **Breaking: `RakomiAuth.signUp()` gained a required `consent` parameter.** `/v1/auth/register` has always
  required `consent: boolean`. Existing `signUp` calls no longer compile until they pass it (see
  `MIGRATION.md`); at runtime every prior call was rejected `400`, so no call that used to work
  behaves differently.
- **`RakomiAuth`/`RakomiProvider` gained an optional `clientId` field** — the OAuth 2.1
  public-client id for the browser/PKCE social sign-in flow, distinct from `publishableKey` (which
  authenticates the native `/v1/auth/*` endpoints and carries no authority for `/oauth/authorize` /
  `/oauth/token`). Additive: existing constructor calls compile unchanged. **Fails closed** when
  unset — `signInWithProvider`/`performSocialSignIn` return a typed `SdkError(code: invalidConfig)`
  without opening a browser or making a network call, and `RakomiSignInForm`/`RakomiSignInButton`
  render no provider buttons at all rather than ones that can never complete.

- The tenant's publishable key is sent, as `X-API-Key`. It was accepted by the
  controller and then never put on a request — the header appeared nowhere in the
  package — so every first-party auth call was answered `401 auth/missing_api_key`
  before its body was considered.
- The second-factor step posts `mfa_challenge_token` to `/v1/auth/mfa/verify-login`.
  It used to post `challenge_id` to `/v1/auth/mfa/totp/verify`: measured against a
  running API, that path answers 404 and that field name is rejected
  `400 validation/invalid_request` by the endpoint that does exist.
- The login response is read with the keys the API sends. It signals a second
  factor with `next_step: "mfa_verify"` and names the challenge
  `mfa_challenge_token`; reading `next_action`/`challenge_id` matched nothing on
  the wire, so the MFA branch could never be taken and the response fell through
  to sign-in completion with no tokens in it.
## [0.1.0] - 2026-08-26

First public release.

API version: /v1

### Added

- `RakomiProvider` widget with `InheritedNotifier`-based state management.
- `RakomiAuth.instance` per-provider-tree accessor (not a process-global singleton).
- Async API: `signIn`, `signUp`, `signOut`, `signInWithProvider`, `signInWithMagicLink`,
  `signInWithEmailOtp`, `verifyMfa`, `getUser`, `getToken`, `refreshTokens`,
  `hasValidSession`, `unlockWithBiometric`.
- Streams: `authStateChanges` (sealed `AuthState`) and `events` (fine-grained `AuthEvent`
  enum) — both broadcast, multi-listener, late-subscriber-drop semantics.
- Pre-built widgets: `RakomiAuthGate`, `RakomiSignInForm`, `RakomiSignInButton`,
  `RakomiUserAvatar`. Material + Cupertino styling, WCAG 2.2 AA compliance, branding
  contrast validation.
- Native adapter: pluggable `RakomiNativeAdapter` abstraction with default wiring of
  `flutter_secure_storage` v10, `flutter_web_auth_2` v5, `app_links` v7, `local_auth` v3,
  `connectivity_plus` v7, `package:http` v1.6, `package:crypto` v3.
- RFC 8252 OAuth/PKCE compliance (system browser only, **no `WebView`**).
  PKCE S256 mandatory, `code_verifier` 32 bytes from CSPRNG,
  `state` 32 bytes secure-random + single-use + constant-time compare.
- RFC 9700 §4.4 mix-up defense: `iss` validation against configured issuer.
- Offline JWKS verification (RS256 hardcoded; rejects `none`, `HS256`, `HS384`, `HS512`).
  ETag-aware cache, 24h TTL, 16KB payload cap, `kid`-miss-driven single retry.
- Clock-skew probe (±5 min cap, fail-closed on anomaly).
- AppState-driven token refresh (single in-flight `Completer<Session>` dedup,
  60s lead-time `kDefaultRefreshLeadtime`).
- Connectivity-aware refresh queue with 2s/8s/30s exponential backoff.
- iOS Keychain post-uninstall fresh-install detection (Keychain residue purge).
- MFA TOTP flow with `next_action: 'verify_mfa'` step-up handling.
- Storage namespace `rakomi.v1.<purpose>.<tenantId>` (v1 reserved for future migration).
- W3C Trace Context propagation (opt-in via `Zone.current[#traceparent]`).
- Optional certificate pinning, enforced at TLS handshake time: when
  `RakomiProvider(certificateFingerprints:)` is supplied, every HTTPS request to
  a non-loopback host on iOS and Android is checked against the configured pins.
  Multiple pins are supported; ship a backup pin alongside the current one so a
  CDN certificate rotation does not force an SDK update. Web is not pinned —
  transport security there is the browser's.

### Security

- All cryptographic primitives use platform CSPRNG (`Random.secure()`).
- Constant-time comparison for `state`, `code` and `nonce` validation.
- Refresh token persisted only in `flutter_secure_storage` (Keychain on iOS,
  RSA-OAEP-wrapped AES-GCM via KeyStore on Android, AES-GCM-encrypted `localStorage`
  on Web — see README "Web security considerations").
- Access token in-memory only.
- Token redaction in `SdkError.toString()` (regex-based JWT shape detection).
- No telemetry, no token logging.

### Fixed

- `example/lib/main.dart` no longer passes `RakomiProvider(biometric: true, ...)` —
  that constructor parameter never shipped in a public release (it was accepted but
  wired to nothing, and was removed pre-publish), so the example would not compile
  against the SDK it ships alongside. The example now demonstrates the real API
  instead: `RakomiProvider.of(context).unlockWithBiometric(reason:)`, an on-demand,
  application-triggered re-confirmation — not a mount-time gate.

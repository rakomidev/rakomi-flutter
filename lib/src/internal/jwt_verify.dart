import 'dart:convert' show base64Url, jsonDecode, utf8;

import 'package:crypto/crypto.dart' show sha256;
import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as djw;

/// Offline-capable JWT verification.
///
/// **Algorithm contract**:
///
/// - Only [kAllowedSigningAlgorithms] (RS256, PS256, ES256) are accepted.
///   Headers naming `none`, `HS256`, `HS384`, `HS512` or anything else are
///   rejected in [JwtVerifier.verify] BEFORE any key lookup (alg-confusion
///   mitigation).
/// - The algorithm is bound to the key: each [VerificationKey] carries the
///   `alg` published with it, and a token whose header names a different
///   algorithm than its key is rejected before the signature is checked.
/// - Keys come from the expected issuer's own `jwks_uri`, so a key of another
///   issuer is never in the set a token is checked against.
///
/// **Token type** (RFC 9068 §4, RFC 8725 §3.11): with [JwtVerifier.requireAccessTokenTyp]
/// (the default) the header `typ` must be `at+jwt` or `application/at+jwt`,
/// compared case-insensitively; an ID token (`JWT`), logout token or a token
/// without `typ` signed by the same issuer is rejected before any key lookup.
/// Only the OIDC ID-token check turns it off.
///
/// **Critical header** (RFC 7515 §4.1.11): a header with `crit` is rejected
/// whatever its value; this SDK understands no critical extension.
///
/// **Claim validation** (per RFC 7519):
///
/// - `aud` MUST accept BOTH scalar string AND array form (§4.1.3).
/// - `iss` MUST equal the configured issuer.
/// - `exp` MUST be in the future (after applying clock-skew offset).
/// - `iat` MUST be in the past (with 30s grace for skew tolerance).
/// - `nbf` validated only if present (§4.1.5).
///
/// **Clock-skew handling**: caller passes a signed [clockSkewMs] offset
/// (server time minus device time, capped ±5 min). Skew offset outside
/// ±300_000 ms forces fail-closed (reject — online verification required).

const int _maxClockSkewMs = 5 * 60 * 1000;

/// How far ahead `iat` and `nbf` may be. The issuer stamps both with the
/// second it signs in, and the clock corrected by a `Date` header (whole
/// seconds) reads up to a second less, so a token just issued is ahead of it.
const Duration _issuedAheadTolerance = Duration(seconds: 30);

/// The header `typ` of an access token (RFC 9068 §2.1).
const String kAccessTokenJwtTyp = 'at+jwt';

/// `at+jwt` or `application/at+jwt` in any case (RFC 9068 §4, RFC 7515
/// §4.1.9); anything else, an absent `typ` included, is `false`.
bool isAccessTokenTyp(Object? typ) {
  if (typ is! String) return false;
  final lower = typ.toLowerCase();
  return lower == kAccessTokenJwtTyp ||
      lower == 'application/$kAccessTokenJwtTyp';
}

/// Default expected `aud`. Rakomi user-flow access tokens always name the
/// platform as the resource server, whichever issuer signed them, so `aud`
/// does not vary with the configured issuer.
const String kRakomiPlatformAudienceDefault = 'https://api.rakomi.com';

/// Drops a single trailing slash. Used only to build discovery URLs from an
/// issuer; never applied to an issuer value that is compared (RFC 8414 §3.3,
/// RFC 9207 §2.4: a trailing slash names another issuer).
String stripTrailingSlash(String value) =>
    value.endsWith('/') ? value.substring(0, value.length - 1) : value;

/// Throws [ArgumentError] unless [issuer] is the exact `iss` of the
/// environment whose tokens the app receives: a non-blank, absolute `https`
/// URL (plain `http` only on a loopback host), with no query or fragment.
/// There is no default issuer — the value is never derived from a base URL.
void assertValidIssuer(String issuer) {
  void bad(String why) =>
      throw ArgumentError.value(issuer, 'issuer', 'MUST be $why');
  if (issuer.trim().isEmpty) bad('a non-empty absolute https:// URL');
  if (issuer != issuer.trim()) bad('free of surrounding whitespace');
  final Uri uri;
  try {
    uri = Uri.parse(issuer);
  } on FormatException {
    bad('a valid absolute https:// URL');
    return;
  }
  if (!uri.hasScheme || !uri.hasAuthority || uri.host.isEmpty) {
    bad('an absolute https:// URL');
  }
  if (uri.hasQuery || uri.hasFragment) bad('free of a query or fragment');
  final host = uri.host.toLowerCase();
  final loopback = host == 'localhost' || host == '127.0.0.1' || host == '::1';
  if (uri.scheme == 'https') return;
  if (uri.scheme == 'http' && loopback) return;
  bad('https:// (http:// only on a loopback host)');
}

/// The JWS algorithms a Rakomi-issued token may be signed with.
const Set<String> kAllowedSigningAlgorithms = <String>{
  'RS256',
  'PS256',
  'ES256',
};

/// A verification key together with the algorithm its key record is bound to.
class VerificationKey {
  const VerificationKey({required this.alg, required this.key});

  /// One of [kAllowedSigningAlgorithms].
  final String alg;

  /// The public key used to check the signature.
  final djw.JWTKey key;
}

/// Build a [VerificationKey] from a JWK, or return `null` when the key may not
/// verify a Rakomi token signature: it needs a `kid`, an allowed `alg` on the
/// key itself, `use` absent or `sig`, and a matching key type (RSA for
/// RS256/PS256, EC on P-256 for ES256).
VerificationKey? verificationKeyFromJwk(Map<String, Object?> jwk) {
  final kid = jwk['kid'];
  if (kid is! String || kid.isEmpty) return null;
  final use = jwk['use'];
  if (use != null && use != 'sig') return null;
  final alg = jwk['alg'];
  if (alg is! String || !kAllowedSigningAlgorithms.contains(alg)) return null;
  if (alg == 'ES256') {
    if (jwk['kty'] != 'EC' || jwk['crv'] != 'P-256') return null;
  } else if (jwk['kty'] != 'RSA') {
    return null;
  }
  // RFC 7518 §6: a key member is base64url without padding.
  final members = alg == 'ES256' ? const ['x', 'y'] : const ['n', 'e'];
  if (!members.every((name) => _isBase64UrlNoPad(jwk[name]))) return null;
  try {
    return VerificationKey(
      alg: alg,
      key: djw.JWTKey.fromJWK(Map<String, dynamic>.from(jwk)),
    );
  } catch (_) {
    return null;
  }
}

/// Base64url without padding (RFC 7515 §2), in the one form an encoder writes:
/// no other character, and the unused bits of the last character are zero.
final RegExp _base64UrlNoPad = RegExp(
  r'^(?:[A-Za-z0-9_-]{4})*'
  r'(?:[A-Za-z0-9_-][AQgw]|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048])?$',
);

bool _isBase64UrlNoPad(Object? value) =>
    value is String && value.isNotEmpty && _base64UrlNoPad.hasMatch(value);

sealed class JwtVerifyResult {
  const JwtVerifyResult();
}

class JwtVerifyOk extends JwtVerifyResult {
  const JwtVerifyOk(this.claims);
  final Map<String, Object?> claims;
}

class JwtVerifyError extends JwtVerifyResult {
  const JwtVerifyError(this.reason, {this.detail});
  final JwtVerifyErrorReason reason;
  final String? detail;
}

enum JwtVerifyErrorReason {
  algRejected,

  /// The header `typ` is not an access token's (RFC 9068 §4).
  typRejected,

  /// The header carries `crit` (RFC 7515 §4.1.11).
  critRejected,
  malformed,
  kidMiss,
  signatureInvalid,
  issuerMismatch,
  audienceMismatch,
  expired,
  notYetIssued,
  notYetValid,
  clockSkewExcessive,
}

class JwtVerifier {
  const JwtVerifier({
    required this.expectedIssuer,
    required this.expectedAudience,
    this.requireAccessTokenTyp = true,
  });

  final String expectedIssuer;
  final String expectedAudience;

  /// Require the access-token `typ` (RFC 9068 §4). `false` only for an OIDC
  /// ID token, which is typed `JWT`.
  final bool requireAccessTokenTyp;

  JwtVerifyResult verify({
    required String token,
    required Map<String, VerificationKey> jwks,
    int clockSkewMs = 0,
    DateTime? now,
  }) {
    if (clockSkewMs.abs() > _maxClockSkewMs) {
      return const JwtVerifyError(JwtVerifyErrorReason.clockSkewExcessive);
    }

    final parts = token.split('.');
    if (parts.length != 3) {
      return const JwtVerifyError(JwtVerifyErrorReason.malformed);
    }

    final Map<String, Object?> header;
    final Map<String, Object?> payload;
    try {
      header = _decodeJsonSegment(parts[0]);
      payload = _decodeJsonSegment(parts[1]);
    } catch (_) {
      return const JwtVerifyError(JwtVerifyErrorReason.malformed);
    }

    final alg = header['alg'];
    if (alg is! String || !kAllowedSigningAlgorithms.contains(alg)) {
      // SECURITY: alg-confusion mitigation — none/HS* and unknown algorithms never reach key lookup.
      return const JwtVerifyError(JwtVerifyErrorReason.algRejected);
    }

    if (header.containsKey('crit')) {
      return const JwtVerifyError(JwtVerifyErrorReason.critRejected);
    }

    if (!_isBase64UrlNoPad(parts[2])) {
      return const JwtVerifyError(JwtVerifyErrorReason.malformed);
    }

    if (requireAccessTokenTyp && !isAccessTokenTyp(header['typ'])) {
      return const JwtVerifyError(JwtVerifyErrorReason.typRejected);
    }

    final kid = header['kid'];
    final verificationKey = kid is String ? jwks[kid] : null;
    if (verificationKey == null) {
      return const JwtVerifyError(JwtVerifyErrorReason.kidMiss);
    }
    // The algorithm is bound to the key record, never taken from the header alone.
    if (verificationKey.alg != alg) {
      return const JwtVerifyError(JwtVerifyErrorReason.algRejected);
    }

    // Real signature verify with the JWKS-resolved key.
    // We disable djw's built-in expiry/nbf/audience/issuer checks and do them
    // ourselves below — gives us control over clock-skew offset semantics.
    try {
      djw.JWT.verify(
        token,
        verificationKey.key,
        // The header `typ` is checked above (RFC 9068 §4). djw's own check
        // accepts only `JWT`, so it refused every Rakomi access token
        // (`typ: at+jwt`) as a bad signature.
        checkHeaderType: false,
        checkExpiresIn: false,
        checkNotBefore: false,
      );
    } on djw.JWTException {
      return const JwtVerifyError(JwtVerifyErrorReason.signatureInvalid);
    } catch (_) {
      return const JwtVerifyError(JwtVerifyErrorReason.signatureInvalid);
    }

    final adjustedNow = (now ?? DateTime.now().toUtc()).add(
      Duration(milliseconds: clockSkewMs),
    );

    final iss = payload['iss'];
    if (iss != expectedIssuer) {
      return const JwtVerifyError(JwtVerifyErrorReason.issuerMismatch);
    }

    final aud = payload['aud'];
    if (!_audienceMatches(aud, expectedAudience)) {
      return const JwtVerifyError(JwtVerifyErrorReason.audienceMismatch);
    }

    final exp = payload['exp'];
    if (exp is! int) {
      return const JwtVerifyError(JwtVerifyErrorReason.expired);
    }
    final expAt = DateTime.fromMillisecondsSinceEpoch(exp * 1000, isUtc: true);
    if (!adjustedNow.isBefore(expAt)) {
      return const JwtVerifyError(JwtVerifyErrorReason.expired);
    }

    final iat = payload['iat'];
    if (iat is! int) {
      return const JwtVerifyError(JwtVerifyErrorReason.notYetIssued);
    }
    final iatAt = DateTime.fromMillisecondsSinceEpoch(iat * 1000, isUtc: true);
    if (iatAt.isAfter(adjustedNow.add(_issuedAheadTolerance))) {
      return const JwtVerifyError(JwtVerifyErrorReason.notYetIssued);
    }

    final nbf = payload['nbf'];
    if (nbf is int) {
      final nbfAt = DateTime.fromMillisecondsSinceEpoch(
        nbf * 1000,
        isUtc: true,
      );
      if (nbfAt.isAfter(adjustedNow.add(_issuedAheadTolerance))) {
        return const JwtVerifyError(JwtVerifyErrorReason.notYetValid);
      }
    }

    return JwtVerifyOk(payload);
  }

  /// SHA-256 of the JWT signing input — for higher-layer audit logs (CRA
  /// Art. 14, NIS2 supply-chain). NOT used for verification.
  static List<int> signingInputDigest(String token) {
    final parts = token.split('.');
    if (parts.length != 3) return const <int>[];
    return sha256.convert(utf8.encode('${parts[0]}.${parts[1]}')).bytes;
  }

  static Map<String, Object?> _decodeJsonSegment(String segment) {
    if (!_isBase64UrlNoPad(segment)) throw const FormatException();
    final pad = (4 - segment.length % 4) % 4;
    final json = utf8.decode(base64Url.decode(segment + ('=' * pad)));
    return jsonDecode(json) as Map<String, Object?>;
  }

  static bool _audienceMatches(Object? aud, String expected) {
    if (aud == null) return false;
    if (aud is String) return aud == expected;
    if (aud is List) return aud.any((e) => e == expected);
    return false;
  }
}

import 'dart:async' show Future;
import 'dart:convert' show jsonDecode;

import 'package:http/http.dart' as http;

import 'http_client.dart' show kDefaultRequestTimeout, sendAbortable;
import 'jwt_verify.dart' show stripTrailingSlash;

/// Issuer → `jwks_uri` resolution.
///
/// Each issuer publishes its own signing keys at the `jwks_uri` its discovery
/// document names, so keys are resolved from the issuer the client expects —
/// never from a fixed JWKS path. A key of a different issuer is then never in
/// the set a token is checked against.

/// Thrown when a discovery document exists but belongs to another issuer.
/// Never retried with the next discovery form.
class IssuerMismatchException implements Exception {
  const IssuerMismatchException(this.message);

  final String message;

  @override
  String toString() => 'IssuerMismatchException: $message';
}

/// The discovery document URLs to try for [issuer], in order: OAuth 2.0
/// Authorization Server Metadata (RFC 8414 §3.1, well-known segment inserted
/// before the issuer path), then OpenID Connect Discovery 1.0 §4 (well-known
/// segment appended to the issuer). [discoveryOrigin] fetches the same paths
/// from another origin; the document's `issuer` must still equal [issuer].
List<Uri> issuerDiscoveryUrls(String issuer, {Uri? discoveryOrigin}) {
  final parsed = Uri.parse(stripTrailingSlash(issuer));
  final origin = (discoveryOrigin ?? parsed).origin;
  final path = parsed.path == '/' ? '' : stripTrailingSlash(parsed.path);
  return <Uri>[
    Uri.parse('$origin/.well-known/oauth-authorization-server$path'),
    Uri.parse('$origin$path/.well-known/openid-configuration'),
  ];
}

/// Same scheme, host and port (the effective port, so an explicit default
/// port equals none).
bool _sameOrigin(Uri a, Uri b) =>
    a.scheme.toLowerCase() == b.scheme.toLowerCase() &&
    a.host.toLowerCase() == b.host.toLowerCase() &&
    a.port == b.port;

bool _isHttpsOrLocalhost(Uri uri) {
  final host = uri.host.toLowerCase();
  if (host.isEmpty) return false;
  final scheme = uri.scheme.toLowerCase();
  if (scheme == 'https') return true;
  if (scheme != 'http') return false;
  // A loopback host, as in every Rakomi SDK: `localhost`, `::1`, `127.x.x.x`.
  if (host == 'localhost' || host == '::1') return true;
  final octets = host.split('.');
  return octets.length == 4 &&
      octets.first == '127' &&
      octets.every(
        (o) => RegExp(r'^[0-9]{1,3}$').hasMatch(o) && int.parse(o) <= 255,
      );
}

/// Read `jwks_uri` from a discovery document fetched for [issuer]. The
/// document's `issuer` must be identical to [issuer] (RFC 8414 §3.3; a
/// trailing slash names another issuer); `jwks_uri` must be https (plain http
/// only on a loopback host).
///
/// [documentUrl] is the URL the document was read from: a `jwks_uri` on
/// another origin is refused ([FormatException]), because the signing keys
/// must come from the issuer's own origin.
Uri extractJwksUri(
  Object? document,
  String issuer, {
  required Uri documentUrl,
}) {
  final doc = document is Map ? document : const <String, Object?>{};
  final docIssuer = doc['issuer'];
  if (docIssuer is! String || docIssuer != issuer) {
    throw IssuerMismatchException(
      'discovery document issuer $docIssuer does not equal the expected issuer $issuer',
    );
  }
  final jwksUri = doc['jwks_uri'];
  if (jwksUri is! String || jwksUri.isEmpty) {
    throw FormatException('discovery document for $issuer has no jwks_uri');
  }
  final parsed = Uri.parse(jwksUri);
  if (!_isHttpsOrLocalhost(parsed)) {
    throw FormatException('jwks_uri for $issuer must use https');
  }
  if (!_sameOrigin(parsed, documentUrl)) {
    throw FormatException(
      'jwks_uri for $issuer is not on the discovery document origin',
    );
  }
  return parsed;
}

/// Resolve the `jwks_uri` of [issuer] by trying each discovery form in turn.
/// A missing document (HTTP 404) moves on to the next form; a document naming
/// another issuer stops immediately.
Future<Uri> resolveIssuerJwksUri(
  String issuer,
  http.Client client, {
  Uri? discoveryOrigin,
  Duration timeout = kDefaultRequestTimeout,
}) async {
  Object? lastError;
  for (final url in issuerDiscoveryUrls(
    issuer,
    discoveryOrigin: discoveryOrigin,
  )) {
    final http.Response response;
    try {
      response = await sendAbortable(
        client,
        'GET',
        url,
        headers: const {'Accept': 'application/json'},
        timeout: timeout,
      );
    } catch (e) {
      lastError = e;
      continue;
    }
    if (response.statusCode == 404) continue;
    if (response.statusCode != 200) {
      lastError = http.ClientException(
        'discovery fetch failed: ${response.statusCode}',
        url,
      );
      continue;
    }
    return extractJwksUri(jsonDecode(response.body), issuer, documentUrl: url);
  }
  if (lastError != null) throw lastError;
  throw FormatException('no discovery document found for issuer $issuer');
}

/// Where to fetch [issuer]'s discovery document from. A platform-family issuer
/// is served by whichever deployment the client is configured for ([baseUrl]),
/// because every platform deployment mints the same platform-family issuer;
/// any other issuer (a custom domain) is its own origin (`null`).
Uri? discoveryOriginFor(String issuer, String? baseUrl) {
  if (baseUrl == null) return null;
  final Uri issuerUri;
  final Uri base;
  try {
    issuerUri = Uri.parse(issuer);
    base = Uri.parse(baseUrl);
  } catch (_) {
    return null;
  }
  if (!issuerUri.hasAuthority || !base.hasScheme || !base.hasAuthority) {
    return null;
  }
  final host = issuerUri.host.toLowerCase();
  final platform =
      host == 'localhost' ||
      host == '127.0.0.1' ||
      host == '::1' ||
      host == 'rakomi.com' ||
      host.endsWith('.rakomi.com');
  return platform ? base : null;
}

/// The discovery document of [issuer], tried in the same order as
/// [resolveIssuerJwksUri]. Its `issuer` must equal [issuer]; every endpoint
/// it names that the SDK may call (`authorization_endpoint`,
/// `token_endpoint`, `revocation_endpoint`, `end_session_endpoint`) must be
/// https (plain http only on a loopback host) and, for the endpoints that
/// receive credentials, codes or tokens (`token_endpoint`,
/// `revocation_endpoint`, `device_authorization_endpoint`,
/// `backchannel_authentication_endpoint`, `introspection_endpoint`,
/// `pushed_authorization_request_endpoint`) and for `jwks_uri`, on the origin
/// the document was read from, or the document is refused whole. Throws [IssuerMismatchException] for a
/// document of another issuer, a [FormatException] for an insecure endpoint,
/// and the last transport error when no document could be read.
Future<Map<String, Object?>> resolveIssuerMetadata(
  String issuer,
  http.Client client, {
  Uri? discoveryOrigin,
  Duration timeout = kDefaultRequestTimeout,
}) async {
  Object? lastError;
  for (final url in issuerDiscoveryUrls(
    issuer,
    discoveryOrigin: discoveryOrigin,
  )) {
    final http.Response response;
    try {
      response = await sendAbortable(
        client,
        'GET',
        url,
        headers: const {'Accept': 'application/json'},
        timeout: timeout,
      );
    } catch (e) {
      lastError = e;
      continue;
    }
    if (response.statusCode == 404) continue;
    if (response.statusCode != 200) {
      lastError = http.ClientException(
        'discovery fetch failed: ${response.statusCode}',
        url,
      );
      continue;
    }
    final decoded = jsonDecode(response.body);
    final doc = decoded is Map<String, Object?>
        ? decoded
        : const <String, Object?>{};
    final docIssuer = doc['issuer'];
    if (docIssuer is! String || docIssuer != issuer) {
      throw IssuerMismatchException(
        'discovery document issuer $docIssuer does not equal the expected issuer $issuer',
      );
    }
    // Endpoints that receive a client secret, a code or a token, and the key
    // set URL, stay on the origin the document was read from.
    const pinned = {
      'token_endpoint',
      'revocation_endpoint',
      'jwks_uri',
      'device_authorization_endpoint',
      'backchannel_authentication_endpoint',
      'introspection_endpoint',
      'pushed_authorization_request_endpoint',
    };
    for (final name in const [
      'authorization_endpoint',
      'token_endpoint',
      'revocation_endpoint',
      'end_session_endpoint',
      'jwks_uri',
      'device_authorization_endpoint',
      'backchannel_authentication_endpoint',
      'introspection_endpoint',
      'pushed_authorization_request_endpoint',
    ]) {
      final value = doc[name];
      if (value == null) continue;
      final parsed = value is String ? Uri.tryParse(value) : null;
      if (parsed == null ||
          !parsed.hasAuthority ||
          !_isHttpsOrLocalhost(parsed)) {
        throw FormatException('$name for $issuer must be an https URL');
      }
      if (pinned.contains(name) && !_sameOrigin(parsed, url)) {
        throw FormatException(
          '$name for $issuer is not on the discovery document origin',
        );
      }
    }
    return doc;
  }
  if (lastError != null) throw lastError;
  throw FormatException('no discovery document found for issuer $issuer');
}

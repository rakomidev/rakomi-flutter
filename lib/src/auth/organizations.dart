// Organizations client of the signed-in user.
//
// Wraps `/v1/auth/me/organizations*` — the routes a public client calls with
// the user's own access token (Bearer, or DPoP when the session is bound, like
// every other authenticated call of the SDK) — and the public invitation
// lookup `GET /v1/auth/org-invitations/{token}`, which needs no credentials.
//
// Methods return a `Future` and throw [OrganizationsException] when the call
// fails; the exception carries the API's error `code` and the HTTP status.
// A call that creates or consumes something (create, invite, accept) is never
// retried by the SDK: accepting an invitation is single-use (410 on reuse).

import 'dart:convert' show jsonDecode, utf8;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:http/http.dart' as http;

import '../internal/http_client.dart';
import 'refresh_failure.dart' show parseRetryAfter;

/// A call of [RakomiOrganizations] that failed.
///
/// [statusCode] is the HTTP status of the answer, or `0` when none arrived
/// (transport failure, no signed-in session, unreadable answer). [code] is the
/// API's machine-readable error code (for example `organization/not_found`)
/// when the answer carried one, otherwise one of `http_error` (an error status
/// whose body is not an API error: empty, HTML from a proxy), `network_error`,
/// `not_authenticated`, `invalid_argument` (an id that cannot be a path
/// segment; nothing was sent) or `invalid_response`. Branch on [code] and
/// [statusCode], never on text.
class OrganizationsException implements Exception {
  const OrganizationsException({
    required this.statusCode,
    required this.code,
    this.message,
    this.retryAfter,
  });

  final int statusCode;
  final String code;

  /// `organizations_http_<status>` when the server answered with an error
  /// status, otherwise `null`. Never the server's free-text `detail`, which may
  /// name a person. For logs, never for branching.
  final String? message;

  /// The server's `Retry-After`, when it sent one (RFC 9110 §10.2.3).
  final Duration? retryAfter;

  @override
  String toString() => 'OrganizationsException(status=$statusCode, code=$code)';
}

/// One page of a list. Pass [nextCursor] as `cursor` to read the next page.
class OrganizationPage<T> {
  const OrganizationPage({
    required this.data,
    required this.nextCursor,
    required this.hasMore,
  });

  final List<T> data;
  final String? nextCursor;
  final bool hasMore;
}

/// A membership of the signed-in user in an organization.
class OrganizationMembership {
  const OrganizationMembership({
    required this.orgId,
    required this.orgSlug,
    required this.orgName,
    required this.orgRole,
    this.membershipPublicMetadata,
    this.expiresAt,
  });

  factory OrganizationMembership.fromJson(Map<String, Object?> j) =>
      OrganizationMembership(
        orgId: _str(j, 'org_id'),
        orgSlug: _str(j, 'org_slug'),
        orgName: _str(j, 'org_name'),
        orgRole: _str(j, 'org_role'),
        membershipPublicMetadata: j['membership_public_metadata'],
        expiresAt: _optStr(j, 'expires_at'),
      );

  final String orgId;
  final String orgSlug;
  final String orgName;

  /// Key of the member's role: `owner`, `admin`, `member` or a custom role.
  final String orgRole;
  final Object? membershipPublicMetadata;
  final String? expiresAt;
}

/// The signed-in user's organizations and the active one.
class MyOrganizations {
  const MyOrganizations({
    required this.page,
    required this.activeOrganizationId,
    required this.selfServeCreationEnabled,
  });

  final OrganizationPage<OrganizationMembership> page;
  final String? activeOrganizationId;
  final bool selfServeCreationEnabled;
}

/// An organization.
class Organization {
  const Organization({
    required this.id,
    required this.name,
    required this.slug,
    required this.enrollmentMode,
    required this.memberCount,
    required this.createdBy,
    required this.createdAt,
    required this.updatedAt,
    this.logoUrl,
    this.metadata,
    this.allowedEmailDomains,
    this.maxMembersOverride,
  });

  factory Organization.fromJson(Map<String, Object?> j) => Organization(
    id: _str(j, 'id'),
    name: _str(j, 'name'),
    slug: _str(j, 'slug'),
    enrollmentMode: _str(j, 'enrollment_mode'),
    memberCount: _int(j, 'member_count'),
    createdBy: _optStr(j, 'created_by'),
    createdAt: _str(j, 'created_at'),
    updatedAt: _str(j, 'updated_at'),
    logoUrl: _optStr(j, 'logo_url'),
    metadata: j['metadata'],
    allowedEmailDomains: (j['allowed_email_domains'] as List<Object?>?)
        ?.whereType<String>()
        .toList(growable: false),
    maxMembersOverride: (j['max_members_override'] as num?)?.toInt(),
  );

  final String id;
  final String name;
  final String slug;

  /// `invite_only`, `public` or `public_with_approval`.
  final String enrollmentMode;
  final int memberCount;
  final String? createdBy;
  final String createdAt;
  final String updatedAt;
  final String? logoUrl;
  final Object? metadata;
  final List<String>? allowedEmailDomains;
  final int? maxMembersOverride;
}

/// The active organization after [RakomiOrganizations.setActiveOrganization].
class ActiveOrganization {
  const ActiveOrganization({
    required this.activeOrganizationId,
    required this.orgRole,
  });

  final String? activeOrganizationId;

  /// Key of the member's role in the active organization, `null` when none.
  final String? orgRole;
}

/// An invitation addressed to the signed-in user.
class PendingOrganizationInvitation {
  const PendingOrganizationInvitation({
    required this.id,
    required this.orgId,
    required this.orgName,
    required this.orgSlug,
    required this.role,
    required this.expiresAt,
  });

  factory PendingOrganizationInvitation.fromJson(Map<String, Object?> j) =>
      PendingOrganizationInvitation(
        id: _str(j, 'id'),
        orgId: _str(j, 'org_id'),
        orgName: _str(j, 'org_name'),
        orgSlug: _str(j, 'org_slug'),
        role: _str(j, 'role'),
        expiresAt: _str(j, 'expires_at'),
      );

  final String id;
  final String orgId;
  final String orgName;
  final String orgSlug;
  final String role;
  final String expiresAt;
}

/// Result of accepting an invitation.
class AcceptedOrganizationInvitation {
  const AcceptedOrganizationInvitation({
    required this.orgId,
    required this.role,
  });

  final String orgId;
  final String role;
}

/// A member of an organization.
class OrganizationMember {
  const OrganizationMember({
    required this.id,
    required this.orgId,
    required this.userId,
    required this.role,
    required this.roleId,
    required this.status,
    required this.joinedAt,
    this.expiresAt,
    this.membershipPublicMetadata,
    this.email,
    this.displayName,
  });

  factory OrganizationMember.fromJson(Map<String, Object?> j) =>
      OrganizationMember(
        id: _str(j, 'id'),
        orgId: _str(j, 'org_id'),
        userId: _str(j, 'user_id'),
        role: _str(j, 'role'),
        roleId: _str(j, 'role_id'),
        status: _str(j, 'status'),
        joinedAt: _str(j, 'joined_at'),
        expiresAt: _optStr(j, 'expires_at'),
        membershipPublicMetadata: j['membership_public_metadata'],
        email: _optStr(j, 'email'),
        displayName: _optStr(j, 'display_name'),
      );

  final String id;
  final String orgId;
  final String userId;

  /// `owner`, `admin` or `member`.
  final String role;
  final String roleId;

  /// `active` or `suspended`.
  final String status;
  final String joinedAt;
  final String? expiresAt;
  final Object? membershipPublicMetadata;
  final String? email;
  final String? displayName;
}

/// A pending invitation of an organization, as its members see it.
class OrganizationInvitation {
  const OrganizationInvitation({
    required this.id,
    required this.invitedEmail,
    required this.role,
    required this.expiresAt,
    required this.createdAt,
  });

  factory OrganizationInvitation.fromJson(Map<String, Object?> j) =>
      OrganizationInvitation(
        id: _str(j, 'id'),
        invitedEmail: _str(j, 'invited_email'),
        role: _str(j, 'role'),
        expiresAt: _str(j, 'expires_at'),
        createdAt: _str(j, 'created_at'),
      );

  final String id;
  final String invitedEmail;
  final String role;
  final String expiresAt;
  final String createdAt;
}

/// An invitation just created by [RakomiOrganizations.inviteMember].
class SentOrganizationInvitation {
  const SentOrganizationInvitation({
    required this.id,
    required this.orgId,
    required this.invitedEmail,
    required this.role,
    required this.status,
    required this.expiresAt,
    required this.createdAt,
  });

  factory SentOrganizationInvitation.fromJson(Map<String, Object?> j) =>
      SentOrganizationInvitation(
        id: _str(j, 'id'),
        orgId: _str(j, 'org_id'),
        invitedEmail: _str(j, 'invited_email'),
        role: _str(j, 'role'),
        status: _str(j, 'status'),
        expiresAt: _str(j, 'expires_at'),
        createdAt: _str(j, 'created_at'),
      );

  final String id;
  final String orgId;
  final String invitedEmail;
  final String role;
  final String status;
  final String expiresAt;
  final String createdAt;
}

/// What an invitation token says, before any sign-in.
class OrganizationInvitationLookup {
  const OrganizationInvitationLookup({
    required this.email,
    required this.tenantId,
    required this.orgName,
    required this.hasAccount,
  });

  factory OrganizationInvitationLookup.fromJson(Map<String, Object?> j) =>
      OrganizationInvitationLookup(
        email: _str(j, 'email'),
        tenantId: _str(j, 'tenant_id'),
        orgName: _str(j, 'org_name'),
        hasAccount: j['has_account'] == true,
      );

  /// The invited address. Register or sign in with this address.
  final String email;
  final String tenantId;
  final String orgName;

  /// Whether that address already has an account (sign in) or not (register).
  final bool hasAccount;
}

String _str(Map<String, Object?> j, String k) {
  final v = j[k];
  if (v is String) return v;
  throw const FormatException('unexpected response shape');
}

String? _optStr(Map<String, Object?> j, String k) {
  final v = j[k];
  return v is String ? v : null;
}

int _int(Map<String, Object?> j, String k) {
  final v = j[k];
  if (v is num) return v.toInt();
  throw const FormatException('unexpected response shape');
}

/// Organizations of the signed-in user. Reach it as `auth.organizations`.
class RakomiOrganizations {
  /// Internal: built by `RakomiAuth`.
  RakomiOrganizations({
    required String apiBaseUrl,
    required http.Client Function() httpClient,
    required String userAgent,
    required Future<String?> Function() accessToken,
    required Future<Map<String, String>> Function(
      String method,
      String url,
      String accessToken,
    )
    authHeaders,
    Duration requestTimeout = kDefaultRequestTimeout,
  }) : _apiBaseUrl = apiBaseUrl,
       _requestTimeout = requestTimeout,
       _httpClient = httpClient,
       _userAgent = userAgent,
       _accessToken = accessToken,
       _authHeaders = authHeaders;

  final String _apiBaseUrl;
  final http.Client Function() _httpClient;
  final String _userAgent;
  final Duration _requestTimeout;
  final Future<String?> Function() _accessToken;
  final Future<Map<String, String>> Function(String, String, String)
  _authHeaders;

  /// A path id, percent-encoded. Empty, blank, `.` and `..` are refused
  /// before any request: percent-encoding does not neutralise dot segments.
  static String _seg(String v) {
    if (v.trim().isEmpty || v == '.' || v == '..') {
      throw const OrganizationsException(
        statusCode: 0,
        code: 'invalid_argument',
      );
    }
    return Uri.encodeComponent(v);
  }

  /// The organizations the user belongs to, with the active one, in one page
  /// (the route takes no cursor). [activeOrgId] asks for the role claims of
  /// that organization.
  Future<MyOrganizations> listMyOrganizations({String? activeOrgId}) async {
    final q = <String, String>{'active_org_id': ?activeOrgId};
    final j = await _send('GET', '/v1/auth/me/organizations', query: q);
    return MyOrganizations(
      page: _page(j, OrganizationMembership.fromJson),
      activeOrganizationId: _optStr(j, 'active_organization_id'),
      selfServeCreationEnabled: j['self_serve_creation_enabled'] == true,
    );
  }

  /// Create an organization; the user becomes its owner. [slug] is derived
  /// from [name] when omitted.
  Future<Organization> createOrganization({
    required String name,
    String? slug,
  }) async {
    final j = await _send(
      'POST',
      '/v1/auth/me/organizations',
      body: <String, Object?>{'name': name, 'slug': ?slug},
    );
    return Organization.fromJson(j);
  }

  /// Make [organizationId] the active organization, or clear the selection
  /// with `null`.
  Future<ActiveOrganization> setActiveOrganization(
    String? organizationId,
  ) async {
    final j = await _send(
      'PUT',
      '/v1/auth/me/organizations/active',
      body: <String, Object?>{'organization_id': organizationId},
    );
    return ActiveOrganization(
      activeOrganizationId: _optStr(j, 'active_organization_id'),
      orgRole: _optStr(j, 'org_role'),
    );
  }

  /// Invitations addressed to the signed-in user.
  Future<OrganizationPage<PendingOrganizationInvitation>>
  listMyPendingInvitations() async {
    final j = await _send('GET', '/v1/auth/me/organizations/invitations');
    return _page(j, PendingOrganizationInvitation.fromJson);
  }

  /// Accept an invitation. Single-use: a second accept answers 410 and is not
  /// retried.
  Future<AcceptedOrganizationInvitation> acceptInvitation(
    String invitationId,
  ) async {
    final j = await _send(
      'POST',
      '/v1/auth/me/organizations/invitations/${_seg(invitationId)}/accept',
      body: const <String, Object?>{},
    );
    return AcceptedOrganizationInvitation(
      orgId: _str(j, 'org_id'),
      role: _str(j, 'role'),
    );
  }

  /// Decline an invitation addressed to the signed-in user.
  Future<void> declineInvitation(String invitationId) async {
    await _send(
      'DELETE',
      '/v1/auth/me/organizations/invitations/${_seg(invitationId)}',
      expectBody: false,
    );
  }

  /// Members of [organizationId].
  Future<OrganizationPage<OrganizationMember>> listMembers(
    String organizationId, {
    String? cursor,
    int? limit,
  }) async {
    final j = await _send(
      'GET',
      '/v1/auth/me/organizations/${_seg(organizationId)}/members',
      query: <String, String>{
        'cursor': ?cursor,
        if (limit != null) 'limit': '$limit',
      },
    );
    return _page(j, OrganizationMember.fromJson);
  }

  /// Pending invitations of [organizationId].
  Future<OrganizationPage<OrganizationInvitation>> listInvitations(
    String organizationId,
  ) async {
    final j = await _send(
      'GET',
      '/v1/auth/me/organizations/${_seg(organizationId)}/invitations',
    );
    return _page(j, OrganizationInvitation.fromJson);
  }

  /// Invite [email] to [organizationId] as `admin` or `member` (default).
  Future<SentOrganizationInvitation> inviteMember(
    String organizationId, {
    required String email,
    String role = 'member',
  }) async {
    final j = await _send(
      'POST',
      '/v1/auth/me/organizations/${_seg(organizationId)}/members/invite',
      body: <String, Object?>{'email': email, 'role': role},
    );
    return SentOrganizationInvitation.fromJson(j);
  }

  /// Change a member's [role] (`owner`, `admin` or `member`) and/or the time
  /// their membership ends. Pass [clearMembershipExpiry] to remove an expiry.
  Future<OrganizationMember> updateMemberRole(
    String organizationId,
    String userId, {
    String? role,
    DateTime? membershipExpiresAt,
    bool clearMembershipExpiry = false,
  }) async {
    final j = await _send(
      'PATCH',
      '/v1/auth/me/organizations/${_seg(organizationId)}/members/${_seg(userId)}',
      body: <String, Object?>{
        'role': ?role,
        if (membershipExpiresAt != null)
          'membership_expires_at': membershipExpiresAt
              .toUtc()
              .toIso8601String(),
        if (clearMembershipExpiry && membershipExpiresAt == null)
          'membership_expires_at': null,
      },
    );
    return OrganizationMember.fromJson(j);
  }

  /// Remove the member [userId] from [organizationId].
  Future<void> removeMember(String organizationId, String userId) async {
    await _send(
      'DELETE',
      '/v1/auth/me/organizations/${_seg(organizationId)}/members/${_seg(userId)}',
      expectBody: false,
    );
  }

  /// Leave [organizationId] as the signed-in user.
  Future<void> leaveOrganization(String organizationId) async {
    await _send(
      'DELETE',
      '/v1/auth/me/organizations/${_seg(organizationId)}/members/me',
      expectBody: false,
    );
  }

  /// Look up an invitation by the token of its link, without signing in.
  /// Use it when the invitee may have no account yet: it returns the locked
  /// e-mail and whether to sign in or register. Sends no credentials.
  Future<OrganizationInvitationLookup> validateOrgInvitation(
    String token,
  ) async {
    final j = await _send(
      'GET',
      '/v1/auth/org-invitations/${_seg(token)}',
      authenticated: false,
    );
    return OrganizationInvitationLookup.fromJson(j);
  }

  OrganizationPage<T> _page<T>(
    Map<String, Object?> j,
    T Function(Map<String, Object?>) parse,
  ) {
    try {
      final data = (j['data'] as List<Object?>)
          .map((e) => parse(e as Map<String, Object?>))
          .toList(growable: false);
      final p = j['pagination'] as Map<String, Object?>?;
      return OrganizationPage<T>(
        data: data,
        nextCursor: p == null ? null : _optStr(p, 'next_cursor'),
        hasMore: p?['has_more'] == true,
      );
    } on Object {
      throw const OrganizationsException(
        statusCode: 0,
        code: 'invalid_response',
      );
    }
  }

  Future<Map<String, Object?>> _send(
    String method,
    String path, {
    Map<String, String> query = const <String, String>{},
    Map<String, Object?>? body,
    bool authenticated = true,
    bool expectBody = true,
  }) async {
    var url = Uri.parse('$_apiBaseUrl$path');
    if (query.isNotEmpty) url = url.replace(queryParameters: query);
    final headers = <String, String>{
      if (!kIsWeb) 'User-Agent': _userAgent,
      'Accept': 'application/json',
    };
    if (authenticated) {
      final token = await _accessToken();
      if (token == null || token.trim().isEmpty) {
        throw const OrganizationsException(
          statusCode: 0,
          code: 'not_authenticated',
        );
      }
      try {
        // The proof covers the URL without its query (RFC 9449 §4.2 htu).
        headers.addAll(await _authHeaders(method, '$_apiBaseUrl$path', token));
      } catch (_) {
        throw const OrganizationsException(
          statusCode: 0,
          code: 'dpop_prover_unavailable',
        );
      }
    }
    if (body != null) headers['Content-Type'] = 'application/json';
    final http.Response r;
    try {
      r = await sendAbortable(
        _httpClient(),
        method,
        url,
        headers: headers,
        body: body == null ? null : RakomiHttpClient.jsonEncodeBody(body),
        timeout: _requestTimeout,
        followRedirects: false,
      );
    } catch (_) {
      throw const OrganizationsException(statusCode: 0, code: 'network_error');
    }
    if (r.statusCode < 200 || r.statusCode >= 300) {
      throw OrganizationsException(
        statusCode: r.statusCode,
        code: _errorCode(r) ?? 'http_error',
        message: 'organizations_http_${r.statusCode}',
        retryAfter: _retryAfter(r),
      );
    }
    if (!expectBody) return const <String, Object?>{};
    try {
      return jsonDecode(utf8.decode(r.bodyBytes)) as Map<String, Object?>;
    } catch (_) {
      throw OrganizationsException(
        statusCode: r.statusCode,
        code: 'invalid_response',
      );
    }
  }

  /// The API's problem+json `code` (RFC 9457, top level), then the legacy
  /// `{error: {code}}` envelope. Anything else (empty, HTML, not an object)
  /// yields no code. The free-text `detail` is never read.
  static String? _errorCode(http.Response r) {
    try {
      final b = jsonDecode(utf8.decode(r.bodyBytes));
      if (b is Map<String, Object?>) {
        final top = b['code'];
        if (top is String && top.isNotEmpty) return top;
        final err = b['error'];
        if (err is Map<String, Object?>) {
          final c = err['code'];
          if (c is String && c.isNotEmpty) return c;
        } else if (err is String && err.isNotEmpty) {
          return err;
        }
      }
    } catch (_) {}
    return null;
  }

  /// Delta-seconds or an HTTP-date (RFC 9110 §10.2.3); a past date is zero,
  /// a wait above one day is one day, an unreadable value none.
  static Duration? _retryAfter(http.Response r) =>
      parseRetryAfter(r.headers['retry-after'], DateTime.now());
}

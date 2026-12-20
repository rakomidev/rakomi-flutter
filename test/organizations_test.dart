// Organizations client: method, path, headers (auth present or absent), body
// and error mapping against a fake transport.

import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:http_parser/http_parser.dart' show formatHttpDate;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/jwks_cache.dart';

import 'helpers/fake_adapter.dart';

const String _base = 'https://api.test.io';
const String _org = '0191aaaa-0000-7000-8000-000000000001';
const String _user = '0191aaaa-0000-7000-8000-000000000002';

http.Response _json(Object body, [int status = 200]) => http.Response(
  jsonEncode(body),
  status,
  headers: <String, String>{'content-type': 'application/json'},
);

({RakomiOrganizations orgs, List<http.Request> seen}) _build(
  http.Response Function(http.Request) answer, {
  String? token = 'at_secret',
  Map<String, String> Function(String method, String url)? extra,
  List<String>? proofTargets,
  Duration? requestTimeout,
  http.Client? client,
}) {
  final seen = <http.Request>[];
  final transport =
      client ??
      http_test.MockClient((r) async {
        seen.add(r);
        return answer(r);
      });
  final orgs = RakomiOrganizations(
    apiBaseUrl: _base,
    httpClient: () => transport,
    requestTimeout: requestTimeout ?? const Duration(seconds: 10),
    userAgent: 'rakomi_flutter/test',
    accessToken: () async => token,
    authHeaders: (method, url, t) async {
      proofTargets?.add('$method $url');
      return <String, String>{
        'Authorization': 'Bearer $t',
        ...?extra?.call(method, url),
      };
    },
  );
  return (orgs: orgs, seen: seen);
}

Map<String, Object?> _member() => <String, Object?>{
  'id': 'm1',
  'org_id': _org,
  'user_id': _user,
  'role': 'admin',
  'role_id': 'r1',
  'status': 'active',
  'joined_at': '2026-01-01T00:00:00Z',
  'email': 'a@example.com',
  'display_name': null,
};

Map<String, Object?> _pagination() => <String, Object?>{
  'next_cursor': 'c2',
  'has_more': true,
};

void main() {
  test('listMyOrganizations: GET with bearer, query, parsed page', () async {
    final t = _build(
      (_) => _json(<String, Object?>{
        'data': [
          {
            'org_id': _org,
            'org_slug': 'acme',
            'org_name': 'Acme',
            'org_role': 'owner',
          },
        ],
        'pagination': _pagination(),
        'active_organization_id': _org,
        'self_serve_creation_enabled': true,
      }),
    );
    final r = await t.orgs.listMyOrganizations(activeOrgId: _org);
    final req = t.seen.single;
    expect(req.method, 'GET');
    expect(req.url.path, '/v1/auth/me/organizations');
    expect(req.url.queryParameters, {'active_org_id': _org});
    expect(req.headers['Authorization'], 'Bearer at_secret');
    expect(req.headers.containsKey('X-API-Key'), isFalse);
    expect(r.page.data.single.orgSlug, 'acme');
    expect(r.page.nextCursor, 'c2');
    expect(r.page.hasMore, isTrue);
    expect(r.activeOrganizationId, _org);
    expect(r.selfServeCreationEnabled, isTrue);
  });

  test('createOrganization: POST body', () async {
    final t = _build(
      (_) => _json(<String, Object?>{
        'id': _org,
        'name': 'Acme',
        'slug': 'acme',
        'enrollment_mode': 'invite_only',
        'member_count': 1,
        'created_by': _user,
        'created_at': 'x',
        'updated_at': 'y',
      }, 201),
    );
    final o = await t.orgs.createOrganization(name: 'Acme', slug: 'acme');
    final req = t.seen.single;
    expect(req.method, 'POST');
    expect(req.url.path, '/v1/auth/me/organizations');
    expect(jsonDecode(req.body), {'name': 'Acme', 'slug': 'acme'});
    expect(req.headers['Content-Type'], contains('application/json'));
    expect(o.enrollmentMode, 'invite_only');
    expect(o.memberCount, 1);
  });

  test('setActiveOrganization: PUT, null clears', () async {
    final t = _build(
      (_) => _json(<String, Object?>{
        'active_organization_id': null,
        'org_role': null,
      }),
    );
    final r = await t.orgs.setActiveOrganization(null);
    final req = t.seen.single;
    expect(req.method, 'PUT');
    expect(req.url.path, '/v1/auth/me/organizations/active');
    expect(jsonDecode(req.body), {'organization_id': null});
    expect(r.activeOrganizationId, isNull);
    expect(r.orgRole, isNull);
  });

  test('listMyPendingInvitations: GET', () async {
    final t = _build(
      (_) => _json(<String, Object?>{
        'data': [
          {
            'id': 'i1',
            'org_id': _org,
            'org_name': 'Acme',
            'org_slug': 'acme',
            'role': 'member',
            'expires_at': 'z',
          },
        ],
        'pagination': {'next_cursor': null, 'has_more': false},
      }),
    );
    final r = await t.orgs.listMyPendingInvitations();
    expect(t.seen.single.url.path, '/v1/auth/me/organizations/invitations');
    expect(r.data.single.orgName, 'Acme');
    expect(r.nextCursor, isNull);
  });

  test('acceptInvitation: POST, id percent-encoded', () async {
    final t = _build((_) => _json({'org_id': _org, 'role': 'member'}));
    final r = await t.orgs.acceptInvitation('a/b c');
    final req = t.seen.single;
    expect(req.method, 'POST');
    expect(req.url.toString(), contains('/invitations/a%2Fb%20c/accept'));
    expect(r.orgId, _org);
  });

  test('declineInvitation: DELETE, 204', () async {
    final t = _build((_) => http.Response('', 204));
    await t.orgs.declineInvitation('i1');
    final req = t.seen.single;
    expect(req.method, 'DELETE');
    expect(req.url.path, '/v1/auth/me/organizations/invitations/i1');
  });

  test('listMembers: GET with cursor and limit', () async {
    final t = _build(
      (_) => _json({
        'data': [_member()],
        'pagination': _pagination(),
      }),
    );
    final r = await t.orgs.listMembers(_org, cursor: 'c1', limit: 10);
    final req = t.seen.single;
    expect(req.url.path, '/v1/auth/me/organizations/$_org/members');
    expect(req.url.queryParameters, {'cursor': 'c1', 'limit': '10'});
    expect(r.data.single.role, 'admin');
    expect(r.data.single.displayName, isNull);
  });

  test('listInvitations: GET', () async {
    final t = _build(
      (_) => _json({
        'data': [
          {
            'id': 'i1',
            'invited_email': 'a@example.com',
            'role': 'member',
            'expires_at': 'e',
            'created_at': 'c',
          },
        ],
        'pagination': {'next_cursor': null, 'has_more': false},
      }),
    );
    final r = await t.orgs.listInvitations(_org);
    expect(
      t.seen.single.url.path,
      '/v1/auth/me/organizations/$_org/invitations',
    );
    expect(r.data.single.invitedEmail, 'a@example.com');
  });

  test('inviteMember: POST body defaults role to member', () async {
    final t = _build(
      (_) => _json({
        'id': 'i1',
        'org_id': _org,
        'invited_email': 'a@example.com',
        'role': 'member',
        'status': 'pending',
        'expires_at': 'e',
        'created_at': 'c',
      }, 201),
    );
    final r = await t.orgs.inviteMember(_org, email: 'a@example.com');
    final req = t.seen.single;
    expect(req.method, 'POST');
    expect(req.url.path, '/v1/auth/me/organizations/$_org/members/invite');
    expect(jsonDecode(req.body), {'email': 'a@example.com', 'role': 'member'});
    expect(r.status, 'pending');
  });

  test('updateMemberRole: PATCH body, expiry cleared with null', () async {
    final t = _build((_) => _json(_member()));
    await t.orgs.updateMemberRole(
      _org,
      _user,
      role: 'admin',
      clearMembershipExpiry: true,
    );
    final req = t.seen.single;
    expect(req.method, 'PATCH');
    expect(req.url.path, '/v1/auth/me/organizations/$_org/members/$_user');
    expect(jsonDecode(req.body), {
      'role': 'admin',
      'membership_expires_at': null,
    });
  });

  test('removeMember and leaveOrganization: DELETE', () async {
    final t = _build((_) => http.Response('', 204));
    await t.orgs.removeMember(_org, _user);
    await t.orgs.leaveOrganization(_org);
    expect(t.seen[0].method, 'DELETE');
    expect(
      t.seen[0].url.path,
      '/v1/auth/me/organizations/$_org/members/$_user',
    );
    expect(t.seen[1].method, 'DELETE');
    expect(t.seen[1].url.path, '/v1/auth/me/organizations/$_org/members/me');
  });

  test('validateOrgInvitation: GET without credentials', () async {
    final t = _build(
      (_) => _json({
        'email': 'new@example.com',
        'tenant_id': 't1',
        'org_name': 'Acme',
        'has_account': false,
      }),
      // A signed-in session and a proof prover are available: the lookup must
      // still leave them out.
      extra: (_, _) => {'DPoP': 'proof', 'X-API-Key': 'k'},
    );
    final r = await t.orgs.validateOrgInvitation('tok/en');
    final req = t.seen.single;
    expect(req.headers.containsKey('X-API-Key'), isFalse);
    expect(req.method, 'GET');
    expect(req.url.toString(), '$_base/v1/auth/org-invitations/tok%2Fen');
    expect(req.headers.containsKey('Authorization'), isFalse);
    expect(req.headers.containsKey('DPoP'), isFalse);
    expect(r.email, 'new@example.com');
    expect(r.hasAccount, isFalse);

    // Positive control: the capture does see credentials on a signed-in call.
    await t.orgs.listMyPendingInvitations().catchError(
      (_) => const OrganizationPage<PendingOrganizationInvitation>(
        data: [],
        nextCursor: null,
        hasMore: false,
      ),
    );
    final authed = t.seen.last;
    expect(authed.headers['Authorization'], 'Bearer at_secret');
    expect(authed.headers['DPoP'], 'proof');
  });

  test('a DPoP proof is requested for the URL without its query', () async {
    final targets = <String>[];
    final t = _build(
      (_) => _json({
        'data': <Object?>[],
        'pagination': _pagination(),
        'active_organization_id': null,
        'self_serve_creation_enabled': false,
      }),
      extra: (_, _) => {'DPoP': 'proof'},
      proofTargets: targets,
    );
    await t.orgs.listMyOrganizations(activeOrgId: _org);
    expect(targets, ['GET $_base/v1/auth/me/organizations']);
    expect(t.seen.single.headers['DPoP'], 'proof');
  });

  test('error: code from the problem body and status', () async {
    final t = _build(
      (_) => http.Response(
        jsonEncode({'type': 't', 'status': 410, 'code': 'org/invitation_used'}),
        410,
        headers: {'retry-after': '7'},
      ),
    );
    await expectLater(
      t.orgs.acceptInvitation('i1'),
      throwsA(
        isA<OrganizationsException>()
            .having((e) => e.statusCode, 'status', 410)
            .having((e) => e.code, 'code', 'org/invitation_used')
            .having(
              (e) => e.retryAfter,
              'retryAfter',
              const Duration(seconds: 7),
            ),
      ),
    );
    expect(t.seen, hasLength(1), reason: 'no automatic retry');
  });

  test('error: code from the error envelope', () async {
    final t = _build(
      (_) => _json({
        'error': {'code': 'organization/not_found', 'message': 'x'},
      }, 404),
    );
    await expectLater(
      t.orgs.listMembers(_org),
      throwsA(
        isA<OrganizationsException>().having(
          (e) => e.code,
          'code',
          'organization/not_found',
        ),
      ),
    );
  });

  test('error: 502 HTML body -> http_error with the status', () async {
    final t = _build((_) => http.Response('<html>Bad Gateway</html>', 502));
    await expectLater(
      t.orgs.listMembers(_org),
      throwsA(
        isA<OrganizationsException>()
            .having((e) => e.statusCode, 'status', 502)
            .having((e) => e.code, 'code', 'http_error'),
      ),
    );
  });

  test('error: empty body -> http_error with the status', () async {
    final t = _build((_) => http.Response('', 500));
    await expectLater(
      t.orgs.listMembers(_org),
      throwsA(
        isA<OrganizationsException>()
            .having((e) => e.statusCode, 'status', 500)
            .having((e) => e.code, 'code', 'http_error'),
      ),
    );
  });

  test(
    'error: the message is organizations_http_<status>, never the detail; 429 carries Retry-After',
    () async {
      final t = _build(
        (_) => http.Response(
          jsonEncode({
            'status': 429,
            'code': 'ratelimit/exceeded',
            'detail': 'Jan Kowalski sent too many invitations',
          }),
          429,
          headers: {'retry-after': '30'},
        ),
      );
      await expectLater(
        t.orgs.listMembers(_org),
        throwsA(
          isA<OrganizationsException>()
              .having((e) => e.code, 'code', 'ratelimit/exceeded')
              .having((e) => e.message, 'message', 'organizations_http_429')
              .having(
                (e) => e.retryAfter,
                'retryAfter',
                const Duration(seconds: 30),
              ),
        ),
      );
      expect(t.seen, hasLength(1));
    },
  );

  test('blank access token: not_authenticated, nothing sent', () async {
    final t = _build((_) => _json({}), token: '');
    await expectLater(
      t.orgs.listMembers(_org),
      throwsA(
        isA<OrganizationsException>().having(
          (e) => e.code,
          'code',
          'not_authenticated',
        ),
      ),
    );
    expect(t.seen, isEmpty);
  });

  test('a whitespace-only access token is refused, nothing sent', () async {
    for (final blank in ['   ', '\n', '\t ']) {
      final t = _build((_) => _json({}), token: blank);
      await expectLater(
        t.orgs.listMembers(_org),
        throwsA(
          isA<OrganizationsException>().having(
            (e) => e.code,
            'code',
            'not_authenticated',
          ),
        ),
        reason: jsonEncode(blank),
      );
      expect(t.seen, isEmpty, reason: jsonEncode(blank));
    }
  });

  test('Retry-After: an HTTP-date is a wait from now, a past date zero, '
      'an unreadable value none', () async {
    Future<Duration?> waitFor(String header) async {
      final t = _build(
        (_) => http.Response(
          jsonEncode({'code': 'ratelimit/exceeded'}),
          429,
          headers: {'retry-after': header},
        ),
      );
      try {
        await t.orgs.listMembers(_org);
      } on OrganizationsException catch (e) {
        return e.retryAfter;
      }
      fail('expected a throw for $header');
    }

    final future = formatHttpDate(
      DateTime.now().toUtc().add(const Duration(seconds: 120)),
    );
    final wait = await waitFor(future);
    expect(wait, isNotNull);
    expect(wait!.inSeconds, inInclusiveRange(110, 120));
    expect(await waitFor('Wed, 21 Oct 2015 07:28:00 GMT'), Duration.zero);
    expect(await waitFor('Sunday, 06-Nov-94 08:49:37 GMT'), Duration.zero);
    expect(await waitFor('Sun Nov  6 08:49:37 1994'), Duration.zero);
    expect(await waitFor('  12\t'), const Duration(seconds: 12));
    expect(await waitFor('999999999999999999999'), const Duration(days: 1));
    expect(await waitFor('86401'), const Duration(days: 1));
    final farFuture = formatHttpDate(
      DateTime.now().toUtc().add(const Duration(days: 10)),
    );
    expect(await waitFor(farFuture), const Duration(days: 1));
    for (final bad in [
      'soon',
      '-5',
      '+5',
      '1.5',
      '5s',
      'Wed, 1 Oct 2015 07:28:00 GMT',
      'Wed, 21 Oct 2015 07:28:00 +0000',
    ]) {
      expect(await waitFor(bad), isNull, reason: bad);
    }
  });

  test(
    'path ids: empty, blank, "." and ".." are refused before any request',
    () async {
      final t = _build((_) => _json({}));
      final calls = <String, Future<Object?> Function(String)>{
        'listMembers': t.orgs.listMembers,
        'listInvitations': t.orgs.listInvitations,
        'inviteMember': (v) => t.orgs.inviteMember(v, email: 'a@example.com'),
        'updateMemberRole(org)': (v) => t.orgs.updateMemberRole(v, _user),
        'updateMemberRole(user)': (v) => t.orgs.updateMemberRole(_org, v),
        'removeMember(org)': (v) => t.orgs.removeMember(v, _user),
        'removeMember(user)': (v) => t.orgs.removeMember(_org, v),
        'leaveOrganization': t.orgs.leaveOrganization,
        'acceptInvitation': t.orgs.acceptInvitation,
        'declineInvitation': t.orgs.declineInvitation,
        'validateOrgInvitation': t.orgs.validateOrgInvitation,
      };
      for (final entry in calls.entries) {
        for (final bad in <String>['', ' ', '\t\n', '.', '..']) {
          await expectLater(
            entry.value(bad),
            throwsA(
              isA<OrganizationsException>()
                  .having((e) => e.code, 'code', 'invalid_argument')
                  .having((e) => e.statusCode, 'status', 0),
            ),
            reason: '${entry.key} with "$bad"',
          );
        }
      }
      expect(t.seen, isEmpty, reason: 'no request for a refused id');
    },
  );

  test('no session: not_authenticated, nothing sent', () async {
    final t = _build((_) => _json({}), token: null);
    await expectLater(
      t.orgs.listMyOrganizations(),
      throwsA(
        isA<OrganizationsException>().having(
          (e) => e.code,
          'code',
          'not_authenticated',
        ),
      ),
    );
    expect(t.seen, isEmpty);
  });

  test('transport failure: network_error', () async {
    final orgs = RakomiOrganizations(
      apiBaseUrl: _base,
      httpClient: () => http_test.MockClient((_) async => throw Exception('x')),
      userAgent: 'ua',
      accessToken: () async => 't',
      authHeaders: (_, _, t) async => {'Authorization': 'Bearer $t'},
    );
    await expectLater(
      orgs.listMyOrganizations(),
      throwsA(
        isA<OrganizationsException>().having(
          (e) => e.code,
          'code',
          'network_error',
        ),
      ),
    );
  });

  test(
    'RakomiAuth exposes organizations; signed out -> not_authenticated',
    () async {
      final adapter = FakeRakomiNativeAdapter();
      final auth = RakomiAuth(
        tenantId: 'acme',
        publishableKey: 'pk_test',
        apiBaseUrl: _base,
        issuer: _base,
        audience: 'aud',
        adapter: adapter,
        jwksCache: JwksCache(
          tenantId: 'acme',
          jwksUrl: Uri.parse('$_base/.well-known/jwks.json'),
          storage: _MemJwksStorage(),
          httpClient: adapter.mockClient,
        ),
      );
      await expectLater(
        auth.organizations.listMyOrganizations(),
        throwsA(isA<OrganizationsException>()),
      );
    },
  );

  test(
    'every organizations request is sent with followRedirects off',
    () async {
      final t = _build((_) => _json({'data': <Object?>[]}));
      Future<void> send(Future<Object?> Function() call) async {
        try {
          await call();
        } on Object catch (_) {}
      }

      await send(() => t.orgs.listMembers(_org));
      await send(() => t.orgs.validateOrgInvitation('tok'));
      expect(t.seen, hasLength(2));
      for (final r in t.seen) {
        expect(r.followRedirects, isFalse, reason: r.url.path);
      }
    },
  );

  test(
    'a hung server ends the call as network_error at the time limit',
    () async {
      final t = _build(
        (_) => _json(<String, Object?>{}),
        requestTimeout: const Duration(milliseconds: 80),
        client: http_test.MockClient((_) => Completer<http.Response>().future),
      );
      await expectLater(
        t.orgs.listMembers(_org).timeout(const Duration(seconds: 5)),
        throwsA(
          isA<OrganizationsException>().having(
            (e) => e.code,
            'code',
            'network_error',
          ),
        ),
      );
    },
  );

  test('a send that throws at once ends the call as network_error', () async {
    final t = _build(
      (_) => _json(<String, Object?>{}),
      client: _ThrowingClient(),
    );
    await expectLater(
      t.orgs.listMembers(_org),
      throwsA(
        isA<OrganizationsException>().having(
          (e) => e.code,
          'code',
          'network_error',
        ),
      ),
    );
  });
}

class _ThrowingClient extends http.BaseClient {
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      throw StateError('send threw');
}

class _MemJwksStorage implements JwksStorage {
  final Map<String, String> _m = {};
  @override
  Future<String?> readKey(String key) async => _m[key];
  @override
  Future<void> writeKey(String key, String value) async => _m[key] = value;
  @override
  Future<void> deleteKey(String key) async => _m.remove(key);
}

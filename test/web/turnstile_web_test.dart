// The Turnstile widget and the request headers in a real browser:
// `flutter test --platform chrome test/web/`. Skipped on the Dart VM.
// `window.turnstile` is a stand-in; nothing is loaded from the network.
@TestOn('browser')
library;

import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:ui_web' as ui_web;

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_test;
import 'package:rakomi_flutter/rakomi_flutter.dart';
import 'package:rakomi_flutter/src/internal/http_client.dart';
import 'package:rakomi_flutter/src/internal/turnstile.dart';
import 'package:rakomi_flutter/src/internal/turnstile_web.dart';

final List<JSObject> _rendered = <JSObject>[];
final List<bool> _connected = <bool>[];
final List<String> _reset = <String>[];
final List<String> _removed = <String>[];

void _installTurnstile() {
  final api = JSObject()
    ..setProperty(
      'render'.toJS,
      ((JSObject container, JSObject params) {
        _connected.add(
          container.getProperty<JSBoolean>('isConnected'.toJS).toDart,
        );
        _rendered.add(params);
        return 'w${_rendered.length}'.toJS;
      }).toJS,
    )
    ..setProperty('reset'.toJS, ((JSString id) => _reset.add(id.toDart)).toJS)
    ..setProperty(
      'remove'.toJS,
      ((JSString id) => _removed.add(id.toDart)).toJS,
    );
  globalContext.setProperty('turnstile'.toJS, api);
}

JSObject get _head => globalContext
    .getProperty<JSObject>('document'.toJS)
    .getProperty<JSObject>('head'.toJS);

String _param(String name) =>
    _rendered.last.getProperty<JSString>(name.toJS).toDart;

class _Host extends StatelessWidget {
  const _Host({
    required this.attempt,
    required this.tokens,
    required this.onUnavailable,
    this.width = 360,
  });

  final int attempt;
  final double width;
  final List<String?> tokens;
  final VoidCallback onUnavailable;

  @override
  Widget build(BuildContext context) => MaterialApp(
    home: Center(
      child: SizedBox(
        width: width,
        child: turnstileBuilder()!(
          siteKey: '0xSITE',
          action: BotChallengeAction.login,
          attempt: attempt,
          onToken: tokens.add,
          onUnavailable: onUnavailable,
        ),
      ),
    ),
  );
}

/// Lets the browser and the frame clock both move on. A widget test paints no
/// scene, and painting is what puts the element into the page: done here.
Future<void> _settle(WidgetTester tester) async {
  for (var i = 0; i < 10; i++) {
    if (i == 5) {
      for (final surface in tester.widgetList<PlatformViewSurface>(
        find.byType(PlatformViewSurface),
      )) {
        final element = ui_web.platformViewRegistry.getViewById(
          surface.controller.viewId,
        );
        globalContext
            .getProperty<JSObject>('document'.toJS)
            .getProperty<JSObject>('body'.toJS)
            .callMethod<JSAny?>(
              'appendChild'.toJS,
              (element as JSObject).getProperty<JSObject>('parentElement'.toJS),
            );
      }
    }
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 20)),
    );
    await tester.pump(const Duration(milliseconds: 20));
  }
}

void main() {
  // Widget tests drop every platform message by default, and an HTML element of
  // the page is created by one.
  setUp(() {
    final before = ui_web.TestEnvironment.instance;
    ui_web.TestEnvironment.setUp(
      const ui_web.TestEnvironment(
        forceTestFonts: true,
        disableFontFallbacks: true,
        keepSemanticsDisabledOnUpdate: true,
        defaultToTestUrlStrategy: true,
      ),
    );
    addTearDown(() => ui_web.TestEnvironment.setUp(before));
    for (final l in <List<Object?>>[_rendered, _connected, _reset, _removed]) {
      l.clear();
    }
  });
  tearDown(() => globalContext.delete('turnstile'.toJS));

  testWidgets('renders into the page, reports tokens, resets and removes', (
    tester,
  ) async {
    _installTurnstile();
    final tokens = <String?>[];
    await tester.pumpWidget(
      _Host(attempt: 0, tokens: tokens, onUnavailable: () => fail('ran')),
    );
    await _settle(tester);
    expect(_rendered, hasLength(1));
    expect(_connected.single, isTrue);
    expect(_param('sitekey'), '0xSITE');
    expect(_param('action'), 'login');
    expect(_param('size'), 'normal');

    _rendered.single.callMethod<JSAny?>('callback'.toJS, 'tok-1'.toJS);
    _rendered.single.callMethod<JSAny?>('expired-callback'.toJS);
    expect(tokens, <String?>['tok-1', null]);

    await tester.pumpWidget(
      _Host(attempt: 1, tokens: tokens, onUnavailable: () => fail('ran')),
    );
    await _settle(tester);
    expect(_reset, <String>['w1']);
    expect(_rendered, hasLength(1));

    await tester.pumpWidget(const SizedBox());
    expect(_removed, <String>['w1']);
  });

  testWidgets('uses the compact size where 300 px do not fit', (tester) async {
    _installTurnstile();
    await tester.pumpWidget(
      _Host(attempt: 0, width: 280, tokens: [], onUnavailable: () {}),
    );
    await _settle(tester);
    expect(_param('size'), 'compact');
  });

  testWidgets('loads one script from Cloudflare; a failed load is reported and '
      'tried again', (tester) async {
    final scripts = <JSObject>[];
    _head.setProperty(
      'appendChild'.toJS,
      ((JSObject node) {
        scripts.add(node);
        return node;
      }).toJS,
    );
    addTearDown(() => _head.delete('appendChild'.toJS));
    var unavailable = 0;
    Widget host(int attempt) =>
        _Host(attempt: attempt, tokens: [], onUnavailable: () => unavailable++);

    await tester.pumpWidget(host(0));
    await _settle(tester);
    expect(scripts, hasLength(1));
    expect(
      scripts.single.getProperty<JSString>('src'.toJS).toDart,
      turnstileScriptSrc,
    );
    scripts.single.callMethod<JSAny?>('onerror'.toJS, JSObject());
    await _settle(tester);
    expect(unavailable, 1);

    await tester.pumpWidget(host(1));
    await _settle(tester);
    expect(scripts, hasLength(2));
    _installTurnstile();
    scripts.last.callMethod<JSAny?>('onload'.toJS, JSObject());
    await _settle(tester);
    expect(_rendered, hasLength(1));
    expect(unavailable, 1);
  });

  test('no User-Agent header on the web: CORS does not allow it', () async {
    late Map<String, String> seen;
    final client = RakomiHttpClient(
      http_test.MockClient((r) async {
        seen = r.headers;
        return http.Response('{}', 200);
      }),
      userAgent: 'rakomi_flutter/test',
      publishableKey: 'pk_test',
    );
    await client.postJson(
      Uri.parse('https://api.example.test/v1/auth/login'),
      <String, Object?>{},
    );
    expect(seen['x-api-key'] ?? seen['X-API-Key'], 'pk_test');
    expect(
      seen.keys.map((k) => k.toLowerCase()),
      isNot(contains('user-agent')),
    );
  });
}

import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:flutter/widgets.dart';

import '../auth/bot_challenge.dart' show BotChallengeAction;
import 'turnstile.dart';

/// The web's Turnstile widget. The script is loaded on first need, from
/// `challenges.cloudflare.com` only; a page with a Content Security Policy must
/// allow `https://challenges.cloudflare.com` in `script-src` and `frame-src`.
TurnstileBuilder? platformTurnstileBuilder() => _build;

/// The only address the script is ever loaded from.
const String turnstileScriptSrc =
    'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

Widget _build({
  required String siteKey,
  required BotChallengeAction action,
  required int attempt,
  required ValueChanged<String?> onToken,
  required VoidCallback onUnavailable,
}) => LayoutBuilder(
  builder: (context, constraints) {
    // Turnstile's two fixed sizes.
    final compact = constraints.maxWidth < 300;
    return Center(
      child: SizedBox(
        width: compact ? 150 : 300,
        height: compact ? 140 : 65,
        child: _TurnstileView(
          key: ValueKey<Object>((siteKey, action, compact)),
          siteKey: siteKey,
          action: action,
          compact: compact,
          attempt: attempt,
          onToken: onToken,
          onUnavailable: onUnavailable,
        ),
      ),
    );
  },
);

extension type _Turnstile(JSObject _) implements JSObject {
  external String? render(JSObject container, JSObject params);
  external void reset(String widgetId);
  external void remove(String widgetId);
}

@JS('turnstile')
external _Turnstile? get _turnstile;

Future<_Turnstile>? _loading;

/// Loads the script once per page. A failed load may be tried again.
Future<_Turnstile> _load() {
  final ready = _turnstile;
  if (ready != null) return Future<_Turnstile>.value(ready);
  return _loading ??= _appendScript().whenComplete(() => _loading = null);
}

Future<_Turnstile> _appendScript() {
  final done = Completer<_Turnstile>();
  final document = globalContext.getProperty<JSObject>('document'.toJS);
  final script = document.callMethod<JSObject>(
    'createElement'.toJS,
    'script'.toJS,
  );
  script.setProperty('src'.toJS, turnstileScriptSrc.toJS);
  script.setProperty('async'.toJS, true.toJS);
  void fail() {
    script.callMethod<JSAny?>('remove'.toJS);
    done.completeError(StateError('Turnstile script did not load'));
  }

  script.setProperty(
    'onload'.toJS,
    ((JSAny? _) {
      final api = _turnstile;
      api == null ? fail() : done.complete(api);
    }).toJS,
  );
  script.setProperty('onerror'.toJS, ((JSAny? _) => fail()).toJS);
  document
      .getProperty<JSObject>('head'.toJS)
      .callMethod<JSAny?>('appendChild'.toJS, script);
  return done.future;
}

class _TurnstileView extends StatefulWidget {
  const _TurnstileView({
    super.key,
    required this.siteKey,
    required this.action,
    required this.compact,
    required this.attempt,
    required this.onToken,
    required this.onUnavailable,
  });

  final String siteKey;
  final BotChallengeAction action;
  final bool compact;
  final int attempt;
  final ValueChanged<String?> onToken;
  final VoidCallback onUnavailable;

  @override
  State<_TurnstileView> createState() => _TurnstileViewState();
}

class _TurnstileViewState extends State<_TurnstileView> {
  JSObject? _container;
  _Turnstile? _api;
  String? _widgetId;
  bool _starting = false;

  Future<void> _start() async {
    final container = _container;
    if (container == null || _starting) return;
    _starting = true;
    try {
      final api = await _load();
      // Flutter hands the element over before it is in the document.
      while (mounted &&
          !container.getProperty<JSBoolean>('isConnected'.toJS).toDart) {
        await Future<void>.delayed(const Duration(milliseconds: 16));
      }
      if (!mounted) return;
      final params = JSObject()
        ..setProperty('sitekey'.toJS, widget.siteKey.toJS)
        ..setProperty('action'.toJS, widget.action.name.toJS)
        ..setProperty('theme'.toJS, 'auto'.toJS)
        ..setProperty('size'.toJS, (widget.compact ? 'compact' : 'normal').toJS)
        ..setProperty(
          'callback'.toJS,
          ((JSString token) => _emit(token.toDart)).toJS,
        )
        ..setProperty('expired-callback'.toJS, (() => _emit(null)).toJS)
        ..setProperty('error-callback'.toJS, ((JSAny? _) => _emit(null)).toJS);
      _api = api;
      _widgetId = api.render(container, params);
      if (_widgetId == null) widget.onUnavailable();
    } catch (_) {
      if (mounted) widget.onUnavailable();
    } finally {
      _starting = false;
    }
  }

  void _emit(String? token) {
    if (mounted) widget.onToken(token);
  }

  @override
  void didUpdateWidget(covariant _TurnstileView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.attempt == widget.attempt) return;
    final id = _widgetId;
    if (id != null) {
      _api!.reset(id);
    } else {
      _start();
    }
  }

  @override
  void dispose() {
    final id = _widgetId;
    if (id != null) _api!.remove(id);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => HtmlElementView.fromTagName(
    tagName: 'div',
    onElementCreated: (Object element) {
      _container = element as JSObject;
      _start();
    },
  );
}

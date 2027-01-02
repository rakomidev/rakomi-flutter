import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/cupertino.dart';
import 'package:flutter/foundation.dart'
    show TargetPlatform, defaultTargetPlatform, visibleForTesting;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart'
    show FilteringTextInputFormatter, TextInputFormatter;

import '../auth/auth_controller.dart';
import '../auth/auth_event.dart';
import '../auth/auth_state.dart';
import '../auth/bot_challenge.dart';
import '../auth/errors.dart';
import '../auth/social_provider.dart';
import '../internal/i18n.dart';
import '../internal/turnstile.dart';
import '../oauth/mfa.dart';
import '../oauth/social_auth.dart';
import 'provider.dart';

/// Pre-built sign-in form covering password / passwordless / social /
/// MFA-TOTP flows. Material on Android/Web; Cupertino on iOS.
///
/// - **Password**: email + password, `RakomiAuth.signIn`.
/// - **Email code** (passwordless): "Email me a sign-in code" sends a
///   six-digit code (`signInWithEmailOtp`) and shows the code entry
///   (`verifyEmailOtp`). A request inside the server's resend cooldown shows
///   the code entry with the code already sent, and the resend button stays
///   disabled with a countdown for the `retryAfter` the server gave.
/// - **Sign-in link** (passwordless): shown only when the enclosing
///   `RakomiProvider` names a `magicLinkLandingUrl` (the app claims it as a
///   Universal Link / App Link, so it can complete the link). The provider
///   verifies the link when it opens the app; the form follows the result.
/// - **Social**: one button per entry of [providers], only with a `clientId`
///   on the provider (`performSocialSignIn`).
/// - **MFA-TOTP**: any of the above that answers `mfaStepUpRequired` moves to
///   the authenticator-code step (`verifyMfaImpl`).
///
/// **Bot challenge**: when the environment requires a Cloudflare Turnstile token
/// on password sign-in, the form renders the widget on the web and enables the
/// submit button once it is solved. On iOS and Android it renders none: pass a
/// [turnstileTokenProvider].
///
/// Strings come from the SDK's dictionaries (`RakomiI18n`: en, pl, de, fr,
/// es) in [locale], else the app's `Localizations` locale, else English.
///
/// **Input hardening**:
/// - Password `TextField` — `obscureText: true`, `enableInteractiveSelection: false`,
///   `autocorrect: false`, `enableSuggestions: false`.
/// - Code `TextField`s (email code, TOTP) — `enableInteractiveSelection: false`,
///   `autocorrect: false`, `enableSuggestions: false`, `keyboardType: number`,
///   digits only, `autofillHints: [oneTimeCode]`; at most 10 digits for the
///   email code (6 or 10), 6 for TOTP. Neither submits on its own.
class RakomiSignInForm extends StatefulWidget {
  const RakomiSignInForm({
    super.key,
    this.providers = const <SocialProvider>[],
    this.onAuthenticated,
    this.style,
    this.locale,
    this.turnstileTokenProvider,
  });

  final List<SocialProvider> providers;
  final VoidCallback? onAuthenticated;
  final RakomiSignInFormStyle? style;

  /// Language of the form's strings (`en`, `pl`, `de`, `fr`, `es`; a region
  /// suffix is ignored). Default: the language of the enclosing
  /// `Localizations`; an unsupported language renders English.
  final String? locale;

  /// Supplies the Turnstile token of a password sign-in, asked once per submit.
  /// When set, the form renders no widget of its own.
  final BotChallengeTokenProvider? turnstileTokenProvider;

  @override
  State<RakomiSignInForm> createState() => _RakomiSignInFormState();
}

class RakomiSignInFormStyle {
  const RakomiSignInFormStyle({
    this.spacing = 12.0,
    this.padding = const EdgeInsets.all(16),
    this.formWidth,
    this.fieldDecoration,
  });
  final double spacing;
  final EdgeInsets padding;
  final double? formWidth;

  /// Base decoration of every field; the form sets each field's `labelText`.
  final InputDecoration? fieldDecoration;
}

/// WCAG 2.1 contrast ratio (1.4.3) of [a] over [b].
@visibleForTesting
double contrastRatio(Color a, Color b) {
  final la = a.computeLuminance();
  final lb = b.computeLuminance();
  return (math.max(la, lb) + 0.05) / (math.min(la, lb) + 0.05);
}

/// [preferred] when it reaches 4.5:1 (WCAG 2.1 AA, 1.4.3) over
/// [background], else a red that does, else black or white.
@visibleForTesting
Color accessibleAlertColor(Color preferred, Color background) {
  final bg = background.withAlpha(0xFF);
  final fg = Color.alphaBlend(preferred, bg);
  if (contrastRatio(fg, bg) >= 4.5) return fg;
  final darkBackground =
      contrastRatio(const Color(0xFFFFFFFF), bg) >
      contrastRatio(const Color(0xFF000000), bg);
  final red = darkBackground
      ? const Color(0xFFFFB4AB)
      : const Color(0xFFB3261E);
  if (contrastRatio(red, bg) >= 4.5) return red;
  return darkBackground ? const Color(0xFFFFFFFF) : const Color(0xFF000000);
}

const Map<SocialProvider, String> _providerNames = <SocialProvider, String>{
  SocialProvider.google: 'Google',
  SocialProvider.github: 'GitHub',
  SocialProvider.microsoft: 'Microsoft',
  SocialProvider.apple: 'Apple',
  SocialProvider.discord: 'Discord',
  SocialProvider.facebook: 'Facebook',
  SocialProvider.slack: 'Slack',
  SocialProvider.twitter: 'X',
  SocialProvider.gitlab: 'GitLab',
  SocialProvider.linkedin: 'LinkedIn',
  SocialProvider.eudiWallet: 'EU Digital Identity Wallet',
};

enum _Step { credentials, emailCode, magicLinkSent, mfa }

/// Which flow an error came from (the password step keeps its wording).
enum _Flow { password, emailCode, magicLink, mfa, social }

class _RakomiSignInFormState extends State<RakomiSignInForm> {
  final _emailCtrl = TextEditingController();
  final _passwordCtrl = TextEditingController();
  final _emailCodeCtrl = TextEditingController();
  final _otpCtrl = TextEditingController();

  _Step _step = _Step.credentials;
  String? _challengeId;
  String? _error;
  String? _info;
  bool _busy = false;

  /// The address the code or link went to.
  String _sentTo = '';

  /// Seconds until a new code or link may be requested (0 = now).
  int _resendSecondsLeft = 0;
  Timer? _ticker;

  RakomiI18n _i18n = RakomiI18n.english();
  String? _language;
  bool _i18nReady = false;

  RakomiAuth? _auth;
  StreamSubscription<AuthState>? _stateSub;

  /// The Turnstile widget to render (web, only when the environment asks).
  BotChallengeConfig? _challenge;
  String? _turnstileToken;
  int _turnstileAttempt = 0;

  /// The widget cannot run: submit stays possible and the server decides.
  bool _turnstileUnavailable = false;

  /// States this form's own calls returned; the same objects also arrive on
  /// `authStateChanges` and are already handled.
  final Set<AuthState> _answered = Set<AuthState>.identity();

  bool get _isCupertino => defaultTargetPlatform == TargetPlatform.iOS;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _loadStrings();
    final auth = RakomiProvider.maybeOf(context);
    if (!identical(auth, _auth)) {
      _stateSub?.cancel();
      _auth = auth;
      _stateSub = auth?.authStateChanges.listen(_onAuthState);
      _loadChallenge();
    }
  }

  @override
  void didUpdateWidget(covariant RakomiSignInForm oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.locale != widget.locale) _loadStrings();
  }

  void _loadStrings() {
    final language =
        widget.locale ??
        Localizations.maybeLocaleOf(context)?.languageCode ??
        'en';
    if (language == _language) return;
    _language = language;
    RakomiI18n.load(language).then((i18n) {
      if (!mounted || _language != language) return;
      setState(() {
        _i18n = i18n;
        _i18nReady = true;
      });
    });
  }

  @override
  void dispose() {
    _ticker?.cancel();
    _stateSub?.cancel();
    _emailCtrl.dispose();
    _passwordCtrl.dispose();
    _emailCodeCtrl.dispose();
    _otpCtrl.dispose();
    super.dispose();
  }

  String _t(String key, [Map<String, Object?>? params]) =>
      _i18n.t(key, params: params);

  // ── Bot challenge ──────────────────────────────────────────────────────

  Future<void> _loadChallenge({bool refresh = false}) async {
    final auth = _auth;
    if (auth == null ||
        widget.turnstileTokenProvider != null ||
        turnstileBuilder() == null) {
      return;
    }
    final challenge = await auth.botChallenge(refresh: refresh);
    if (!mounted || !identical(auth, _auth)) return;
    setState(() => _challenge = challenge);
  }

  bool get _waitingForChallenge =>
      _challenge != null && _turnstileToken == null && !_turnstileUnavailable;

  Future<String?> _challengeToken() async {
    final provider = widget.turnstileTokenProvider;
    if (provider == null) return _turnstileToken;
    try {
      return await provider(BotChallengeAction.login);
    } catch (_) {
      return null; // No token: the server refuses if it needs one.
    }
  }

  /// A token is single-use: whatever the answer, the next attempt needs a new
  /// one.
  void _renewChallenge(AuthState answer) {
    setState(() {
      _turnstileToken = null;
      _turnstileUnavailable = false;
      _turnstileAttempt++;
    });
    if (answer is AuthStateError &&
        answer.error.reason == SdkErrorReason.challengeMissing) {
      _loadChallenge(refresh: true);
    }
  }

  // ── Resend cooldown ────────────────────────────────────────────────────

  /// Counts down the server's `retryAfter`; none given, none invented.
  void _startCooldown(Duration? retryAfter) {
    _ticker?.cancel();
    _ticker = null;
    _resendSecondsLeft = 0;
    if (retryAfter == null || retryAfter <= Duration.zero) return;
    _resendSecondsLeft = (retryAfter.inMilliseconds / 1000).ceil();
    _ticker = Timer.periodic(const Duration(seconds: 1), (t) {
      if (!mounted) {
        t.cancel();
        return;
      }
      setState(() {
        _resendSecondsLeft = _resendSecondsLeft > 0
            ? _resendSecondsLeft - 1
            : 0;
        if (_resendSecondsLeft == 0) t.cancel();
      });
    });
  }

  // ── Results ────────────────────────────────────────────────────────────

  /// [RakomiSignInForm.onAuthenticated] fired for the current session (a
  /// later user-snapshot refresh is the same sign-in, not a new one).
  bool _reported = false;

  void _authenticated() {
    setState(() {
      _busy = false;
      _error = null;
    });
    if (_reported) return;
    _reported = true;
    widget.onAuthenticated?.call();
  }

  void _toMfa(String? challengeId) {
    _otpCtrl.clear();
    setState(() {
      _busy = false;
      _step = _Step.mfa;
      _challengeId = challengeId;
      _error = null;
      _info = null;
    });
  }

  void _fail(SdkError error, _Flow flow) {
    setState(() {
      _busy = false;
      _error = _humaniseError(error, flow);
      if (error.code == SdkErrorCode.rateLimited) {
        _startCooldown(error.retryAfter);
      }
    });
  }

  /// Follows the state a sign-in link produces: the provider verifies the
  /// link when it opens the app, outside any call of this form (also when
  /// the app was started by the link, before the form sent anything). The
  /// form's own calls are answered by their results, so states that arrive
  /// while one runs are skipped here.
  void _onAuthState(AuthState state) {
    if (!mounted) return;
    if (state is AuthStateUnauthenticated) _reported = false;
    if (_busy || _answered.remove(state)) return;
    if (state is AuthStateAuthenticated) {
      _authenticated();
    } else if (state is AuthStateError) {
      final e = state.error;
      if (e.code == SdkErrorCode.mfaStepUpRequired) {
        _toMfa(e.errorMessage);
      } else if (_step == _Step.magicLinkSent ||
          (e.errorMessage ?? '').startsWith('magic_link_')) {
        _fail(e, _Flow.magicLink);
      }
    }
  }

  // ── Actions ────────────────────────────────────────────────────────────

  Future<void> _signIn(RakomiAuth auth) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final turnstileToken = await _challengeToken();
    final state = await auth.signIn(
      email: _emailCtrl.text.trim(),
      password: _passwordCtrl.text,
      turnstileToken: turnstileToken,
    );
    if (!mounted) return;
    _renewChallenge(state);
    _handleSignInResult(state, _Flow.password);
  }

  /// Remembers [state] as answered by this form's own call.
  void _answer(AuthState state) {
    if (_answered.length > 8) _answered.remove(_answered.first);
    _answered.add(state);
  }

  void _handleSignInResult(AuthState state, _Flow flow) {
    _answer(state);
    if (state is AuthStateAuthenticated) return _authenticated();
    if (state is AuthStateError) {
      if (state.error.code == SdkErrorCode.mfaStepUpRequired) {
        return _toMfa(state.error.errorMessage);
      }
      return _fail(state.error, flow);
    }
    setState(() => _busy = false);
  }

  /// The trimmed address, or `null` after showing that one is required.
  String? _requireEmail() {
    final email = _emailCtrl.text.trim();
    if (email.isEmpty) {
      setState(() => _error = _t('sign_in.email_required'));
      return null;
    }
    return email;
  }

  Future<void> _requestEmailCode(RakomiAuth auth) async {
    final email = _requireEmail();
    if (email == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    final state = await auth.signInWithEmailOtp(email);
    if (!mounted) return;
    _answer(state);
    if (state is AuthStateError) {
      final e = state.error;
      if (e.code == SdkErrorCode.rateLimited &&
          e.reason == SdkErrorReason.resendCooldown &&
          auth.hasPendingEmailOtp(email)) {
        // This app asked for the code moments ago; it is still valid.
        _emailCodeCtrl.clear();
        setState(() {
          _busy = false;
          _step = _Step.emailCode;
          _sentTo = email;
          _info = _t('sign_in.email_code.already_sent', {'email': email});
          _startCooldown(e.retryAfter);
        });
        return;
      }
      return _fail(e, _Flow.emailCode);
    }
    _emailCodeCtrl.clear();
    setState(() {
      _busy = false;
      _step = _Step.emailCode;
      _sentTo = email;
      _info = _t('sign_in.email_code.sent', {'email': email});
      _startCooldown(null);
    });
  }

  Future<void> _verifyEmailCode(RakomiAuth auth) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final state = await auth.verifyEmailOtp(
      email: _sentTo,
      code: _emailCodeCtrl.text.trim(),
    );
    if (!mounted) return;
    _handleSignInResult(state, _Flow.emailCode);
  }

  Future<void> _requestMagicLink(RakomiAuth auth) async {
    final email = _step == _Step.magicLinkSent ? _sentTo : _requireEmail();
    if (email == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    final state = await auth.signInWithMagicLink(email);
    if (!mounted) return;
    _answer(state);
    if (state is AuthStateError) return _fail(state.error, _Flow.magicLink);
    setState(() {
      _busy = false;
      _step = _Step.magicLinkSent;
      _sentTo = email;
      _info = _t('sign_in.magic_link.sent', {'email': email});
      _startCooldown(null);
    });
  }

  Future<void> _verifyMfa(RakomiAuth auth) async {
    if (_challengeId == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    final result = await auth.verifyMfaImpl(
      _otpCtrl.text.trim(),
      challengeId: _challengeId!,
    );
    if (!mounted) return;
    _answer(result);
    if (result is AuthStateAuthenticated) return _authenticated();
    if (result is AuthStateError) return _fail(result.error, _Flow.mfa);
    setState(() => _busy = false);
  }

  Future<void> _provider(RakomiAuth auth, SocialProvider provider) async {
    final redirectUri = _resolveRedirect();
    if (redirectUri == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    auth.emitAppState(AuthEventType.signInAttempted, AuthEventSeverity.info);
    final state = await performSocialSignIn(
      auth,
      provider,
      redirectUri: redirectUri,
    );
    if (!mounted) return;
    if (state is AuthStateError &&
        state.error.reason == SdkErrorReason.oauthUserCancelled) {
      // The user closed the browser: nothing to report.
      setState(() => _busy = false);
      return;
    }
    _handleSignInResult(state, _Flow.social);
  }

  void _back() {
    _ticker?.cancel();
    setState(() {
      _step = _Step.credentials;
      _resendSecondsLeft = 0;
      _error = null;
      _info = null;
      _challengeId = null;
    });
  }

  RakomiProvider? get _providerWidget =>
      context.findAncestorWidgetOfExactType<RakomiProvider>();

  String? _resolveRedirect() {
    // The provider passes redirectUri through context — keep this widget
    // self-contained by reading from the provider widget directly. No provider
    // above: no registered redirect URI, so no social sign-in (fail closed,
    // never a made-up fallback the server never registered).
    return _providerWidget?.redirectUri;
  }

  // ── Build ──────────────────────────────────────────────────────────────

  @override
  Widget build(BuildContext context) {
    final auth = RakomiProvider.maybeOf(context);
    if (auth == null || !_i18nReady) {
      return const Center(child: SizedBox.shrink());
    }
    final style = widget.style ?? const RakomiSignInFormStyle();
    final Widget body = switch (_step) {
      _Step.credentials => _buildCredentials(style, auth),
      _Step.emailCode => _buildEmailCode(style, auth),
      _Step.magicLinkSent => _buildMagicLinkSent(style, auth),
      _Step.mfa => _buildMfa(style, auth),
    };
    final form = Padding(
      padding: style.padding,
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: style.formWidth ?? 360),
        child: FocusTraversalGroup(child: body),
      ),
    );
    return SafeArea(
      child: Center(child: SingleChildScrollView(child: form)),
    );
  }

  InputDecoration _decoration(RakomiSignInFormStyle style, String label) =>
      (style.fieldDecoration ?? const InputDecoration()).copyWith(
        labelText: label,
      );

  Widget _heading(String text) => Semantics(
    header: true,
    child: Text(
      text,
      style: _isCupertino
          ? const TextStyle(fontSize: 20, fontWeight: FontWeight.w600)
          : Theme.of(context).textTheme.headlineSmall,
    ),
  );

  Widget _primary(String label, VoidCallback? onPressed) => _busy
      ? _spinner()
      : (_isCupertino
            ? CupertinoButton.filled(onPressed: onPressed, child: Text(label))
            : ElevatedButton(onPressed: onPressed, child: Text(label)));

  Widget _secondary(String label, VoidCallback? onPressed) => _isCupertino
      ? CupertinoButton(onPressed: onPressed, child: Text(label))
      : OutlinedButton(onPressed: onPressed, child: Text(label));

  Widget _link(String label, VoidCallback? onPressed) => _isCupertino
      ? CupertinoButton(onPressed: onPressed, child: Text(label))
      : TextButton(onPressed: onPressed, child: Text(label));

  Widget _codeField(
    RakomiSignInFormStyle style,
    TextEditingController controller,
    String label,
    VoidCallback onSubmitted, {
    required int maxLength,
  }) => TextField(
    controller: controller,
    autofocus: true,
    keyboardType: TextInputType.number,
    inputFormatters: <TextInputFormatter>[
      FilteringTextInputFormatter.digitsOnly,
    ],
    maxLength: maxLength,
    autofillHints: const <String>[AutofillHints.oneTimeCode],
    decoration: _decoration(style, label),
    enableInteractiveSelection: false,
    autocorrect: false,
    enableSuggestions: false,
    textInputAction: TextInputAction.done,
    onSubmitted: (_) => onSubmitted(),
  );

  Widget _messages(RakomiSignInFormStyle style) {
    final info = _info;
    final error = _error;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (info != null)
          Padding(
            padding: EdgeInsets.only(top: style.spacing),
            child: Semantics(liveRegion: true, child: Text(info)),
          ),
        if (error != null)
          Padding(
            padding: EdgeInsets.only(top: style.spacing),
            child: Semantics(
              liveRegion: true,
              child: Text(error, style: TextStyle(color: _alertColor())),
            ),
          ),
      ],
    );
  }

  Color _alertColor() {
    if (_isCupertino) {
      final theme = CupertinoTheme.of(context);
      return accessibleAlertColor(
        CupertinoDynamicColor.resolve(CupertinoColors.systemRed, context),
        CupertinoDynamicColor.resolve(theme.scaffoldBackgroundColor, context),
      );
    }
    final scheme = Theme.of(context).colorScheme;
    return accessibleAlertColor(scheme.error, scheme.surface);
  }

  Widget _buildCredentials(RakomiSignInFormStyle style, RakomiAuth auth) {
    final magicLink = _providerWidget?.magicLinkLandingUrl != null;
    // Fail closed: without a configured `clientId`, the browser/PKCE flow
    // can never complete (`RakomiOAuthFlow.signInWithProviderImpl` returns
    // `invalidConfig` before opening a browser) — render no provider
    // buttons at all rather than ones that only lead to that error.
    final social =
        widget.providers.isNotEmpty &&
        auth.clientId != null &&
        auth.clientId!.isNotEmpty;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _heading(_t('sign_in.title')),
        SizedBox(height: style.spacing),
        TextField(
          controller: _emailCtrl,
          keyboardType: TextInputType.emailAddress,
          autofillHints: const <String>[AutofillHints.email],
          decoration: _decoration(style, _t('sign_in.email_label')),
          enableInteractiveSelection: false,
          autocorrect: false,
          enableSuggestions: false,
          textInputAction: TextInputAction.next,
        ),
        SizedBox(height: style.spacing),
        TextField(
          controller: _passwordCtrl,
          obscureText: true,
          autofillHints: const <String>[AutofillHints.password],
          decoration: _decoration(style, _t('sign_in.password_label')),
          enableInteractiveSelection: false,
          autocorrect: false,
          enableSuggestions: false,
          textInputAction: TextInputAction.done,
          onSubmitted: (_) =>
              _busy || _waitingForChallenge ? null : _signIn(auth),
        ),
        if (_challenge != null && turnstileBuilder() != null) ...<Widget>[
          SizedBox(height: style.spacing),
          turnstileBuilder()!(
            siteKey: _challenge!.siteKey,
            action: BotChallengeAction.login,
            attempt: _turnstileAttempt,
            onToken: (token) => setState(() {
              _turnstileToken = token;
              _turnstileUnavailable = false;
            }),
            onUnavailable: () => setState(() => _turnstileUnavailable = true),
          ),
        ],
        SizedBox(height: style.spacing * 1.5),
        _primary(
          _t('sign_in.submit'),
          _waitingForChallenge ? null : () => _signIn(auth),
        ),
        SizedBox(height: style.spacing),
        ExcludeSemantics(
          child: Text(_t('sign_in.or'), textAlign: TextAlign.center),
        ),
        SizedBox(height: style.spacing),
        _secondary(
          _t('sign_in.email_code.request'),
          _busy ? null : () => _requestEmailCode(auth),
        ),
        if (magicLink) ...<Widget>[
          SizedBox(height: style.spacing),
          _secondary(
            _t('sign_in.magic_link.request'),
            _busy ? null : () => _requestMagicLink(auth),
          ),
        ],
        if (social) ...<Widget>[
          SizedBox(height: style.spacing * 2),
          for (final p in widget.providers)
            Padding(
              padding: EdgeInsets.only(bottom: style.spacing),
              child: _secondary(
                _t('sign_in.continue_with', {
                  'provider': _providerNames[p] ?? p.wire,
                }),
                _busy ? null : () => _provider(auth, p),
              ),
            ),
        ],
        _messages(style),
      ],
    );
  }

  Widget _resendButton(String key, VoidCallback onPressed) {
    final left = _resendSecondsLeft;
    return _link(
      left > 0 ? _t('$key.resend_in', {'seconds': left}) : _t('$key.resend'),
      (_busy || left > 0) ? null : onPressed,
    );
  }

  Widget _buildEmailCode(RakomiSignInFormStyle style, RakomiAuth auth) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _heading(_t('sign_in.email_code.title')),
        _messages(style),
        SizedBox(height: style.spacing),
        _codeField(
          style,
          _emailCodeCtrl,
          _t('sign_in.email_code.label'),
          () => _busy ? null : _verifyEmailCode(auth),
          maxLength: 10,
        ),
        SizedBox(height: style.spacing),
        _primary(_t('sign_in.submit'), () => _verifyEmailCode(auth)),
        SizedBox(height: style.spacing),
        _resendButton('sign_in.email_code', () => _requestEmailCode(auth)),
        _link(_t('sign_in.back'), _busy ? null : _back),
      ],
    );
  }

  Widget _buildMagicLinkSent(RakomiSignInFormStyle style, RakomiAuth auth) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _heading(_t('sign_in.magic_link.title')),
        _messages(style),
        SizedBox(height: style.spacing),
        if (_busy) _spinner(),
        _resendButton('sign_in.magic_link', () => _requestMagicLink(auth)),
        _link(_t('sign_in.back'), _busy ? null : _back),
      ],
    );
  }

  Widget _buildMfa(RakomiSignInFormStyle style, RakomiAuth auth) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _heading(_t('mfa.totp.title')),
        SizedBox(height: style.spacing),
        Text(_t('mfa.totp.hint')),
        SizedBox(height: style.spacing),
        _codeField(
          style,
          _otpCtrl,
          _t('mfa.totp.label'),
          () => _busy ? null : _verifyMfa(auth),
          maxLength: 6,
        ),
        SizedBox(height: style.spacing),
        _primary(_t('mfa.totp.submit'), () => _verifyMfa(auth)),
        _messages(style),
        SizedBox(height: style.spacing),
        _link(_t('sign_in.back'), _busy ? null : _back),
      ],
    );
  }

  Widget _spinner() => Center(
    child: _isCupertino
        ? const CupertinoActivityIndicator()
        : const CircularProgressIndicator(),
  );

  String _humaniseError(SdkError e, _Flow flow) {
    switch (e.code) {
      case SdkErrorCode.invalidCredentials:
        switch (e.errorMessage) {
          case 'otp_format':
          case 'totp_format':
            return _t('errors.otp_format');
          case 'otp_invalid':
            return _t('errors.otp_invalid');
          case 'totp_invalid':
            return _t('errors.totp_invalid');
          case 'magic_link_invalid':
            return _t('errors.magic_link_invalid');
        }
        return _t('errors.invalid_credentials');
      case SdkErrorCode.signInFailed:
        if (e.errorMessage == 'magic_link_resent') {
          return _t('errors.magic_link_resent');
        }
        return flow == _Flow.password
            ? _t('errors.invalid_credentials')
            : _t('errors.sign_in_failed');
      case SdkErrorCode.networkError:
        return _t('errors.network');
      case SdkErrorCode.rateLimited:
        final retryAfter = e.retryAfter;
        if (retryAfter != null && retryAfter > Duration.zero) {
          final seconds = (retryAfter.inMilliseconds / 1000).ceil();
          return _t('errors.rate_limited_retry', {'seconds': seconds});
        }
        return _t('errors.rate_limited');
      case SdkErrorCode.magicLinkRefused:
        switch (e.reason) {
          case SdkErrorReason.otherAccount:
            return _t('errors.magic_link_other_account');
          case SdkErrorReason.accountSwitchDeclined:
            return _t('errors.magic_link_account_switch');
          default:
            return _t('errors.magic_link_not_requested');
        }
      case SdkErrorCode.botChallengeFailed:
        return e.reason == SdkErrorReason.challengeUnavailable
            ? _t('errors.bot_challenge_unavailable')
            : _t('errors.bot_challenge_failed');
      case SdkErrorCode.mfaStepUpUnavailable:
        return '${_t('mfa.unavailable.title')}. ${_t('mfa.unavailable.message')}';
      default:
        return _t('errors.unknown');
    }
  }
}

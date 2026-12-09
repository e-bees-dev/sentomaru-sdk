/// #638: optional screens for the gate refusals. The app passes theme and callbacks; nothing here navigates on its own
/// (a dialog or sheet only closes itself).
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'sentomaru_flutter.dart';

Widget _supportBlock(BuildContext context, SentomaruStrings strings, RefusalDiagnosis diagnosis) => Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text('${strings.label('supportCode')}: ${diagnosis.supportCode}', textAlign: TextAlign.center),
        TextButton(
          onPressed: () async {
            await Clipboard.setData(ClipboardData(text: diagnosis.copyText));
            if (context.mounted) {
              ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(content: Text(strings.label('copied'))));
            }
          },
          child: Text(strings.label('copy'), textAlign: TextAlign.center),
        ),
      ],
    );

class _RefusalPage extends StatelessWidget {
  const _RefusalPage({required this.title, required this.children});

  final String title;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) => Scaffold(
        body: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(16),
              child: Semantics(
                liveRegion: true,
                container: true,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(title, style: Theme.of(context).textTheme.headlineSmall, textAlign: TextAlign.center),
                    const SizedBox(height: 12),
                    ...children,
                  ],
                ),
              ),
            ),
          ),
        ),
      );
}

/// Suspended installation: the wait the server gave (if any), a retry no more often than [minRetryInterval].
class SentomaruSuspendedScreen extends StatefulWidget {
  const SentomaruSuspendedScreen({
    super.key,
    required this.diagnosis,
    required this.onRetry,
    this.onSignOut,
    this.suspendedUntil,
    this.strings = const SentomaruStrings(),
    this.minRetryInterval = const Duration(seconds: 30),
  });

  final RefusalDiagnosis diagnosis;
  final Future<void> Function() onRetry;
  final VoidCallback? onSignOut;
  final DateTime? suspendedUntil;
  final SentomaruStrings strings;
  final Duration minRetryInterval;

  @override
  State<SentomaruSuspendedScreen> createState() => _SentomaruSuspendedScreenState();
}

class _SentomaruSuspendedScreenState extends State<SentomaruSuspendedScreen> {
  bool _waiting = false;

  Future<void> _retry() async {
    setState(() => _waiting = true);
    Future<void>.delayed(widget.minRetryInterval, () {
      if (mounted) setState(() => _waiting = false);
    });
    await widget.onRetry();
  }

  @override
  Widget build(BuildContext context) {
    final strings = widget.strings;
    final until = widget.suspendedUntil?.toLocal();
    String two(int n) => n.toString().padLeft(2, '0');
    return _RefusalPage(title: strings.label('suspendedTitle'), children: [
      Text(strings.forType(SentomaruRefusalType.suspended), textAlign: TextAlign.center),
      if (until != null) Text('${strings.label('retryFrom')} ${two(until.hour)}:${two(until.minute)}', textAlign: TextAlign.center),
      const SizedBox(height: 16),
      FilledButton(onPressed: _waiting ? null : _retry, child: Text(strings.label('retry'))),
      if (widget.onSignOut != null) TextButton(onPressed: widget.onSignOut, child: Text(strings.label('signOut'))),
      _supportBlock(context, strings, widget.diagnosis),
    ]);
  }
}

/// The app cannot be unlocked for this refusal.
class SentomaruBlockedScreen extends StatelessWidget {
  const SentomaruBlockedScreen({
    super.key,
    required this.type,
    required this.diagnosis,
    this.onSignOut,
    this.onRetry,
    this.strings = const SentomaruStrings(),
  });

  final SentomaruRefusalType type;
  final RefusalDiagnosis diagnosis;
  final VoidCallback? onSignOut;
  final VoidCallback? onRetry;
  final SentomaruStrings strings;

  @override
  Widget build(BuildContext context) => _RefusalPage(title: strings.label('blockedTitle'), children: [
        Text(strings.forType(type), textAlign: TextAlign.center),
        const SizedBox(height: 16),
        if (onRetry != null) FilledButton(onPressed: onRetry, child: Text(strings.label('retry'))),
        if (onSignOut != null) TextButton(onPressed: onSignOut, child: Text(strings.label('signOut'))),
        _supportBlock(context, strings, diagnosis),
      ]);
}

/// "Validando o aparelho…" while a reattestation or the bind runs.
class SentomaruValidatingIndicator extends StatelessWidget {
  const SentomaruValidatingIndicator({super.key, this.strings = const SentomaruStrings()});

  final SentomaruStrings strings;

  @override
  Widget build(BuildContext context) => Semantics(
        liveRegion: true,
        child: Padding(
          padding: const EdgeInsets.all(8),
          child: Row(children: [
            const SizedBox.square(dimension: 16, child: CircularProgressIndicator(strokeWidth: 2)),
            const SizedBox(width: 8),
            Expanded(child: Text(strings.label('validating'))),
          ]),
        ),
      );
}

/// State strip for [SentomaruRefusalInterceptor.states]; empty while ready.
class SentomaruStatusBanner extends StatelessWidget {
  const SentomaruStatusBanner({super.key, required this.state, this.onRetry, this.strings = const SentomaruStrings()});

  final SentomaruGateState state;
  final VoidCallback? onRetry;
  final SentomaruStrings strings;

  @override
  Widget build(BuildContext context) {
    final type = switch (state) {
      SentomaruGateState.suspended => SentomaruRefusalType.suspended,
      SentomaruGateState.revoked => SentomaruRefusalType.revoked,
      SentomaruGateState.geoBlocked => SentomaruRefusalType.geoBlocked,
      SentomaruGateState.unavailable => SentomaruRefusalType.integrityUnavailable,
      _ => null,
    };
    if (state == SentomaruGateState.ready) return const SizedBox.shrink();
    if (type == null) return SentomaruValidatingIndicator(strings: strings);
    final colors = Theme.of(context).colorScheme;
    return Semantics(
      liveRegion: true,
      child: Material(
        color: colors.errorContainer,
        child: Padding(
          padding: const EdgeInsets.all(8),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, mainAxisSize: MainAxisSize.min, children: [
            Text(strings.forType(type), style: TextStyle(color: colors.onErrorContainer)),
            if (onRetry != null) Align(alignment: Alignment.centerRight, child: TextButton(onPressed: onRetry, child: Text(strings.label('retry')))),
          ]),
        ),
      ),
    );
  }
}

/// Dialog for a refused operation, with the support code and "Copy details".
Future<void> showSentomaruRefusalDialog(
  BuildContext context, {
  required SentomaruRefusal refusal,
  required RefusalDiagnosis diagnosis,
  SentomaruStrings strings = const SentomaruStrings(),
}) =>
    showDialog<void>(
      context: context,
      builder: (dialog) => AlertDialog(
        scrollable: true,
        title: Text(strings.label('refusedTitle')),
        content: Semantics(
          liveRegion: true,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(strings.message(refusal)),
            const SizedBox(height: 12),
            _supportBlock(dialog, strings, diagnosis),
          ]),
        ),
        actions: [TextButton(onPressed: () => Navigator.of(dialog).pop(), child: Text(strings.label('close')))],
      ),
    );

/// Modal before a `step_up` or a transaction signature: shows [summary]; true only when the person tapped confirm.
/// It does not sign: the app runs its biometric signature after a true.
Future<bool> showSentomaruConfirmation(
  BuildContext context, {
  required String summary,
  SentomaruStrings strings = const SentomaruStrings(),
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (dialog) => AlertDialog(
      scrollable: true,
      title: Text(strings.label('confirmTitle')),
      content: Semantics(liveRegion: true, child: Text(summary)),
      actions: [
        TextButton(onPressed: () => Navigator.of(dialog).pop(false), child: Text(strings.label('cancel'))),
        FilledButton(onPressed: () => Navigator.of(dialog).pop(true), child: Text(strings.label('confirmBiometric'))),
      ],
    ),
  );
  return confirmed ?? false;
}

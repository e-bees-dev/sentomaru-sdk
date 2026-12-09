import 'package:flutter/material.dart';

import '../lab/lab_splash.dart';
import 'showcase_backend.dart';
import 'showcase_data.dart';
import 'showcase_reaction.dart';
import 'showcase_roteiros.dart';
import 'showcase_settings.dart';

const _navy = Color(0xFF060A1C);
const _blue = Color(0xFF2A6BFF);

ThemeData _theme() {
  final scheme = ColorScheme.fromSeed(
    seedColor: _blue,
    brightness: Brightness.dark,
  ).copyWith(surface: const Color(0xFF0C1330));
  return ThemeData(
    useMaterial3: true,
    colorScheme: scheme,
    scaffoldBackgroundColor: _navy,
    appBarTheme: const AppBarTheme(backgroundColor: _navy, elevation: 0),
    cardTheme: CardThemeData(
      color: const Color(0xFF0C1330),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
    ),
    inputDecorationTheme: InputDecorationTheme(
      border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
    ),
  );
}

class ShowcaseApp extends StatefulWidget {
  final ShowcaseBackend backend;

  /// Opening screen, the same as the lab's (gradient, halo, logo, caption). Tests turn it off.
  final bool showSplash;
  const ShowcaseApp({super.key, required this.backend, this.showSplash = true});

  @override
  State<ShowcaseApp> createState() => _ShowcaseAppState();
}

class _ShowcaseAppState extends State<ShowcaseApp> {
  final Cart _cart = Cart();
  final ShowcaseSettings _settings = ShowcaseSettings();
  String? _user;
  late bool _splashDone = !widget.showSplash;

  @override
  void initState() {
    super.initState();
    // Build montado por um roteiro (--dart-define=SHOWCASE_ROTEIRO): já abre com os sinais dele.
    if (activeRoteiroId.isNotEmpty) {
      loadRoteiros()
          .then((all) {
            for (final r in all) {
              if (r.id == activeRoteiroId && mounted) _settings.applyRoteiro(r);
            }
          })
          .catchError((_) {});
    }
  }

  @override
  void dispose() {
    widget.backend.dispose();
    super.dispose();
  }

  void _logout() {
    _cart.clear();
    setState(() => _user = null);
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Loja Aurora',
      debugShowCheckedModeBanner: false,
      theme: _theme(),
      home: !_splashDone
          ? LabSplash(
              caption: 'Loja Aurora · Showcase',
              onDone: () => setState(() => _splashDone = true),
            )
          : _user == null
          ? LoginScreen(
              settings: _settings,
              backend: widget.backend,
              onLogin: (email) => setState(() => _user = email),
            )
          : CatalogScreen(
              user: _user!,
              cart: _cart,
              settings: _settings,
              backend: widget.backend,
              onLogout: _logout,
            ),
    );
  }
}

class LoginScreen extends StatefulWidget {
  final ShowcaseSettings settings;
  final ShowcaseBackend? backend;
  final void Function(String email) onLogin;
  const LoginScreen({
    super.key,
    required this.settings,
    required this.onLogin,
    this.backend,
  });

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _email = TextEditingController(text: 'maria@exemplo.com.br');
  final _password = TextEditingController(text: 'demo1234');
  final _form = GlobalKey<FormState>();
  bool _hide = true;

  @override
  void dispose() {
    _email.dispose();
    _password.dispose();
    super.dispose();
  }

  void _submit() {
    if (_form.currentState!.validate()) widget.onLogin(_email.text.trim());
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: Colors.transparent,
        actions: [
          IconButton(
            key: const Key('login_roteiros_button'),
            tooltip: 'Roteiros de teste',
            icon: const Icon(Icons.list_alt_outlined),
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => RoteirosScreen(
                  settings: widget.settings,
                  backend: widget.backend,
                ),
              ),
            ),
          ),
          IconButton(
            key: const Key('login_settings_button'),
            tooltip: 'Configurações',
            icon: const Icon(Icons.settings_outlined),
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => SettingsScreen(
                  settings: widget.settings,
                  backend: widget.backend,
                ),
              ),
            ),
          ),
        ],
      ),
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Form(
                key: _form,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Icon(
                      Icons.storefront_rounded,
                      size: 56,
                      color: _blue,
                    ),
                    const SizedBox(height: 12),
                    Text(
                      'Loja Aurora',
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.headlineMedium,
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Entre para ver as ofertas',
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodyMedium,
                    ),
                    const SizedBox(height: 28),
                    TextFormField(
                      key: const Key('login_email'),
                      controller: _email,
                      keyboardType: TextInputType.emailAddress,
                      decoration: const InputDecoration(
                        labelText: 'E-mail',
                        prefixIcon: Icon(Icons.mail_outline),
                      ),
                      validator: (v) => (v == null || !v.contains('@'))
                          ? 'Informe um e-mail válido'
                          : null,
                    ),
                    const SizedBox(height: 14),
                    TextFormField(
                      key: const Key('login_password'),
                      controller: _password,
                      obscureText: _hide,
                      decoration: InputDecoration(
                        labelText: 'Senha',
                        prefixIcon: const Icon(Icons.lock_outline),
                        suffixIcon: IconButton(
                          icon: Icon(
                            _hide
                                ? Icons.visibility_outlined
                                : Icons.visibility_off_outlined,
                          ),
                          onPressed: () => setState(() => _hide = !_hide),
                        ),
                      ),
                      validator: (v) => (v == null || v.length < 4)
                          ? 'Mínimo de 4 caracteres'
                          : null,
                      onFieldSubmitted: (_) => _submit(),
                    ),
                    const SizedBox(height: 22),
                    FilledButton(
                      key: const Key('login_button'),
                      onPressed: _submit,
                      child: const Padding(
                        padding: EdgeInsets.all(14),
                        child: Text('Entrar'),
                      ),
                    ),
                    const SizedBox(height: 16),
                    Text(
                      'App de demonstração: o login é fictício e fica só neste aparelho.',
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class CatalogScreen extends StatelessWidget {
  final String user;
  final Cart cart;
  final ShowcaseSettings settings;
  final ShowcaseBackend backend;
  final VoidCallback onLogout;
  const CatalogScreen({
    super.key,
    required this.user,
    required this.cart,
    required this.settings,
    required this.backend,
    required this.onLogout,
  });

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: cart,
      builder: (context, _) => Scaffold(
        appBar: AppBar(
          title: const Text('Ofertas'),
          actions: [
            IconButton(
              key: const Key('roteiros_button'),
              tooltip: 'Roteiros de teste',
              icon: const Icon(Icons.list_alt_outlined),
              onPressed: () => Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) =>
                      RoteirosScreen(settings: settings, backend: backend),
                ),
              ),
            ),
            IconButton(
              key: const Key('settings_button'),
              tooltip: 'Configurações',
              icon: const Icon(Icons.settings_outlined),
              onPressed: () => Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) =>
                      SettingsScreen(settings: settings, backend: backend),
                ),
              ),
            ),
            IconButton(
              key: const Key('logout_button'),
              tooltip: 'Sair',
              icon: const Icon(Icons.logout),
              onPressed: onLogout,
            ),
            Padding(
              padding: const EdgeInsets.only(right: 8),
              child: Badge(
                isLabelVisible: cart.itemCount > 0,
                label: Text('${cart.itemCount}', key: const Key('cart_badge')),
                child: IconButton(
                  key: const Key('cart_button'),
                  tooltip: 'Carrinho',
                  icon: const Icon(Icons.shopping_cart_outlined),
                  onPressed: () => Navigator.of(context).push(
                    MaterialPageRoute<void>(
                      builder: (_) => CartScreen(
                        cart: cart,
                        settings: settings,
                        backend: backend,
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
        body: ListView(
          padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
          children: [
            Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: Text(
                'Olá, ${user.split('@').first}',
                style: Theme.of(context).textTheme.titleMedium,
              ),
            ),
            for (final p in catalog) _ProductCard(product: p, cart: cart),
          ],
        ),
      ),
    );
  }
}

class _ProductCard extends StatelessWidget {
  final Product product;
  final Cart cart;
  const _ProductCard({required this.product, required this.cart});

  @override
  Widget build(BuildContext context) {
    final color = Color(product.colorValue);
    final qty = cart.quantityOf(product);
    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Row(
          children: [
            Container(
              width: 64,
              height: 64,
              decoration: BoxDecoration(
                color: color.withValues(alpha: 0.18),
                borderRadius: BorderRadius.circular(14),
              ),
              child: Icon(product.icon, color: color, size: 32),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    product.name,
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                  const SizedBox(height: 2),
                  Text(
                    product.tagline,
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                  const SizedBox(height: 6),
                  Text(
                    formatMoney(product.priceCents),
                    style: Theme.of(
                      context,
                    ).textTheme.titleSmall?.copyWith(color: _blue),
                  ),
                ],
              ),
            ),
            FilledButton.tonal(
              key: Key('add_${product.id}'),
              onPressed: () => cart.add(product),
              child: Text(qty == 0 ? 'Adicionar' : 'No carrinho ($qty)'),
            ),
          ],
        ),
      ),
    );
  }
}

class CartScreen extends StatelessWidget {
  final Cart cart;
  final ShowcaseSettings settings;
  final ShowcaseBackend backend;
  const CartScreen({
    super.key,
    required this.cart,
    required this.settings,
    required this.backend,
  });

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: cart,
      builder: (context, _) => Scaffold(
        appBar: AppBar(title: const Text('Carrinho')),
        body: cart.isEmpty
            ? const Center(
                child: Text('Seu carrinho está vazio', key: Key('cart_empty')),
              )
            : ListView(
                padding: const EdgeInsets.all(16),
                children: [
                  for (final e in cart.lines)
                    Card(
                      margin: const EdgeInsets.only(bottom: 10),
                      child: ListTile(
                        title: Text(e.key.name),
                        subtitle: Text(
                          '${formatMoney(e.key.priceCents)} × ${e.value}',
                        ),
                        trailing: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            IconButton(
                              key: Key('dec_${e.key.id}'),
                              icon: const Icon(Icons.remove_circle_outline),
                              onPressed: () => cart.remove(e.key),
                            ),
                            Text('${e.value}'),
                            IconButton(
                              key: Key('inc_${e.key.id}'),
                              icon: const Icon(Icons.add_circle_outline),
                              onPressed: () => cart.add(e.key),
                            ),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
        bottomNavigationBar: cart.isEmpty
            ? null
            : SafeArea(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Row(
                    children: [
                      Expanded(
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Total',
                              style: Theme.of(context).textTheme.bodySmall,
                            ),
                            Text(
                              formatMoney(cart.totalCents),
                              key: const Key('cart_total'),
                              style: Theme.of(context).textTheme.titleLarge,
                            ),
                          ],
                        ),
                      ),
                      FilledButton(
                        key: const Key('checkout_button'),
                        onPressed: () => Navigator.of(context).push(
                          MaterialPageRoute<void>(
                            builder: (_) => CheckoutScreen(
                              cart: cart,
                              settings: settings,
                              backend: backend,
                            ),
                          ),
                        ),
                        child: const Padding(
                          padding: EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 12,
                          ),
                          child: Text('Fechar compra'),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
      ),
    );
  }
}

class CheckoutScreen extends StatefulWidget {
  final Cart cart;
  final ShowcaseSettings settings;
  final ShowcaseBackend backend;
  const CheckoutScreen({
    super.key,
    required this.cart,
    required this.settings,
    required this.backend,
  });

  @override
  State<CheckoutScreen> createState() => _CheckoutScreenState();
}

enum _Payment { pix, card }

class _CheckoutScreenState extends State<CheckoutScreen> {
  _Payment _payment = _Payment.pix;
  bool _busy = false;
  CheckoutOutcome? _outcome;
  String? _error;
  final String _orderId =
      'ped-${DateTime.now().millisecondsSinceEpoch.toRadixString(36)}';

  String? _progress;

  /// A high-value purchase the server challenged because it went without the biometric signature: the app explains and offers to confirm.
  Future<bool> _askPresence(int totalCents) async =>
      await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          key: const Key('presence_dialog'),
          icon: const Icon(Icons.fingerprint),
          title: const Text('Confirme que é você'),
          content: Text(
            'Compras de ${formatMoney(highValueCents)} ou mais precisam da sua biometria. '
            'Total desta compra: ${formatMoney(totalCents)}.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(false),
              child: const Text('Agora não'),
            ),
            FilledButton(
              key: const Key('presence_confirm'),
              onPressed: () => Navigator.of(context).pop(true),
              child: const Text('Confirmar com biometria'),
            ),
          ],
        ),
      ) ??
      false;

  Future<void> _pay({PresenceMode? presence}) async {
    presence ??= widget.settings.serverDecidesPresence
        ? PresenceMode.onDemand
        : PresenceMode.auto;
    setState(() {
      _busy = true;
      _error = null;
      _progress = null;
    });
    try {
      final outcome = await widget.backend.placeOrder(
        orderId: _orderId,
        totalCents: widget.cart.totalCents,
        signals: widget.settings.enabled,
        place: widget.settings.place,
        biometric: widget.settings.biometric,
        storeCase: widget.settings.storeCase,
        loginAgeSeconds: widget.settings.loginAge,
        presence: presence,
        onProgress: (message) {
          if (mounted) setState(() => _progress = message);
        },
      );
      if (!mounted) return;
      if (outcome.verdict == CheckoutVerdict.approved) widget.cart.clear();
      setState(() {
        _outcome = outcome;
        _progress = null;
      });
      final stepUp = outcome.verdict == CheckoutVerdict.challenge &&
          outcome.highValue &&
          !outcome.presenceSigned &&
          widget.settings.storeCase != StoreCase.highValueNoBio;
      if (stepUp) {
        setState(() => _busy = false);
        if (await _askPresence(widget.cart.totalCents) && mounted) {
          return _pay(presence: PresenceMode.force);
        }
      }
    } catch (e) {
      // Diagnóstico de laboratório (logcat): tipo e códigos fechados, nunca um valor da requisição.
      debugPrint('lab-checkout-error ${_closedError(e)}');
      if (!mounted) return;
      setState(
        () => _error =
            'Não foi possível concluir agora. Verifique a conexão e tente de novo.',
      );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final outcome = _outcome;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Pagamento'),
        automaticallyImplyLeading: outcome?.verdict != CheckoutVerdict.approved,
      ),
      body: outcome != null && outcome.verdict != CheckoutVerdict.challenge
          ? _ResultView(
              outcome: outcome,
              onDone: () => Navigator.of(context).popUntil((r) => r.isFirst),
              onRetry:
                  outcome.verdict == CheckoutVerdict.failed &&
                      classifyResponse(outcome.httpStatus, outcome.code).canRetry
                  ? () {
                      setState(() => _outcome = null);
                      _pay(
                        presence:
                            outcome.highValue && outcome.code.contains('cancelled')
                            ? PresenceMode.force
                            : null,
                      );
                    }
                  : null,
            )
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                if (outcome != null) ...[
                  _ChallengeBanner(outcome: outcome),
                  _SentomaruPanel(outcome: outcome),
                  const SizedBox(height: 16),
                ],
                Text('Resumo', style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 8),
                for (final e in widget.cart.lines)
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: Text('${e.value}× ${e.key.name}'),
                    trailing: Text(formatMoney(e.key.priceCents * e.value)),
                  ),
                const Divider(),
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Total'),
                  trailing: Text(
                    formatMoney(widget.cart.totalCents),
                    key: const Key('checkout_total'),
                    style: Theme.of(context).textTheme.titleLarge,
                  ),
                ),
                const SizedBox(height: 12),
                Text(
                  'Forma de pagamento',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                RadioGroup<_Payment>(
                  groupValue: _payment,
                  onChanged: (v) => setState(() => _payment = v ?? _payment),
                  child: const Column(
                    children: [
                      RadioListTile<_Payment>(
                        key: Key('pay_pix'),
                        value: _Payment.pix,
                        title: Text('Pix'),
                        subtitle: Text('Aprovação imediata'),
                      ),
                      RadioListTile<_Payment>(
                        key: Key('pay_card'),
                        value: _Payment.card,
                        title: Text('Cartão de crédito'),
                        subtitle: Text('Final 4242 (fictício)'),
                      ),
                    ],
                  ),
                ),
                if (_error != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Text(
                      _error!,
                      key: const Key('checkout_error'),
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.error,
                      ),
                    ),
                  ),
                if (_busy && _progress != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Text(
                      _progress!,
                      key: const Key('checkout_progress'),
                      textAlign: TextAlign.center,
                    ),
                  ),
                const SizedBox(height: 16),
                FilledButton(
                  key: const Key('pay_button'),
                  onPressed: _busy
                      ? null
                      // After any challenge the retry is the confirmation: the app asks the person (biometrics) and sends it signed.
                      : () => _pay(
                          presence: outcome?.verdict == CheckoutVerdict.challenge
                              ? PresenceMode.force
                              : null,
                        ),
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: _busy
                        ? const SizedBox(
                            width: 20,
                            height: 20,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : Text(
                            outcome == null
                                ? 'Confirmar compra'
                                : 'Tentar novamente',
                          ),
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  'Nenhum pagamento real é feito. A compra é validada pelo Sentomaru antes de concluir.',
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ],
            ),
    );
  }
}

class _ChallengeBanner extends StatelessWidget {
  final CheckoutOutcome outcome;
  const _ChallengeBanner({required this.outcome});

  @override
  Widget build(BuildContext context) {
    return Card(
      key: const Key('challenge_banner'),
      color: const Color(0xFF3A2A06),
      margin: const EdgeInsets.only(bottom: 16),
      child: const Padding(
        padding: EdgeInsets.all(14),
        child: Row(
          children: [
            Icon(Icons.shield_outlined, color: Color(0xFFFFB300)),
            SizedBox(width: 12),
            Expanded(
              child: Text(
                'Precisamos confirmar que é você. A compra não foi concluída; confirme sua identidade e tente de novo.',
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ResultView extends StatelessWidget {
  final CheckoutOutcome outcome;
  final VoidCallback onDone;
  final VoidCallback? onRetry;
  const _ResultView({required this.outcome, required this.onDone, this.onRetry});

  @override
  Widget build(BuildContext context) {
    final ok = outcome.verdict == CheckoutVerdict.approved;
    return SafeArea(
      child: LayoutBuilder(
        builder: (context, box) => SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: BoxConstraints(minHeight: box.maxHeight - 48),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Icon(
                  ok ? Icons.check_circle_rounded : Icons.error_outline_rounded,
                  size: 84,
                  color: ok ? const Color(0xFF43A047) : const Color(0xFFE53935),
                ),
                const SizedBox(height: 16),
                Text(
                  ok ? 'Compra confirmada!' : 'Não foi possível concluir',
                  key: const Key('result_title'),
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.headlineSmall,
                ),
                const SizedBox(height: 8),
                if (ok)
                  Text(
                    'Pedido ${outcome.orderNumber}',
                    key: const Key('order_number'),
                    textAlign: TextAlign.center,
                  ),
                const SizedBox(height: 24),
                _SentomaruPanel(outcome: outcome),
                const SizedBox(height: 24),
                if (onRetry != null) ...[
                  FilledButton.tonal(
                    key: const Key('retry_button'),
                    onPressed: onRetry,
                    child: const Padding(
                      padding: EdgeInsets.all(14),
                      child: Text('Tentar de novo'),
                    ),
                  ),
                  const SizedBox(height: 12),
                ],
                FilledButton(
                  key: const Key('done_button'),
                  onPressed: onDone,
                  child: const Padding(
                    padding: EdgeInsets.all(14),
                    child: Text('Voltar à loja'),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class SettingsScreen extends StatelessWidget {
  final ShowcaseSettings settings;
  final ShowcaseBackend? backend;
  const SettingsScreen({super.key, required this.settings, this.backend});

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: settings,
      builder: (context, _) => Scaffold(
        appBar: AppBar(title: const Text('Configurações')),
        body: ListView(
          padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
          children: [
            Text(
              'Sinais de modificação',
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 4),
            Text(
              'Escolha quais sinais o app coleta e envia ao Sentomaru ao fechar a compra. Desligado: o sinal não é enviado.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 8),
            Row(
              children: [
                Expanded(
                  child: Text(
                    '${settings.onCount} de ${allTamperSignals.length} ligados',
                    key: const Key('signals_on_count'),
                  ),
                ),
                TextButton(
                  key: const Key('signals_all_on'),
                  onPressed: () => settings.setAll(true),
                  child: const Text('Ligar todos'),
                ),
                TextButton(
                  key: const Key('signals_all_off'),
                  onPressed: () => settings.setAll(false),
                  child: const Text('Desligar todos'),
                ),
              ],
            ),
            const _GroupTitle('Ambiente e depuração'),
            for (final s in raspSignals)
              _SignalTile(signal: s, settings: settings),
            const _GroupTitle('Integridade do app'),
            for (final s in appIntegritySignals)
              _SignalTile(signal: s, settings: settings),
            const _GroupTitle('Idade do login'),
            RadioGroup<int?>(
              groupValue: settings.loginAge,
              onChanged: settings.setLoginAge,
              child: const Column(
                children: [
                  RadioListTile<int?>(
                    key: Key('login_recente'),
                    value: 30,
                    title: Text('Login recente (30 s)'),
                  ),
                  RadioListTile<int?>(
                    key: Key('login_antigo'),
                    value: 1800,
                    title: Text('Login antigo (30 min)'),
                  ),
                ],
              ),
            ),
            const _GroupTitle('Política do servidor (lab)'),
            _PolicySection(backend: backend),
            const _GroupTitle('Biometria na compra'),
            _BiometricSection(settings: settings, backend: backend),
            const _GroupTitle('Lugar declarado (simulado)'),
            Text(
              'O app declara este lugar ao Sentomaru no cabeçalho x-sentomaru-location. É uma declaração do lab: o servidor não prova o lugar e não detecta localização simulada.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            RadioGroup<String>(
              groupValue: settings.place.id,
              onChanged: (v) => settings.setPlace(v ?? 'nenhum'),
              child: Column(
                children: [
                  for (final p in declaredPlaces)
                    RadioListTile<String>(
                      key: Key('place_${p.id}'),
                      value: p.id,
                      title: Text(p.label),
                    ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            Text(
              'Sinais locais: o aparelho os informa e podem ser contornados. O servidor decide; nenhum deles é um veredito.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
        ),
      ),
    );
  }
}

class _GroupTitle extends StatelessWidget {
  final String text;
  const _GroupTitle(this.text);

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(top: 16, bottom: 4),
    child: Text(
      text,
      style: Theme.of(context).textTheme.titleSmall?.copyWith(color: _blue),
    ),
  );
}

class _SignalTile extends StatelessWidget {
  final TamperSignal signal;
  final ShowcaseSettings settings;
  const _SignalTile({required this.signal, required this.settings});

  @override
  Widget build(BuildContext context) {
    return SwitchListTile(
      key: Key('signal_${signal.id}'),
      contentPadding: EdgeInsets.zero,
      title: Text(signal.title),
      subtitle: Text(signal.detail),
      value: settings.isOn(signal.id),
      onChanged: (v) => settings.set(signal.id, v),
    );
  }
}

class _SentomaruPanel extends StatelessWidget {
  final CheckoutOutcome outcome;
  const _SentomaruPanel({required this.outcome});

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ReactionCard(status: outcome.httpStatus, code: outcome.code),
        _panelCard(context),
      ],
    );
  }

  Widget _panelCard(BuildContext context) {
    return Card(
      key: const Key('sentomaru_panel'),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(
                  Icons.verified_user_outlined,
                  size: 18,
                  color: _blue,
                ),
                const SizedBox(width: 8),
                Text(
                  'Sentomaru',
                  style: Theme.of(context).textTheme.titleSmall,
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              'Organização: ${outcome.scope?.organization ?? '-'}',
              key: const Key('scope_organization'),
            ),
            Text(
              'App: ${outcome.scope?.app ?? '-'}',
              key: const Key('scope_app'),
            ),
            Text(
              'Ambiente: ${outcome.scope?.environment ?? '-'}',
              key: const Key('scope_environment'),
            ),
            const SizedBox(height: 8),
            Text('Hardware: ${outcome.hardware ?? '-'}'),
            Text('Atestação: ${outcome.attestation ?? '-'}'),
            Text(
              'Lugar declarado: ${outcome.place}',
              key: const Key('declared_place'),
            ),
            Text(
              'Resposta do servidor: ${outcome.httpStatus ?? '-'} ${outcome.code}',
            ),
            for (final note in outcome.notes) Text(note),
            const SizedBox(height: 8),
            Text(
              'Sinais enviados: ${outcome.sentSignals.length}',
              key: const Key('sent_signals_count'),
            ),
            for (final e in outcome.sentSignals.entries)
              Text(
                '• ${e.key}: ${e.value}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
          ],
        ),
      ),
    );
  }
}

/// Chave de transação: cadastrar (BiometricPrompt) e assinar a compra com ela. Só em aparelho com biometria ou bloqueio de tela.
const _serverPolicies = <(String, String)>[
  ('padrao-2.2.0+completo', 'Completa: padrão + geo (São Paulo 50 km) + hardware'),
  ('padrao-2.2.0', 'Padrão 2.2.0'),
  ('padrao-2.2.0+geo-observe', 'Geo só observa'),
  ('padrao-2.2.0+geo-enforce', 'Geo desafia fora de São Paulo'),
  ('padrao-2.2.0+geo-stepup', 'Geo pede login recente (step-up)'),
  ('padrao-2.2.0+presenca-enforce', 'Compra exige biometria'),
  ('padrao-2.2.0+sensivel', 'Compra sensível exige hardware'),
  ('padrao-2.2.0+reatestacao', 'Compra exige reatestação'),
];

/// Lab only: which published policy the lab server runs. The lab runner applies the choice within a few seconds.
class _PolicySection extends StatefulWidget {
  final ShowcaseBackend? backend;
  const _PolicySection({this.backend});

  @override
  State<_PolicySection> createState() => _PolicySectionState();
}

class _PolicySectionState extends State<_PolicySection> {
  String? _result;
  bool _busy = false;

  Future<void> _pick(String name, String label) async {
    final backend = widget.backend;
    if (backend == null) return;
    setState(() {
      _busy = true;
      _result = null;
    });
    try {
      final code = await backend.setServerPolicy(name);
      if (mounted) {
        setState(
          () => _result = code == 'ok'
              ? 'Pedido enviado: $label. O servidor aplica em poucos segundos.'
              : 'Falhou: $code',
        );
      }
    } catch (_) {
      if (mounted) setState(() => _result = 'Falhou: sem resposta');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          'Escolhe a política publicada que o servidor do lab usa nas próximas compras. Só funciona no servidor de teste local.',
          style: Theme.of(context).textTheme.bodySmall,
        ),
        for (final (name, label) in _serverPolicies)
          ListTile(
            key: Key('policy_$name'),
            contentPadding: EdgeInsets.zero,
            title: Text(label),
            trailing: const Icon(Icons.chevron_right),
            enabled: !_busy && widget.backend != null,
            onTap: () => _pick(name, label),
          ),
        if (_result != null) Text(_result!, key: const Key('policy_result')),
      ],
    );
  }
}

class _BiometricSection extends StatefulWidget {
  final ShowcaseSettings settings;
  final ShowcaseBackend? backend;
  const _BiometricSection({required this.settings, this.backend});

  @override
  State<_BiometricSection> createState() => _BiometricSectionState();
}

class _BiometricSectionState extends State<_BiometricSection> {
  String? _result;
  bool _busy = false;

  Future<void> _run(
    Future<BiometricOutcome> Function(ShowcaseBackend) step,
  ) async {
    final backend = widget.backend;
    if (backend == null) return;
    setState(() {
      _busy = true;
      _result = null;
    });
    try {
      final r = await step(backend);
      if (mounted) {
        setState(
          () => _result =
              '${r.ok ? 'OK' : 'Falhou'}: ${r.code}${r.detail.isEmpty || r.detail == '-' ? '' : ' (${r.detail})'}',
        );
      }
    } catch (_) {
      if (mounted) setState(() => _result = 'Falhou: sem resposta');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          'A chave fica no aparelho e cada compra pede sua biometria (ou o bloqueio de tela). O servidor confere a assinatura; a regra de presença da política decide o que fazer sem ela.',
          style: Theme.of(context).textTheme.bodySmall,
        ),
        SwitchListTile(
          key: const Key('server_decides_presence_switch'),
          contentPadding: EdgeInsets.zero,
          title: const Text('Biometria só quando o servidor pedir'),
          subtitle: const Text(
            'Compra de alto valor: desligado, o app sempre pede a biometria; ligado, só depois de um desafio do servidor.',
          ),
          value: widget.settings.serverDecidesPresence,
          onChanged: widget.settings.setServerDecidesPresence,
        ),
        SwitchListTile(
          key: const Key('biometric_switch'),
          contentPadding: EdgeInsets.zero,
          title: const Text('Assinar a compra com biometria'),
          value: widget.settings.biometric,
          onChanged: widget.settings.setBiometric,
        ),
        Wrap(
          spacing: 8,
          children: [
            OutlinedButton(
              key: const Key('biometric_enroll'),
              onPressed: _busy || widget.backend == null
                  ? null
                  : () => _run((b) => b.enrollBiometric()),
              child: const Text('Cadastrar chave biométrica'),
            ),
            OutlinedButton(
              key: const Key('biometric_status'),
              onPressed: _busy || widget.backend == null
                  ? null
                  : () => _run((b) => b.biometricStatus()),
              child: const Text('Ver cadastro no servidor'),
            ),
          ],
        ),
        if (_result != null)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Text(_result!, key: const Key('biometric_result')),
          ),
      ],
    );
  }
}

String _closedError(Object error) {
  final dynamic e = error;
  var out = '${error.runtimeType}';
  try { out += ' ${e.code}'; } catch (_) {}
  try { out += ' ${e.nativeCode}'; } catch (_) {}
  try { out += ' ${e.type} ${e.error?.runtimeType} ${e.error?.code} ${e.error?.nativeCode}'; } catch (_) {}
  return out;
}

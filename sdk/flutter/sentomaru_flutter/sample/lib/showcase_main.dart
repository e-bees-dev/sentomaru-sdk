// Showcase app (fake store: login, product list, cart, checkout) running on the real Sentomaru SDK.
// NOT the app's `main` (that is lib/main.dart): build with `-t lib/showcase_main.dart`.
import 'package:flutter/material.dart';

import 'showcase/showcase_app.dart';
import 'showcase/showcase_backend.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(ShowcaseApp(backend: SentomaruShowcaseBackend()));
}

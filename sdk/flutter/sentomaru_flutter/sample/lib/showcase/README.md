# Showcase app (Loja Aurora)

Fake store on the real Sentomaru SDK: login (fictitious, local only) → product list → cart → checkout. Checkout enrolls
the installation (hardware attestation) and calls the protected route `POST /pedidos/{id}/concluir`; the screen shows the
server verdict (approved, or challenge with a retry) and a Sentomaru panel (hardware, attestation, HTTP status/code).
No real payment is made.

Not the app's `main`; build with `-t lib/showcase_main.dart`:

```bash
flutter run -t lib/showcase_main.dart --dart-define=SHOWCASE_TRUST_LAB_CERT=true
```

Defaults target the local lab host (`https://127.0.0.1:8443`, scope `ebees/rasp-lab/hml`, `adb reverse tcp:8443 tcp:8443`).
Override with `--dart-define`: `SHOWCASE_BASE`, `SHOWCASE_ORG`, `SHOWCASE_APP`, `SHOWCASE_ENV`, `SHOWCASE_LAB_AUTH_AGE`
(seconds; empty omits the lab header), `SHOWCASE_TRUST_LAB_CERT` (debug lab only: trusts the certificate of the configured
host; for a trusted certificate leave it off). Tests: `flutter test test/showcase_test.dart` (fake backend, no server).

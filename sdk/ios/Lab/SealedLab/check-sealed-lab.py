#!/usr/bin/env python3
# #753: conferência do laboratório de selados, comum ao simulador (run-sealed-lab.sh) e ao aparelho (run-sealed-lab-device.sh).
# uso: check-sealed-lab.py <app-output.json> <seal-report.json> <original catalogo.json> <resultado.json> <onde rodou>
import hashlib, json, sys
app = json.load(open(sys.argv[1])); seal = json.load(open(sys.argv[2]))
expected = hashlib.sha256(open(sys.argv[3], "rb").read()).hexdigest()
checks = {
    "binding é o do Info.plist": app["binding"] == ["br.com.ebees.sentomaru.sealedlab", "7"] and seal["versionCode"] == 7,
    "arquivo selado lido igual ao original": app["catalogoSha256"] == expected,
    "string do arquivo de strings": app["saudacao"] == "Ola do laboratorio selado",
    "chave ausente é null": app["ausente"] is None,
    "arquivo não selado é not-sealed": app["arquivoAusente"] == "error:not-sealed",
    "outra versão do vínculo é integrity": app["outraVersao"] == "error:integrity",
    "nenhuma cópia em claro no bundle": app["plainInBundle"] is False,
    "sinal de integridade do pacote coletado": app["bundleIntegrity"]["state"] in ("DETECTED", "NOT_DETECTED", "UNKNOWN", "UNSUPPORTED"),
}
result = {"runtime": sys.argv[5], "seal": {k: seal[k] for k in ("binding", "bundleId", "versionCode", "files")},
          "app": app, "checks": checks, "ok": all(checks.values())}
json.dump(result, open(sys.argv[4], "w"), indent=2, ensure_ascii=False, sort_keys=True)
for name, ok in checks.items(): print(("ok   " if ok else "FAIL ") + name)
sys.exit(0 if result["ok"] else 1)

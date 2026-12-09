# ClaimSMP Media Hub Signer

Dieser öffentliche Signierer prüft einen explizit ausgewählten Kandidaten
aus dem privaten Media-Hub-Repository und gibt ausschließlich vier
OpenSSH-Signaturen zurück. Ausgaben enthalten Statusklassen ohne private
GitHub-Antworten, Pfade, Changelog, URLs oder Paketdetails.

## Betrieb

`Sign private Media Hub candidate` wird von MYNTAX107 auf `main` gestartet.
Eingaben sind die numerische Actions-Run-ID und der vollständige
`sha256:…`-Digest des privaten Kandidatenartefakts, beide aus dessen privater
Workflow-Zusammenfassung. Diese Kennungen sind im öffentlichen Lauf als
Dispatch-Metadaten zu behandeln. Keine Zugangsdaten, Versionsbeschreibungen
oder privaten Links eingeben. Die Environment-Freigabe erfolgt anschließend
durch MYNTAX107 am selben Lauf. Der Signierer kann weder Tags noch Releases
im privaten Repository anlegen.

Die Automations-Secrets erwarten jeweils den vollständigen mehrzeiligen
OpenSSH-Privatschlüssel ohne Passphrase. Die verschlüsselten Offline-Schlüssel
bleiben beim manuellen Verfahren. Der Signierer gibt bei einem unlesbaren oder
vertauschten Secret ausschließlich einen festen Fehlertext aus.

Beim ersten Einrichten im Environment `release-signing` folgende Werte setzen.

| Art | Name | Inhalt |
| --- | --- | --- |
| Secret | `SOURCE_READ_TOKEN` | Fine-grained PAT nur für das private Quellrepository. Actions Read, Contents Read und Metadata Read. |
| Secret | `TRANSFER_SIGNING_KEY` | Separater privater OpenSSH-Ed25519-Transfer-Schlüssel |
| Secret | `RELEASE_SIGNING_KEY` | Privater OpenSSH-Ed25519-Release-Schlüssel |
| Variable | `SOURCE_WORKFLOW_SHA256` | Fingerabdruck der sieben geprüften privaten Workflow-Dateien |
| Variable | `RELEASE_CHANNELS` | Kommagetrennte Freigabeliste ohne Leerzeichen, zum Beispiel `alpha` |

Den Workflow-Fingerabdruck aus dem geprüften Quellstand berechnen. Er bindet
die YAML-Dateien, die CI-Jobs starten. Bei absichtlichen Workflow-Änderungen
nach Review neu setzen. Der Fingerabdruck ersetzt keine Prüfung des
Quellcommits oder der daraus ausgeführten Tests.

```bash
PYTHONPATH=/pfad/zum/oeffentlichen-signer python3 -c \
  'from pathlib import Path; from sign_candidate import workflow_hash; print(workflow_hash(lambda p: Path(p).read_bytes()))'
```

Der Befehl läuft einmalig im geprüften privaten Checkout. Anschließende
reguläre Signiervorgänge laufen über GitHub Actions. Den vorgemerkten
90-Tage-PAT vor Ablauf ersetzen, den alten widerrufen und ausschließlich
synthetisch abnehmen. Der private Publisher liest das Signaturartefakt
über ein separates Credential mit Actions Read auf diesem öffentlichen
Repository. Dieses Credential besitzt keinen Schreibzugriff.

## Prüfgrenzen

Auf `main` sind PR-Pflicht, kein Ruleset-Bypass, kein Admin-Bypass für
das Environment, MYNTAX107 als Reviewer und eine auf `main` beschränkte
Deployment-Regel erforderlich. Der Workflow ist ausschließlich manuell
aufrufbar und weist fremde Actor-IDs, Re-Runs, Tags und fremde Branches
ab. Diese Regeln schützen gegen ein auf das private Quellrepository
beschränktes Credential. MYNTAX107 kontrolliert beide Repositories.
Ein kompromittiertes Betreiberkonto oder ein kompromittierter
GitHub-Runner liegt jenseits dieser Grenze. GitHub-hosted Runner
verarbeiten private Daten im öffentlichen Workflow-Kontext.

Keine private Datei als Actions-Artefakt, Cache oder Job-Summary
ausgeben. Die Baseline-Provisionierung verwendet weiterhin die gesonderte manuelle Offline-Signatur. Die vier öffentlichen Signaturen enthalten die Signaturen
und die zugehörigen öffentlichen Schlüssel, keine signierten Nutzdaten.
Sie werden nach zwei Tagen zur automatischen Löschung vorgesehen.
Die private Veröffentlichung führt danach die bestehende vollständige
Paket-, Kandidaten- und Signaturprüfung am gleichen Commit aus.

## Entwicklung

```bash
python3 -m unittest -v
```

Für öffentliche Tests ausschließlich synthetische Fixtures. Die
Action-Allowlist benötigt `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683`
und `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02`.

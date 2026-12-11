# Handover: Verifier gegen Test-Apps verbessern

Stand: 2026-12-11, Ende von Session 3. Branch `claude/keen-bell-jsqnl7`, neu auf `main` gestartet. Die Arbeit
aus Session 1 und 2 ist über [appsec-foundry/appsec-verifier#7](https://github.com/appsec-foundry/appsec-verifier/pull/7)
in `main`. Für die Commits aus Session 3 gibt es noch keinen PR.

## Ziel des Nutzers

Der Verifier läuft gegen absichtlich verwundbare Test-Apps. Danach wird ausgewertet, welche echten Lücken er
**nicht** bestätigt, und der Verifier wird Runde für Runde verbessert. Claude arbeitet dabei selbstständig: Code
ändern, pushen, Läufe auf GitHub starten, Ergebnisse auswerten.

Eine Runde läuft so:

1. Live-Lauf.
2. `gaps.md` lesen und jedes nicht bestätigte Finding einordnen:
   - (a) Einstellung fehlt.
   - (b) Schwäche im Verifier: Code ändern.
   - (c) Das Assessment irrt.
   - (d) Der Sicherheitsfilter des Modells hat abgelehnt: nicht im Code lösbar.
3. Fix machen.
4. Gezielt nachtesten.
5. Die Köder-PoC (`idor-orders`, Variante `fixed` und T-003) läuft als Gegenprobe gegen Fehlalarme mit.

## Erste Schritte der neuen Session

1. **Kleinen Live-Lauf prüfen:** run `48727759954` (Commit `6f924e2`). Er sollte zeigen, dass jetzt alle 3
   Findings von `idor-orders` drankommen (T-002 fehlte vorher) und dass im Done-Block die Zeile `Refusals`
   erscheint.

   ```
   gh api repos/appsec-foundry/appsec-verifier/actions/runs/48727759954/jobs --jq '.jobs[]|[.id,.name,.conclusion]|@tsv'
   gh api repos/appsec-foundry/appsec-verifier/actions/jobs/JOB_ID/logs
   ```

2. **Juice-Shop-Lauf mit `intrusive` starten.** Der Nutzer hat ihn freigegeben. Er läuft über das Abo des
   Nutzers, bis 90 Minuten, Kostendeckel 25 USD zu API-Preisen. Nur die Variante `intrusive`, nicht `safe`:

   ```
   gh api -X POST repos/appsec-foundry/appsec-verifier/actions/workflows/e2e.yml/dispatches \
     -f ref=claude/keen-bell-jsqnl7 -F 'inputs[poc]=juice-shop' -F 'inputs[variant]=intrusive' -F 'inputs[live]=true'
   ```

   Ob `workflow_dispatch` per API erlaubt ist, wurde nie getestet. Wenn nicht, den Nutzer bitten:
   **Actions → End-to-end PoCs → Run workflow**, Branch `claude/keen-bell-jsqnl7`, poc `juice-shop`, variant
   `intrusive`, live anhaken.
3. **Auswerten:** Der Abschnitt „Not confirmed“ im Job-Log und in der Job-Summary ist `gaps.md`. Artefakte kann
   diese Umgebung nicht herunterladen (`productionresultssa2.blob.core.windows.net` ist gesperrt). Die Logs
   reichen meist. Vergleichswerte vom 2026-12-10 (andere Session, safe mode, ohne Source/Browser/Marker): 9
   bestätigt, 17 inconclusive, 108 not attempted bei 134 Varianten,
   `docs/internal/analysis/inconclusive-findings-2026-12-10.md`.

**Achtung:** Der Workflow hat `cancel-in-progress`. Ein Push auf den Branch bricht einen laufenden Lauf ab. Also
nicht pushen, solange ein Live-Lauf läuft.

## Was gebaut ist

- **`e2e/run_poc.sh POC VARIANT [OUT]`:** startet die Test-App (Container mit `--network host`, eigenes Image
  oder `POC_IMAGE`), prüft sie mit `check.py` und lässt den Verifier laufen. Danach kommen `evaluate.py`
  (`expected.yaml`) und `gaps.py`. Die Einstellungen pro PoC stehen in `poc.sh`, Liste im Kopf von
  `run_poc.sh`: Image, Assessment, Optionen pro Variante, Marker-Datei, Source-Checkout, Kostendeckel,
  `POC_LIVE_ON_REQUEST`.
- **`e2e/evaluate.py`:** `must_be`/`must_not_be` lassen den Lauf scheitern, `hoped_for` warnt nur. Ein Finding,
  das im Bericht fehlt, lässt den Lauf jetzt scheitern.
- **`e2e/gaps.py`:** nicht bestätigte Findings, gruppiert nach Grund. Ablehnungen durch das Modell bilden eine
  eigene Gruppe, Fallback-Aufrufe pro Finding kommen aus `agent-log.jsonl`. Überschneidet sich mit
  `tests/tools/inconclusive_causes.py` der anderen Session; später zusammenführen.
- **PoCs:**
  - **`idor-orders`:** eigene kleine App, Varianten `vulnerable` und `fixed`. T-001 IDOR, T-002 fehlende
    Authentifizierung, T-003 Köder.
  - **`juice-shop`:** Image per Digest gepinnt. Annotiertes Assessment aus `examples/`, Source am Commit
    `33518f5` als `--source`, Marker-Datei per `docker cp`, Accounts jim und bender. Varianten `safe` (31 von 55
    Findings geplant) und `intrusive` (55 von 55, auf GitHub bestätigt). Live nur auf Anfrage.
- **`.github/workflows/e2e.yml`:**
  - dry bei jedem Push auf `claude/**`.
  - live mit `[e2e-live]` in der Commit-Message (nur PoCs ohne `POC_LIVE_ON_REQUEST`) oder per
    `workflow_dispatch` (`poc`, `variant`, `live`, `cost_limit`).
  - Zugang zum Modell: Secret `CLAUDE_CODE_OAUTH_TOKEN` (Abo des Nutzers, Profil `claude`, Claude CLI 2.1.337
    gepinnt) im Environment `e2e-live`. `ANTHROPIC_API_KEY` ginge auch.
  - Beide Jobs heben die AppArmor-Sperre für User-Namespaces auf, damit der Proof-Browser läuft.
- **Verifier-Änderungen (Session 2 und 3):**
  - `preflight --allow-intrusive`. Der Plan von `preflight` zählt `--source` mit.
  - Eine Option des falschen Befehls nennt den richtigen Befehl.
  - Im Done-Block gibt es die Zeile `Refusals` (VER-017, VER-024), dazu `stopped_by_refusal()` in
    `verify/report.py`.

## Erkenntnisse

- **Erster Live-Lauf `idor-orders`** (run `48723988312`):
  - Das Setup funktioniert.
  - `fixed` wurde richtig bewertet (T-001 `blocked-by-control`, keine Fehlalarme).
  - In `vulnerable` hat der Sicherheitsfilter T-001 abgebrochen (`model_refused (cyber)`). Viele Schritte hat
    der Fallback Sonnet 5 beantwortet.
- **Modell-Ablehnungen:** bekannt und nicht im Code lösbar. Prompts so umzuformulieren, dass der Filter nichts
  merkt, ist ausgeschlossen. Dem Nutzer wurde geraten, Anthropic nach Zugang für autorisierte Sicherheitstests
  zu fragen.
- **Hauptgrund für „nicht verifiziert“ in früheren Juice-Shop-Läufen:** „not attempted“ wegen fehlender
  Einstellungen und fehlender Prüfmethoden, nicht das Modell. Ohne Prüfmethode bleiben etwa 25 Findings:
  JWT, XXE, MD5/Hashing, Mass Assignment und andere. Das ist der größte Block, den nur neuer Code löst.

## Fakten zur Umgebung (Cloud-Session)

- **Docker:** Den Daemon starten mit `(dockerd > "$SCRATCH/dockerd.log" 2>&1 &)`. Docker Hub antwortet mit
  429, stattdessen `mirror.gcr.io/...` nehmen. Targets mit `--network host` starten, `curl --noproxy '*'`.
- **Verifier lokal installieren:**
  `python3.12 -m venv … && pip install --require-hashes -r requirements.lock && pip install --no-deps -e .`
  (für Tests `requirements-dev.lock`).
- **Testsuite:** 2920 passed.
  `tests/test_callback.py::test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port` scheitert
  hier immer, weil der Container kein IPv6 hat.
- **GitHub per `gh api`:** Runs, Jobs und Logs sind lesbar. Environments und Secrets sind gesperrt, der Download
  von Artefakten auch.
- **Juice-Shop-Source:** `run_poc.sh` holt sie nach `e2e/out/src/` (gitignored).
- **`graphify`:** nicht installiert.

## Absprachen mit dem Nutzer

- Deutsch, einfach und kurz, wenig Fachjargon.
- Vor Läufen, die Kontingent oder Geld kosten, kurz sagen, was gestartet wird.
- Den Workflow nur nach Zustimmung ändern.
- Große Juice-Shop-Läufe nur nach Absprache, weil sie das Abo-Kontingent des Nutzers verbrauchen.

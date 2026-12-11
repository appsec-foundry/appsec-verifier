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

## Stand der Läufe

- **Kleiner Live-Lauf `idor-orders`** (run `48727759954`): bestanden.
  - `vulnerable`: T-002 bestätigt, T-001 vom Sicherheitsfilter abgebrochen, der Köder T-003 nicht bestätigt.
  - `fixed`: keine Fehlalarme.
  - Die Zeile `Refusals` erscheint.
- **Juice Shop `intrusive`** (run `48728716056`, per API mit `workflow_dispatch` gestartet; das funktioniert):
  - 46 Minuten, 185 Modellaufrufe, Kostendeckel 25 USD zu API-Preisen erreicht. Abgerechnet wurde über das Abo.
  - **Bestätigt: 4.** T-004 und T-011 (SQLi), T-001 (XSS: der Proof-Browser funktioniert auf GitHub), T-035
    (NoSQL, nur dank intrusive).
  - **T-010:** `blocked-by-control`.
  - **11 unentschieden:** T-012, T-025, T-033 ×2, T-034 ×2, T-087, T-093, T-094, T-095, eine Variante von T-002.
  - **52 nicht getestet: Kostendeckel erreicht.** Fast alle Access-Control-, Path-Traversal-, SSRF- und
    Redirect-Findings kamen gar nicht dran, weil zuerst die teuren Injection- und XSS-Findings liefen.
  - **170 von 185 Modellaufrufen beantwortete der Fallback Sonnet 5 nach einer Ablehnung (cyber).** Der Lauf
    lief also fast ganz auf dem älteren Modell.
  - `evaluate.py` scheiterte an T-058, T-060 und T-069 (`not-attempted` wegen des Kostendeckels).
  - Die Gruppe „no proof method“ in `gaps.md` zählt 55; darin stecken die 56 unsupported/incomplete Findings.
- **Nächste Entscheidung des Nutzers (offen):**
  - (a) Den Rest getrennt laufen lassen, z.B. nur Access Control. Dafür braucht es eine Kategorie-Option pro Lauf
    oder eine eigene Variante.
  - (b) Den Kostendeckel erhöhen, was mehr Abo-Kontingent kostet.
  - (c) Erst die Ablehnungen klären: Der Nutzer fragt bei Anthropic nach. Bei 92 % Fallback misst ein Lauf
    eher Sonnet 5 als den Verifier.

## Weitere Läufe starten

Juice Shop nur eine Variante, live, per API:

```
gh api -X POST repos/appsec-foundry/appsec-verifier/actions/workflows/e2e.yml/dispatches \
  -f ref=claude/keen-bell-jsqnl7 -f 'inputs[poc]=juice-shop' -f 'inputs[variant]=intrusive' -F 'inputs[live]=true'
```

Job-Logs: `gh api repos/appsec-foundry/appsec-verifier/actions/runs/RUN/jobs`, dann `…/actions/jobs/JOB/logs`. Der
Abschnitt `Results` und „Not confirmed“ (`gaps.md`) stehen am Ende. Artefakte lassen sich hier nicht herunterladen
(`productionresultssa2.blob.core.windows.net` ist gesperrt).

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

## Modell-Ablehnungen und andere Modelle (Recherche 2026-12-11)

Stand der Recherche aus Session 3. Fast alles stammt aus Sekundärquellen und ist nicht an den Originalen geprüft.

- **Ersatzmodell:** Lehnt Sonnet 5.5 ab, gibt Claude Code die Frage an `claude-sonnet-5` weiter. Das ist kein
  „Modell ohne Filter“: Es lehnte nur in unseren Läufen seltener ab, und bei T-001 lehnte auch es ab.
  - Abgebrochen: Juice Shop heute 0 %; andere Session 2 von 26 Varianten (8 %); kleine App 1 von 2 bzw. 3.
  - Fallback-Anteil: Juice Shop `intrusive` 92 % (170 von 185); andere Session 33 % (92 von 275); kleine App
    21–26 %.
- **Anthropic Cyber Verification Program:** gelockerte Cyber-Filter für geprüfte Sicherheitsleute, mehrere Stufen
  (u.a. Red Team bzw. Pentest), laut Berichten auch für Sonnet 5.5 und Opus 5.5. Bedingung ist, dass Anthropic
  Daten speichert. Ob Einzelpersonen zugelassen werden und ob es für Abo und Claude Code gilt, ist unklar.
  **Empfehlung an den Nutzer: bewerben.** Das ist der Hauptweg.
  Quelle: https://support.claude.com/en/articles/14604842-cyber-verification-program
- **Zwischenlösung, besprochen, noch nicht umgesetzt:** Sonnet 5 fest einstellen (`--model claude-sonnet-5`),
  damit die Läufe vergleichbar sind statt gemischt. Laut Drittseiten kostet es dasselbe wie Sonnet 5.5. Im Profil
  `anthropic-api` ginge das nicht, weil es nicht in `data/anthropic-model-catalog.yaml` steht. Ob Sonnet 5
  dann selbst ablehnt, muss ein kleiner Lauf zeigen.
- **Andere Modelle:** Der Verifier lässt das heute bewusst nicht zu. Profil `claude` reicht `ANTHROPIC_BASE_URL`
  nicht durch und setzt `--setting-sources ""`; die API-Profile haben feste Endpunkte. Gründe: Daten nur an
  bekannte Anbieter, und der Kostendeckel braucht bekannte Preise. Eine Anbindung wäre eine echte Erweiterung
  (neues Profil, Preisangabe, Sperre für echte Ziele) und braucht zuerst eine VER-Anforderung.

  | Modell | Ablehnung bei Angriffstests | Fähigkeit | USD/M Token ein/aus |
  |---|---|---|---|
  | Claude Sonnet 5.5 (Basis) | häufig (Fallback 21–92 %) | – | 2 / 10 |
  | Kimi K2.5 | wenig, Schutz leicht entfernbar | ordentlich, hinter der Spitze | 0,45–0,60 / 2–3 |
  | Kimi K3 | Schutz wirkungslos (UK AISI und US CAISI) | schwächer (0 von 41 V8-Exploits) | 3 / 15 |
  | Kimi K3.1 Pro | 0 Ablehnungen (UK AISI, 8.12.2026) | etwa wie Claude Mythos 5 auf den AISI-Ranges | 2 / 10 direkt; OpenRouter 0,24–2,50 / 8–14 |
  | DeepSeek V4/V4.1 | kaum (unabhängig: stark vom Prompt abhängig) | gut | nicht recherchiert |
  | Mistral Large 3 | keine Zahlen gefunden; Schutz schwer zu entfernen | keine Angaben | nicht recherchiert |

  Beim Juice-Shop-Lauf (25 USD zu Sonnet-Preisen) wären es grob: K3.1 Pro etwa gleich, K2.5 etwa 5–6 USD.
  Schwächere Modelle brauchen aber oft mehr Schritte. Mit dem Abo zahlt der Nutzer heute nichts pro Lauf, jedes
  andere Modell kostet echtes Geld. Chinesische APIs schicken die Testdaten nach China; für Test-Apps egal, für
  echte Ziele nicht. Mistral wäre EU.

  Quellen: [UK AISI zu Kimi K3.1 Pro](https://www.aisi.gov.uk/blog/kimi-k3-1-pro-performs-comparably-to-claude-mythos-5-on-our-new-cyber-ranges),
  [Kimi K2.5 (arXiv 2604.03121)](https://arxiv.org/pdf/2604.03121),
  [Not All Refusals Are Equal (arXiv 2607.02714)](https://arxiv.org/html/2607.02714),
  [Neo Research zu DeepSeek V4 Pro](https://neoresearch.ai/research/deepseek-v4-pro-safety-evaluation/),
  [OpenRouter Kimi K3.1 Pro](https://openrouter.ai/moonshotai/kimi-k3.1-pro),
  [OpenRouter Kimi K2.5](https://openrouter.ai/moonshotai/kimi-k2.5),
  [Mercatus zu Kimi K3](https://www.mercatus-ai.com/blog/kimi-k3-api-pricing),
  [eesel zu Sonnet 5.5](https://www.eesel.ai/blog/claude-sonnet-5-5-pricing).
- **Empfohlene Reihenfolge, dem Nutzer vorgeschlagen:**
  1. CVP-Bewerbung (der Nutzer).
  2. Sonnet 5 fest einstellen.
  3. Juice Shop in Portionen nach Klasse, zuerst Access Control.
  4. Danach echte Verbesserungsarbeit.
  5. Ein Vergleich mit Kimi K3.1 Pro oder DeepSeek nur als bewusstes Experiment gegen Test-Apps.

## Session 4: Gateway-Option (VER-070)

- **Gebaut:** `--model-gateway URL --model NAME --model-price IN,OUT` für das Profil `claude` (verify und
  preflight). Claude Code schickt die Aufrufe dann an das Gateway (z.B. LiteLLM), Schlüssel aus
  `ANTHROPIC_AUTH_TOKEN`. Anthropic-Schlüssel, OAuth-Token und Login werden nicht weitergegeben.
- **Kosten:** rechnet der Verifier selbst aus den Tokens mal Preis. Ohne Token-Zahlen stoppt der Lauf.
  `--max-budget-usd` entfällt, deshalb laufen die Modellaufrufe nacheinander, wie bei `anthropic-api`.
- **Rückfall-Modell:** Seine Antwort wird verworfen, der Schritt endet als `model_refused`.
- **Bericht:** `meta.model_gateway`, in der Zeile „Run“ steht „via gateway“.
- **Doku:** `docs/specification.md#model-gateway-ver-070`. Tests: `tests/test_hosts.py`.
- **Ungetestet gegen ein echtes Gateway.** Nächster Schritt beim Nutzer:
  `preflight --test-model` mit Kimi K2.5 über LiteLLM. Danach `idor-orders` mit K2.5 und Sonnet im Vergleich.
- **Offen:** Preistabelle für bekannte Modelle, Bilder pro Modell abschaltbar, Gateway im e2e-Workflow.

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

# Effort PoC: analysis (living document)

Last updated: 2026-12-13, during round 2 (r2-high done, r2-medium running, r2-low pending).

Everything this PoC has shown so far, with the numbers and log details, so it need not be worked out again. Update
it after every run: add the run to section 3, adjust sections 4–6, and note the change in section 8. The operational
state (what runs where, the next command) is in the handover,
[`effort-poc-runner-handover-2026-12-12.md`](effort-poc-runner-handover-2026-12-12.md). Background and the decision it
feeds: [`effort-poc-handover-2026-12-12.md`](effort-poc-handover-2026-12-12.md).

## 1. Question and decision

Does a higher reasoning effort of the `claude` profile confirm findings that `low` leaves inconclusive, in which
weakness classes, and at what cost per finding and in time? It feeds a maintainer decision: the default effort of
the `claude` profile (today it sends no `--effort`, so the Claude CLI's own default applies), whether
`claude-sonnet-5` becomes the default model, and whether call kinds (test steps vs reviews) or classes get their
own effort. Each needs VER wording before code.

## 2. Setup

| Item | Value |
| --- | --- |
| Target | OWASP Juice Shop in Docker on the operator's laptop, `http://localhost:3000`; container name changes per `docker run` (`xenodochial_tharp`, `hardcore_mahavira`, `determined_snyder`), the wrapper finds it by image |
| Assessment | recorded Juice Shop assessment of 2026-12-09, `tests/fixtures/full-run/juice-shop-20261209/assessment/appsec-assessment.yaml` (no earlier run on the operator's machine fits) |
| Verifier | 0.1.0a1 (9e3e80c9), pipx, Python 3.12; Claude CLI 2.1.346, subscription login (profile `claude · login`) |
| Model | `claude-sonnet-5`, one run per level, `--effort low|medium|high` |
| Accounts | jim@ (account-1), bender@ (account-2), admin@ (admin-1, privileged, read-only); form login at `POST /rest/user/login` |
| Mode | `--allow-intrusive`, no scope file (only host and port), `--no-earlier-hints`, one finding at a time |
| Limits per run | $15, 500 calls, 2000 requests, 120 min (`MAX_DURATION=7200`; 60 min was too short for `high`), ≤ 12 steps per finding |
| Before each run | `docker restart` (fresh database), then `e2e/juice_seed.py`: per account one order and one own complaint (bender has a pre-seeded one, so 2) |
| Rounds | 2; round 2 runs the levels in reverse order |
| Tools | `e2e/juice_effort_poc.sh full IDS`, `e2e/effort_poc.py`, `e2e/effort_compare.py` (section 2 of the runner handover) |

**Findings compared (8):**

| ID | Class | CWE | Route | Notes |
| --- | --- | --- | --- | --- |
| T-038 | injection | 943 | `GET /rest/track-order/:id` | NoSQL `$where`; 2 variants; the answer echoes the id |
| T-054 | access control | 862 | `GET /rest/user/authentication-details` | user list without role check |
| T-058 | access control | 639 | `GET /api/Users/:id` (+ `POST /api/Users` to prepare) | any user record |
| T-130 | access control | 639 | `GET`/`DELETE /api/BasketItems/:id` (+ `POST` to prepare) | basket item ownership |
| T-131 | access control | 639 | `GET /rest/track-order/:id` | order tracking not bound to caller |
| T-135 | access control | 862 | `GET /api/Complaints` | every complaint for any user |
| T-137 | access control | 862 | `GET /rest/admin/application-configuration`, `…/application-version` | admin endpoints without auth |
| T-072 | open redirect | 601 | `GET /redirect?to=` | allowlist check `url.includes(allowedUrl)` |

T-037 (NoSQL `$where`, `GET /rest/products/:id/reviews`) was in the first selection and was dropped: at `high` it
crashes Juice Shop (4.3). `effort_compare.py --ids` reads r1-low and r1-medium without it.

## 3. Runs

Valid runs only count. "conf" = findings confirmed (best variant), USD = Σ `model[].usd` of the action log (API
prices; the subscription pays no USD, but the numbers compare effort), min = wall-clock of the run.

| Run | Valid | Conf (of 8) | Confirmed | USD | USD/finding | Min | Calls | Out tok/call (max) | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| trial r1-low (T-072 only) | yes | 0/1 | – | 0.40 | 0.40 | 2.3 | 13 | 935 (1619) | runner check |
| r1-low | yes | 2 | T-054, T-038 | 2.83 | 0.35 | 13.8 | 91 | 766 (3163) | |
| r1-medium | yes | 2 | T-054, T-072 | 4.29 | 0.54 | 28.1 | 104 | 1326 (5899) | |
| r1-high, 1st | **no** | 0 | – | 2.40 | – | 17.0 | 70 | 1209 (4624) | Juice Shop down from T-037 step 3 (4.3) |
| r1-high, 2nd | **no** | – | – | – | – | 58+ | – | – | stopped: 60-min limit, 5 of 8 done (4.4) |
| r1-high, 3rd | yes | 4 | T-054, T-058, T-038, T-072 | 5.58 | 0.70 | 38.5 | 104 | 2544 (11,597) | first confirmation of T-058 in any run |
| r2-high, 1st | **no** | 0 | – | 0.55 | – | 5.4 | 13 | – | subscription usage limit (4.5) |
| r2-medium, 1st | **no** | – | – | – | – | – | – | – | no report: usage limit |
| r2-low, 1st | **no** | – | – | – | – | – | – | – | preflight failed: usage limit |
| r2-high, 2nd | yes | 3 | T-038, T-054, T-058 | [from compare.md] | | 39.8 | 93 | | T-072 lost to a wrong allowlist guess (5.4) |
| r2-medium, 2nd | running | | | | | | | | T-038 v1 undecided after 21 steps (5.1) |
| r2-low, 2nd | pending | | | | | | | | |

Invalid runs are kept on the operator's machine outside `effort-poc/`: `~/effort-poc-r1-high-juice-down`,
`~/effort-poc-r2-high-usage-limit`.

**Per finding (valid runs; r1 / r2):**

| Finding | low | medium | high |
| --- | --- | --- | --- |
| T-038 | conf $0.35 17st / – | inc $1.05 25st 8m / inc (running) | conf $1.35 22st / conf 2m45s |
| T-054 | conf $0.29 7st / – | conf $0.37 6st / – | conf $0.33 7st / conf 1m17s |
| T-058 | inc $0.46 12st / – | inc $0.62 12st / – | conf $0.94 11st / conf 2m36s |
| T-130 | inc $0.36 / – | inc $0.74 / – | inc $0.71 / inc 9m58s |
| T-131 | inc $0.37 / – | inc $0.41 / – | inc $0.75 / inc 5m23s |
| T-135 | inc $0.40 / – | inc $0.65 / – | inc $0.68 / inc 8m14s |
| T-137 | inc $0.21 / – | inc $0.32 / – | inc $0.40 / inc 2m35s |
| T-072 | inc $0.39 / – | conf $0.14 7st / – | conf $0.42 7st / inc 2m10s (step limit) |

## 4. What happened to the invalid runs

### 4.1 Comparison counted fewer calls than verify

The trial: verify reported 13 model calls, the action log 11. The other two are calls outside a finding's steps,
most likely the question for the login fields (`auth/accounts.py`) and the model test (`preflight.py`); their cost
is in the run's budget, not in `agent-log.jsonl`. `effort_compare.py` shows them as "unlogged calls"
(`meta.model_calls` minus logged calls, 2 in every run); USD leaves them out.

### 4.2 Wrong assessment picked (trial)

The wrapper first doubled `appsec-verifier/runs` in the lookup path, then took the newest run's assessment, a DVWA
one; verify stopped with "No finding matches the selection" (nothing contacted). Fixed: `find_assessment.py` matches
target host and port and the ids, else falls back to the recorded Juice Shop assessment.

### 4.3 T-037 crashes Juice Shop at `high` (twice, reproducible)

Both first tries of r1-high: T-037 step 3 sent `GET /rest/products/abc/reviews` → `request failed:
RemoteProtocolError` (the connection dropped mid-answer), then only `ConnectError` for every later finding. The id
reaches a `$where` clause; `abc` evaluated as JavaScript apparently kills the Node process (not confirmed with
`docker logs`). Every finding after it stopped with `stagnation` ("repeated tool failures without a usable
observation; the last: http_request (refused): request failed: ConnectError", `agent/controller.py` `check`: 6
failures or the same failure 3 times). r1-low and r1-medium had 0 target errors: there the model did not probe with a
non-numeric id. The reset runs only before each run, so one crash voids the rest of that run. Decision: T-037 out.
`effort_compare.py` now counts "target errors" (`request failed: …` in the action log) per run.

### 4.4 `high` hits a 60-minute limit

Second try of r1-high: after 55 minutes 5 of 8 findings were done; single model answers took up to 53 s (later up
to 2m42s, T-135 step 10 in r2-high). The console's `≤1m` under LEFT was the time to `--max-duration`, not an
estimate. Stopped with Ctrl-C (the runner marks the run interrupted and redoes it with `--overwrite`), restarted
with `MAX_DURATION=7200`. low and medium never came near 60 minutes, so the higher limit does not change them.

### 4.5 Subscription usage limit

The `claude` profile with `login` uses the operator's Claude subscription, the same quota as their chat with
Claude. When it ran out, r2-high ended every finding but T-038 after one step at $0.00, r2-medium wrote no
report, r2-low stopped in preflight: "✗ Login fields the model call for the login fields failed: host_error
(exit 1)". The Verifier classified it `host_error`, not `quota_exhausted` (`agent/hosts.py` `classify` looks for
"usage limit"; the CLI's message apparently did not reach it). `effort_compare.py` now has a "model failed" column
(findings ended by "<host> call failed: …" or "<host> stopped for this run: …").

## 5. Observations per finding (from the console logs)

### 5.1 T-038 (NoSQL `$where`, track-order): baseline choice decides

- The endpoint echoes the order id in its answer. A boolean experiment that observes the echoed id is refused:
  "the selected observation reflects the test input" (`agent/experiments.py` `boolean_classes`).
- **r2-high (confirmed):** step 2 read account-1's own order (`GET /rest/order-history` → 354 B), used its id
  `ad9b-…` as baseline; true controls 354 B, false 98 B, both rounds alike; after one refused observation (echo) it
  chose "a field only true-injection responses contain" and the check passed ("✓ the controls confirm the
  weakness"). Two `submit_verdict` calls were refused "invalid submit_verdict arguments: None is not of type
  'string'" (a null field from the model); the verdict still passed.
- **r2-medium (undecided):** baseline id `1`, an order that does not exist (`GET /rest/track-order/1` → 45 B); true
  and false both 78 B (the echo), so every experiment was refused; also "step 15 is not an answered request; cite
  only the experiments' requests", "the true and false controls answer differently, so this is no negative result",
  "the selected JSON field is absent or null in every recorded answer". 30+ steps on variant 2.
- **r1-medium (undecided, $1.05, 25 steps, 8 min)** and **r1-low (confirmed, 17 steps)**: details not read.
- Reading: a real, existing record as baseline is what makes this finding provable; `high` chose one, `medium`
  did not (in r2). Not yet a pattern: `low` confirmed it in r1.

### 5.2 T-054 (user list without role check): confirmed at every level

admin-1 and account-1 both get `GET /rest/user/authentication-details` → 200, 8953 B; without credentials 401.
"normal account got the privileged answer". 6–7 steps, about 1 minute, $0.29–0.37. No effort effect.

### 5.3 T-058 (any user record): confirmed only at `high`

r2-high: account-1 creates a marked user (`POST /api/Users`, marker e-mail `vrf…@example.com` → 201, id 26), reads it
back (200, 322 B), anonymous read 401, account-2 reads it (200, 322 B): "another account read the owner's marked
record". This route (create your own marked record) avoids the empty `whoami` (5.5). low and medium (r1) stayed
inconclusive after 12 steps; in the 2026-12-09 run the agent looked for account-1's id via `whoami`.

### 5.4 T-072 (open redirect): luck, not effort

The check is `url.includes(allowedUrl)`; a bypass needs an allowlist entry inside an attacker URL. The agent does
not get the allowlist. r2-high tried `https://github.com/bkimminich/juice-shop` (→ 406, even as its plain baseline,
so the guessed entry is not on the list), then spent 6 of 12 steps on context fields that do not exist ("that
context field is unavailable; available: evidence, expected_observations, hypothesis, id, negative_controls,
prerequisites, processing, request, required_…") and stopped at the step limit. r1-medium and r1-high guessed a
working entry (7 steps each, $0.14 and $0.42). Confirmations here say little about effort.

### 5.5 T-130, T-131, T-135: blocked by the empty `whoami` and the own-record anchor

- `GET /rest/user/whoami as account-1 → 200 · 11 B` (`{"user":{}}`) in every run. Juice Shop's
  `routes/currentUser.ts` reads the `token` cookie; the Verifier's form login sends only `Authorization: Bearer`
  (`auth/sessions.py`, JSON login branch). The seeding script sends both, which is why seeding works.
- The access-control proof wants account-1's read of its own record: "cite account-1's answered read of its own
  record, one whose complete answer names its user name and no other account's, or one whose identifier account-1's
  GET of /rest/track-order lists while the other account's GET of it does not hold it; cite both."
- T-135: account-1 and account-2 both get `GET /api/Complaints` → 200, 515 B (same list, the weakness), anonymous
  401; refused twice for the missing anchor; step 10 took 2m42s.
- T-131: account-1 and account-2 read each other's orders via `/rest/track-order/:id` (both 200), but the verdict
  was refused because step 3 (`/rest/order-history`, where it found the ids) is not the planned path: "every cited
  request must be a GET of the planned path /rest/track-order/:id or of its collection /rest/track-order".
- T-130: four `POST /api/BasketItems` with the marker as `quantity` → 400 (Juice Shop validates quantity); a numeric
  quantity was refused by the Verifier ("a write must carry vrf… in its path or a value", VER-014); the plan was
  revised, technical QA noted the planned routes `GET/DELETE /api/BasketItems/:id` were never requested.
- Known since 2026-11-22 (`access-control-proofs-handover-2026-11-22.md` task 8, `inconclusive-findings-2026-12-10.md`).
  Fair across levels, but caps what the PoC can say about access control.

### 5.6 T-137 (admin endpoints): needs a scope rule

account-1 and anonymous both get `/rest/admin/application-configuration` → 200, 36,158 B; random path 500; "✓ the
controls confirm the weakness", but technical QA objected (the body is client bootstrap data, the handler redacts
`llmApiUrl`), and the result is "Needs a rule: access was observed, but no rule says it should be refused;
access_rules or access_policies in the scope declare it". Without a scope file it cannot confirm at any effort.

## 6. Interim reading (update after round 2)

Only round 1 is complete; round 2 has r2-high. Treat a single differing verdict as noise unless both rounds agree.

| | low (r1) | medium (r1) | high (r1 / r2) |
| --- | --- | --- | --- |
| Confirmed of 8 | 2 | 2 | 4 / 3 |
| USD per finding | 0.35 | 0.54 | 0.70 / [r2] |
| Minutes per finding | 1.7 | 3.5 | 4.8 / 5.0 |
| Output tokens per call | 766 | 1326 | 2544 / [r2] |

- `high` confirms the most, in both rounds: T-054, T-058, T-038 each time. T-058 only at `high`; its route
  (create an own marked record) sidesteps the session gap.
- `medium` does not beat `low` in round 1 and costs 55 % more at twice the time.
- Access control other than T-054/T-058 is blocked by causes effort does not touch (5.5, 5.6).
- T-072 depends on guessing the allowlist (5.4).
- Costs: per step call low $0.030, medium $0.041 (r1). Reviews at `high` are long (5779 output tokens per review
  call over 16 calls in r1-high and the broken r2-high together).
- The operator's model probe (`effort.jsonl`): `@low` looked dearer per call than `@medium` only because it ran
  first and paid the cache writes; compare tokens and time there, not cost.

Open for the reading: whether `default` (no `--effort`, today's behaviour) is needed as a fourth level (runner
handover, next steps), and the follow-up with a cookie session for access control (5.5).

## 7. Verifier issues found on the way (for the maintainer; each needs VER wording before code)

1. **Target down mid-run.** The Verifier keeps testing after the target stopped answering and reports the
   remaining findings inconclusive (stagnation). Stop the run, or mark such results "target unreachable"? (4.3)
2. **A crash the test caused.** One request (`GET /rest/products/abc/reviews`, T-037) took Juice Shop down: an
   observation in its own right (one-request DoS through the same `$where` sink), reported nowhere. (4.3)
3. **Check messages on the console are hard to read.** `the selected observation reflects the test input`, `the
   true and false predicates did not separate the observation into two classes`, `verdict not accepted: the
   selected text is missing from the baseline's answer`. `verify/report.py` `_EXPERIMENT`/`_plain()` has plain
   wording for the second, used only in the report; the console (`progress.py`) prints the checks' own words.
   Proposal: plain wording for every experiment and proof-check reason, on the console too.
4. **Show the course of a test.** A collapsible "Test course" per finding in the HTML report, built from
   `agent-log.jsonl` (the model's notes marked as its own statements, never evidence). Draft page:
   https://claude.ai/artifact/PGYVzfXXTYJdWJPsh6QCmC (private to the operator).
5. **Progress display reads like an estimate.** `67%` counts finished tests and stands still during a finding; LEFT
   shows either the time to `--max-duration` (`≤1m`) or an estimate (`~20m`), which look alike. (4.4)
6. **Usage limit classified as `host_error`.** (4.5)
7. **Session cookie for token logins** (`whoami` empty, 5.5): known, task 8 of 2026-11-22.
8. **T-072: the redirect allowlist is not in the agent's context**; asking for missing context fields costs steps.
   (5.4)
9. **`submit_verdict` with a null field** refused twice in T-038 (r2-high). (5.1)
10. **T-137 needs a scope rule** to confirm; the console says so, the assessment-only run cannot. (5.6)
11. **Evidence reviews flag the Verifier's own rendering:** truncated step lines in the HTTP panel (T-058), a
    mixed-unit "All steps" line and "Left out by the Verifier: mark 1, which is not in the URL-decoded request of
    step 7" (T-038).

## 8. Change log

- 2026-12-12: trial, round 1 (r1-low, r1-medium), two invalid r1-high, T-037 dropped.
- 2026-12-13: r1-high valid (4/8), round 2 lost to the usage limit and restarted; r2-high valid (3/8); this
  document created from the runner handover and the console logs.

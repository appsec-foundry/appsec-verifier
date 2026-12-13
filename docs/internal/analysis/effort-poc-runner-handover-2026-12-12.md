# Handover: effort PoC, runner built, first trial on the operator's machine (2026-12-12)

For a fresh session. Self-contained; continues [`effort-poc-handover-2026-12-12.md`](effort-poc-handover-2026-12-12.md) (the question, the probe results
and the decision the PoC feeds). Branch: `claude/tender-archimedes-sx2hgz` (restarted from `main` after PR #13 was
merged), continued on `claude/peaceful-mccarthy-u5fmxg` after the trial (no pull request for the new commits yet, the maintainer opens or merges PRs themselves and wants none
without asking).

Guardrails (AGENTS.md, unchanged): no real `verify` run or model call from a cloud session; the operator runs Juice
Shop and the Verifier on their own machine and is authorised to test it; every live run has a cost limit; never loosen a
code-checked proof, scope, budget or write lock; a new default (model or effort) is a change to model use and needs
VER wording and the maintainer's approval first; never commit run directories or credentials.

## 1. The question

Does a higher reasoning effort confirm findings that `low` leaves inconclusive, in which weakness classes, and what
does each level cost per finding and in time? Levels compared: `low`, `medium`, `high` (the maintainer's "normal" is
`medium`). The CLI default (no `--effort`) can be added as level `default`. Hypotheses and the earlier probe numbers
are in `effort-poc-handover-2026-12-12.md` section 1 and 3.

## 2. What was built (all on the branch, offline tests in `tests/test_effort_poc.py`, 10 pass)

| File | What it does |
| --- | --- |
| `e2e/effort_poc.py` | Runs `appsec-verifier verify` on the same findings once per level. Only `--ids` are tested (refuses without); the verify options after `--` must hold `--cost-limit`; it sets `--only`, `--effort` (`default` sends none), `--output OUT/rN-LEVEL`, `--no-earlier-hints --non-interactive --yes` and refuses them from the caller. `--rounds 2` reverses the order in round 2. `--prepare CMD` runs before every run (else it waits for Enter). Shows plan and maximum cost (runs × limit), asks once (`--yes` skips). Skips finished runs, repeats interrupted ones with `--overwrite`, waits on Ctrl-C until verify wrote its report. `OUT/effort-poc.json`: order, times, exit codes, no options or credentials. |
| `e2e/effort_compare.py` | Reads run directories (or a parent such as `effort-poc/`) and prints Markdown tables: per run, per level (rounds added), per class, per call kind (test steps vs evidence/technical reviews), per finding (`*` where verdicts differ). Fields: verdict, cost (Σ `model[].usd` of `agent-log.jsonl`), minutes, steps, `limits_hit`, output tokens per call (mean, max), fallbacks, technical-review objections (`needs-attention`). A finding's verdict is the best of its variants (`verification.yaml` has one result per variant; the recorded run counts 4 confirmed / 5 inconclusive results, which are 4 / 4 findings). `--ids`, `--json`. |
| `e2e/juice_seed.py` | Juice Shop only, stdlib only. Per account (`USER=VAR`, password from env): sign in, fill the own basket if empty, check out, file a complaint, then check order history and complaints list. The token goes as `Authorization: Bearer` and as cookie (`/rest/user/whoami` reads only the cookie). |
| `e2e/find_assessment.py` | Prints the assessment of the newest earlier run (`<data>/appsec-verifier/runs/*/*/verification.yaml`) whose `meta.target.base_url` has the same host and port as the URL (localhost, 127.0.0.1, ::1 count as one) and whose `meta.source_assessment` still exists and lists every requested id among its `threats`; else `--fallback FILE` if that lists them; else exit 1. |
| `e2e/juice_effort_poc.sh` | One command for the operator: `test [ID]` (default T-072, `low`, 1 round, $3, 900 s), `full IDS` (`low,medium,high`, 2 rounds, $15 per run, 3600 s), `compare [DIR]`, `reset`. Checks that the installed Verifier knows `--effort` (offers `pipx install --force --python python3.12 <repo>`), runs the Python scripts with the Verifier's own interpreter (first line of `appsec-verifier`), takes `ASSESSMENT`, else what `find_assessment.py` finds, falling back to the recorded Juice Shop assessment in `tests/fixtures/full-run/juice-shop-20261209/`; takes the passwords of jim@, bender@, admin@juice-sh.op from `JIM_PW`, `BENDER_PW`, `ADMIN_PW`, else from `VERIFIER_JIM_PASS`, `VERIFIER_BENDER_PASS`, `VERIFIER_ADMIN_PASS` (must be exported), else asks hidden; uses `<itself> reset` as `--prepare` (docker restart of the container whose image names juice-shop, or `JUICE_RESET_CMD`; wait for `/rest/admin/application-version`; seed jim and bender), writes the comparison to `DIR/compare.md`. Env: `JUICE_URL`, `JUICE_CONTAINER`, `JUICE_RESET_CMD`, `ASSESSMENT`, `MODEL` (default `claude-sonnet-5`), `MAX_DURATION`. |

`.gitignore` ignores `/effort-poc*/`. `e2e/README.md` (section Effort PoC) and `effort-poc-handover-2026-12-12.md`
section 3 point to the scripts.

Checked in the cloud container against a throwaway `bkimminich/juice-shop` container: restart resets the database
(order count back to 1), seeding works for jim and bender (bender has one pre-seeded complaint), wrong password and
missing variable are reported; the whole `test` mode ran with a stand-in `appsec-verifier` (no verify run, no model
call) and produced the expected verify command:

```
verify --assessment … --url http://127.0.0.1:3000 --account jim@juice-sh.op=JIM_PW --account bender@juice-sh.op=BENDER_PW
  --admin-account admin@juice-sh.op=ADMIN_PW --login-url http://127.0.0.1:3000/rest/user/login --allow-intrusive
  --profile claude --model claude-sonnet-5 --cost-limit 3 --max-duration 900 --only T-072
  --output effort-poc-test/r1-low --effort low --no-earlier-hints --non-interactive --yes
```

## 3. State on the operator's machine (as of this handover)

- **The trial ran through** (`e2e/juice_effort_poc.sh test`: T-072, effort `low`, $3, at most 900 s), started with
  `ASSESSMENT=/home/mrohr/appsec-analyzer/tests/fixtures/full-run/juice-shop-20261209/assessment/appsec-assessment.yaml`
  (byte-identical to the copy in this repo's `tests/fixtures/`). Result: T-072 inconclusive ("undecided"), 2m19s,
  13 model calls / 13 requests, $0.40 in 11 logged step calls, 935 output tokens per call (max 1619), no limit
  hit, no fallback, no review (inconclusive results get none). The agent's own reading: it needs a string from
  the redirect allowlist embedded in an attacker URL so that `url.includes(allowedUrl)` passes, which it did not
  find in 10 steps at `low`. So the open redirect is a good candidate for the `full` run. The runner, the reset and
  seeding, the verify command and the comparison all work on the operator's machine.
- Two things the trial showed, fixed on the branch after it: verify counts 13 model calls, the action log holds 11;
  the other two are calls outside a finding's steps (most likely the question for the login fields,
  `auth/accounts.py`), whose cost is in the run's budget but not in `agent-log.jsonl`. `effort_compare.py` now
  shows them per run as "unlogged calls" (`meta.model_calls` minus logged calls); USD leaves them out. And the
  runner's "Compare with:" hint named `python3` (3.10 on the operator's machine); it now names its own interpreter.
  Neither needs a reinstall of the Verifier (the e2e scripts run from the checkout); the operator needs `git pull`
  on the new branch (see below).
- Checkout `~/appsec-verifier`, on `claude/tender-archimedes-sx2hgz`. Juice Shop runs in Docker on
  `http://localhost:3000` (container `xenodochial_tharp`); restart plus seeding worked there (jim and bender: one
  order, one own complaint each; bender has one pre-seeded complaint, so 2).
- The Verifier is installed with pipx (`~/.local/pipx/venvs/appsec-verifier/bin/python`, Python 3.12). It did not
  know `--effort`; the wrapper's offer `pipx install --force --python python3.12 <checkout>` updated it (non-editable,
  the branch's state at that moment; a later Verifier change on the branch needs the same command again). The
  system `python3`/`pip` are 3.10: `pip install -e .` fails (`requires >=3.12`); never start the e2e scripts with
  `python3`, the wrapper uses the Verifier's interpreter.
- Passwords: the operator keeps them in `VERIFIER_JIM_PASS`, `VERIFIER_BENDER_PASS`, `VERIFIER_ADMIN_PASS`. They
  were first set without `export`, so the wrapper asked again; exported they are picked up.
- What went wrong on the way, all fixed on the branch: the assessment lookup doubled `appsec-verifier/runs` in the
  path; then it took the newest run's assessment, a DVWA one (`~/appsec-analyzer-examples/dvwa2/security-assessment.yaml`),
  so verify stopped with "No finding matches the selection" (nothing contacted, no cost); no earlier Juice Shop run
  on the operator's machine names an assessment with T-072 (paths or target differ), hence the fallback to the
  recorded assessment.
- The operator's local `main` had uncommitted changes, stashed as `vor effort-poc`
  (`git stash push -u -- e2e/model_probe.py graphify-out`): a staged change to `e2e/model_probe.py` (content
  unknown) and local graphify cache churn. Restore with `git switch main && git stash pop`. Untracked probe outputs
  `effort.jsonl`, `probe-20.jsonl` lie in the checkout root (the operator's model probes; not analysed yet).
- Communication: the operator works in German and prefers one concrete step at a time with complete commands.
  Placeholders such as `<assessment.yaml>` were once typed literally (bash redirection); give finished commands.

## 4. Next steps

1. **Trial result**: done, see section 3 (T-072 inconclusive at `low`, $0.40, 2m19s; everything worked).
2. **Findings chosen** with the operator (approved, at most $90): T-037, T-038 (CWE-943, NoSQL `$where`), T-054,
   T-135, T-137 (CWE-862), T-058, T-130, T-131 (CWE-639), T-072 (CWE-601). Of these, T-037, T-038, T-054, T-058
   were inconclusive in the recorded 2026-12-09 run; T-072 inconclusive at `low` in the trial.
3. **Full run started** by the operator on their machine, on `claude/peaceful-mccarthy-u5fmxg`:
   `e2e/juice_effort_poc.sh full T-037,T-038,T-054,T-058,T-072,T-130,T-131,T-135,T-137` (6 runs, at most $90,
   about 1–3 h).  Interrupted? Same command again continues.
   **Round 1 result** (r1-low, r1-medium, r1-high; round 2 missing, unclear whether still running or stopped):
   confirmed low 3 (T-054, T-037, T-038), medium 3 (T-054, T-037, T-072), high 0. USD/finding low 0.35, medium
   0.54, high 0.27; min/finding 1.6 / 3.2 / 1.9; out tok/call 766 / 1371 / 1209. **r1-high is invalid**: Juice Shop went down during it (T-037 step 3
   `RemoteProtocolError`, then only `ConnectError` for every finding), so 6 of 9 findings stopped with `stagnation`
   (repeated tool failures). Possibly T-037's `$where` payload crashed it; unconfirmed (`docker logs` asked for if
   it happens again). The operator moved it to `~/effort-poc-r1-high-juice-down` and restarted `full`, which
   reruns r1-high and round 2 (4 runs, at most $60). `effort_compare.py` now counts "target errors" per run
   (`request failed: …` in the action log) so a run against a dead target shows. Open question for the maintainer:
   the Verifier itself keeps testing after the target stopped answering and reports the findings inconclusive;
   stopping the run (or marking such results) would need VER wording first. CWE-639/862 findings other than T-054 stayed inconclusive at every level.
3b. **T-037 crashes Juice Shop at `high`, reproducibly.** The restarted `full` ran r1-high again: at T-037 step 3
   the model sent `GET /rest/products/abc/reviews` → `RemoteProtocolError`, then only `ConnectError` (the id
   reaches a `$where` clause; `abc` as JavaScript apparently kills the Node process). Same as the first r1-high.
   The operator stopped it with Ctrl-C (r1-high interrupted, rerun with `--overwrite` on the next start). r1-low
   and r1-medium have 0 target errors (valid; there the model did not probe with a non-numeric id). Since the
   reset runs only before each run, a crash voids every later finding of that run. Decision: drop T-037 from the
   remaining runs and from the comparison (8 findings); the wrapper now passes the ids to `effort_compare.py`, so
   r1-low/r1-medium are read without T-037. T-038 (`$where` in track-order) may crash it the same way: watch
   "target errors". For the maintainer: the Verifier neither notices that it took the target down nor reports
   the crash (a one-request DoS) as an observation; both need VER wording.
3c. **`high` is slow: r1-high hit the 60-minute limit.** Second try of r1-high (8 findings): after 55 minutes
   only 5 findings were done (model answers up to 53 s per step; r1-medium did 9 in 31 minutes). The operator
   was told to stop it with Ctrl-C (interrupted, rerun automatically) and to restart with
   `MAX_DURATION=7200 e2e/juice_effort_poc.sh full T-038,T-054,T-058,T-072,T-130,T-131,T-135,T-137`. A higher
   time limit does not change the low and medium runs, which never hit it; check that "limits hit" stays 0.
3d. **Known session gap limits what the PoC says about access control.** In r1-high T-135 read
   `GET /rest/user/whoami as account-1 → 200 · 11 B` (`{"user":{}}`): Juice Shop's `routes/currentUser.ts` reads
   the `token` cookie, the Verifier's token login sends only `Authorization: Bearer` (`auth/sessions.py`, form
   login). The access-control proof needs account-1's read of its own record, so T-058, T-130, T-131, T-135 lack
   their anchor at every effort. Known since 2026-11-22 (`access-control-proofs-handover-2026-11-22.md` task 8;
   `inconclusive-findings-2026-12-10.md`), unfixed because a cookie rule changes credential use for every target
   and needs a requirement. With the new seeding the accounts now own orders and complaints, so the session is
   the main remaining blocker. The comparison stays fair (same gap at every level), but "effort does not help
   access control" must be read with this. Decision with the operator: finish the PoC unchanged. Optional
   follow-up, no code change: a short run of the four access-control findings with `method: command` identities
   (`auth/program.py`) whose login program prints `{"headers": {"Authorization": "Bearer …"}, "cookies":
   {"token": "…"}}`, to measure what the gap costs; evidence for the maintainer's cookie-rule decision.
3e. **Round 1 complete (8 findings, T-037 out); round 2 broken by the operator's usage limit.**
   r1 per level (one run each): low 2 confirmed (T-054, T-038), $0.35/finding, 1.7 min/finding; medium 2 (T-054,
   T-072), $0.54, 3.5 min; high 4 (T-054, T-058, T-038, T-072), $0.70, 4.8 min, output tokens per call 2544 (max
   11,597; reviews are the long ones). No target errors, no limit hit. T-058 confirmed at high for the first time
   in any run, despite the empty `whoami` (3d). Then the operator's Claude subscription hit its usage limit
   (profile `claude`, login): r2-high ended every finding but T-038 after one step at $0.00 (13 calls), r2-medium
   wrote no report, r2-low stopped in preflight ("the model call for the login fields failed: host_error (exit
   1)"). Note: the usage limit was classified `host_error`, not `quota_exhausted` (`agent/hosts.py` `classify`):
   the CLI's message apparently did not reach the classifier; worth a look. `effort_compare.py` now has a
   "model failed" column (findings a failed model call ended). r2-high must be moved out of `effort-poc/` and
   all of round 2 run again after the limit reset.
3f. **Round 2, second try (running).** r2-high: 3 confirmed (T-038, T-054, T-058), 39.8 min, 93 calls; r1-high
   had 4. The difference is T-072: the agent has to guess an allowlist entry it is not given; in r2-high it guessed
   `https://github.com/bkimminich/juice-shop` (406, even as its own baseline) and spent 6 of 12 steps asking for
   context fields that do not exist ("that context field is unavailable"), then hit the step limit. In r1-high it
   guessed right: luck, not effort. r2-medium, T-038: medium took the order id `1` (no such order) as baseline, so
   every control answered 78 B echoing the input and the check refused it again and again (30+ steps); r2-high
   first read account-1's own order id (`/rest/order-history`) and got true 354 B / false 98 B, confirmed. A
   qualitative effort effect worth checking in the final tables (r1-low also confirmed T-038).
   Observations for the maintainer (not part of the PoC):
   - T-072: the redirect allowlist is not in the agent's context; if the assessment holds it, pass it on.
   - T-038 (r2-high): `submit_verdict` refused twice, "invalid submit_verdict arguments: None is not of type
     'string'" (a null field from the model); the verdict still passed, the steps were lost.
   - T-137: "Needs a rule: access was observed, but no rule says it should be refused" in every run without a
     scope file; it cannot confirm without `access_rules`/`access_policies`, at any effort.
   - Evidence reviews flag the Verifier's own rendering: truncated step lines in the HTTP panel (T-058), a
     mixed-unit "All steps" line and the cryptic "Left out by the Verifier: mark 1 …" note (T-038).
3a. **`default` level (agreed with the operator, after round 2)**: the decision is `low` against today's behaviour
   (`claude` profile sends no `--effort`), and `medium` is only a proxy for it. If round 2 still shows `low` holding
   up, the operator adds two runs without `--effort` (at most $30):
   `LEVELS=low,medium,high,default e2e/juice_effort_poc.sh full <same ids>`; finished runs are kept. If `medium`
   or `high` clearly confirm more in both rounds, `default` is not needed. Note on the operator's model probe
   (`effort.jsonl`): `@low` looked dearer per call than `@medium` only because it ran first and paid the cache
   writes; compare tokens and time there, costs in the PoC runs (r1: $0.030 vs $0.041 per step call).
4. **Evaluate** `effort-poc/compare.md` (or `effort_compare.py --json`): per class, does `medium`/`high` confirm
   what `low` does not; cost and minutes per finding per level; reviews vs steps. Two rounds per level only; treat
   a single differing verdict as noise unless both rounds agree.
5. **Decision (maintainer)**: default effort for the `claude` profile, `claude-sonnet-5` as default model, an
   effort per call kind or class. Each needs VER wording before code (see `effort-poc-handover-2026-12-12.md`
   section 3 and 4).
6. Optional: Step 1 probe of the earlier handover (`make model-probe … MAX_USD=7`) if the operator wants it in
   addition; the operator's `effort.jsonl` may already be such a probe.

## 5. Open questions for the maintainer (from the PoC, not part of it; each needs VER wording before code)

1. **Target down mid-run.** The Verifier keeps testing after the target stopped answering and reports the remaining
   findings inconclusive (stagnation from repeated `ConnectError`). Stop the run, or mark such results as "target
   unreachable", once several requests in a row get no answer? (Seen twice in r1-high, section 4 item 3b.)
2. **A crash the test caused.** `GET /rest/products/abc/reviews` (T-037) took Juice Shop down with one request.
   That is an observation in its own right (a one-request denial of service through the same `$where` sink) and
   is reported nowhere. Record it on the finding, or as its own note in the report?
3. **Check messages on the console are hard to read.** The operator found the boolean-experiment checks
   unclear, e.g. for T-038 (`/rest/track-order/:id`, which echoes the id in its answer):
   - `the selected observation reflects the test input` (`agent/experiments.py` `boolean_classes`): the chosen
     part of the answer only echoes what was sent, not a result of the query;
   - `the true and false predicates did not separate the observation into two classes`: true and false got the
     same answer;
   - `verdict not accepted: the selected text is missing from the baseline's answer` (`agent/proof.py`): a
     text-based proof needs the text in the normal answer (true repeats it) and absent for false.
   `verify/report.py` `_EXPERIMENT` already has plain wording for the second (and two engine-error reasons), but
   only the report uses `_plain()`; the live console (`progress.py`) prints the check's own wording, and the first
   and third have no plain wording at all. Proposal: plain wording for every experiment and proof-check reason,
   used on the console too (the technical wording stays in the action log). Example: "the chosen part of the
   answer only repeats the sent input, not a result of the query".

4. **Show the course of a test, not only its result.** The operator asked for a clearer view of how the model
   went about a finding. The model's internal reasoning is not available (the Claude CLI does not return it, the
   Verifier keeps none) and should not be relied on. What `agent-log.jsonl` holds is enough for a readable course:
   per step the model's note on what it checks, the request with status and length, every refusal or check of the
   Verifier with its reason, plan revisions and the verdict (no response bodies). Proposal: a collapsible "Test
   course" per finding in the HTML report, a timeline of plan → attempt → check (✓/✗ in plain words, see 3) →
   reaction → result; the console in the same words, shorter. The model's notes must be marked as its own
   statements, not evidence: verdicts rest on recorded steps, never on the model's words (`verify/report.py`).
   Draft page (English, private to the operator until shared): https://claude.ai/artifact/PGYVzfXXTYJdWJPsh6QCmC
   (timeline with agent notes, Verifier checks in plain words, a toggle for the checks' own wording). Sketch for T-038:

   ```
   T-038 · NoSQL injection in order tracking · GET /rest/track-order/:id
   1 Plan      model: "the id reaches a $where query; I test true/false conditions"
   2 Attempt   Verifier sends: normal id x2, "true" x4, "false" x4          -> all 200
   3 Check     ✗ the chosen part of the answer only repeats the sent id, no result of the query
   4 Reaction  model: "I check whether 'true' returns several orders"
   5 Check     ✗ "true" and "false" got the same answer: no evidence
   6 Verdict?  model wants to conclude -> ✗ refused: the chosen text is missing from the normal answer
   7 New plan  ...
   Result      undecided: the conditions did not change the answer demonstrably
   ```

5. **The console's progress reads like an estimate but is not one.** `67%` is the share of finished tests
   (`6 of 9 done`, variants counted) and stands still while a finding runs (5 minutes on T-135 in r1-high);
   `≤1m` under LEFT is the time to the run's `--max-duration`, not the expected remaining time (with more
   history the column switches to an estimate, `~20m`; the two look alike at a glance). The operator read
   both as broken. Proposal: label them ("tests done", "time limit in"), and show the running finding's step
   (already in the spinner line) next to the percentage.

## 6. Notes for the session

- `ruff check .` fails on `main` already (15 findings in `host_kimi.py`, `cli.py`, `e2e/gaps.py`,
  `e2e/model_probe.py`, `tests/test_host_kimi.py`); check changed files with `ruff check <files>`.
- Full suite in the cloud container: all pass except `tests/test_callback.py::test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port`
  and `tests/test_browser_login.py::test_unavailable_names_what_is_missing` (Playwright not installed); both
  environment, unrelated.
- graphify is not preinstalled; the committed graph is from `graphifyy==0.9.110` (a newer version rewrites the
  whole AST cache). `pip install graphifyy==0.9.110`, then `graphify update .`.
- Docker works in the cloud container after starting `dockerd` by hand; useful to test Juice Shop helpers, never for
  a verify run.

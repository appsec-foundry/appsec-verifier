# Handover: free reads inside the envelope, build and measurement (2026-12-21, night)

A running handover for a fresh session, updated during the work. It continues [agent-rules-handover-2026-12-21.md](agent-rules-handover-2026-12-21.md). The design and its reasoning are in [proof-from-record-design-2026-12-21.md](proof-from-record-design-2026-12-21.md); conclusions go to the [improvement log](../improvement-log.md).

## What the maintainer wants

The maintainer's interest is points 1 and 2 of the direction: a narrow, fixed safety envelope the agent knows from the start (scope, methods, marker, only own records, limits), and free hand inside it, without plan forms. On 2026-12-21 the maintainer said, in this order: wait for the baseline run, then decide; then "does it not make sense to build the free reads once and measure"; then "ok, build it on a feature branch and then let us start a measuring run from it". So the build of the free reads and one measuring run are approved. The requirement wording is to be confirmed with the merge, not before. Asked to keep this handover current. On 2026-12-22 the maintainer asked to maintain this file continuously and directly on `main`, without a pull request for each update; that covers this file only, not code or other documents.

## Start here: access control (2026-12-22)

The maintainer decided on 2026-12-22 to take access control next, in a new session. Wording for items 1 and 2 below was proposed to the maintainer on 2026-12-22 (Proposed wording) and merged with pull request 51 the same day. The maintainer said "build and measure" on 2026-12-22, with the loosening in item 2 and at most USD 6 for all runs together; state under "Experiment" below. The browser token and the second attempt after a failed create (Recommended order 1) wait.

What is known, from the design document (Baseline run 50902453743, Stages) and the improvement log:

- The baseline of six access-control findings on `main` (`b9f8844`) confirmed none. 8 of its 14 refused steps concerned the route or evidence of a request the test needs, mostly the create of the test's own record; 2 concerned the change of the test's own product without credentials.
- Free reads (pull request 46) did not help there: T-058 read the owner, but no proof check can use it.
- Pull request 50 derives the create of the test's own record from the source, for XSS and injection only (`OWN_RECORD_CLASSES` in `agent/derivation.py`). Access control still has to evidence it.

Recommended, in this order, each to be agreed as a requirement first:

1. The Verifier derives the owner's create for access-control findings too, with the code of pull request 50 (`derive_for_write`, `_declaring`). To settle in the wording: today such a create is sent once per finding and is neither a plan nor a route of the finding, while an own-record proof (VER-010) needs it as the owner's write under an accepted plan, and reads and changes that record afterwards. Check that a body naming another account's record stays covered as today.
2. A change of the test's own record is admitted for any sender, the other account or none, since the record and not the sender is what the rule protects. This touches VER-010 and VER-014, a safety invariant, so it needs the maintainer's explicit decision and tests of the refused cases.
3. After that the record and judge of stage 1, then stages 2 and 3 of the design. A PUT below a parent record, a record without a text field and a create in another account's name are not reached by 1 and 2.

Read from the code on 2026-12-22, for items 1 and 2:

- VER-008 already names "an access-control comparison" among the tests that may create their own record through a request declared outside the finding's file. The code is narrower (`OWN_RECORD_CLASSES`), and `test_the_own_record_post_needs_write_permission_and_a_class_that_shows_stored_data` and the class list at the end of the next such test protect that; both change with item 1.
- The create must be admitted only under an accepted owner plan and only as that owner, like `preparation` today. A create sent before the plan would use up the one own record, and the identifiers a change may name (`ctx.created`, `ctx.owned`) are kept only under a change plan.
- Admitting the change without credentials is not enough for a verdict: `changed_check` accepts only a normal account as the sender. The proof, the assumed restriction (`FINDING_RESTRICTIONS`, `BROKEN_BY`, `_compared`) and the blocked case (401) need the sender too.
- One second marker for two senders would not show whose change went through, so each sender needs its own.
- The identifier of another account's record in a body is not recognised by the code, only forbidden in the prompt. Item 1 makes more create routes reachable for access-control findings, so this gap matters more there than today.

Proposed wording, VER-010 only (merged with pull request 51); VER-008 and VER-014 keep their text, but item 2 loosens the check in `Controller._write_allowed` that implements VER-014:

- Item 1, after "…then test the other account's read.": "Where the finding names no request that creates such a resource, the one creating request of VER-008 may create it; only the account the accepted test plan names as owner sends it."
- Item 2, in the implied restrictions: "a request without login must not get an account's answer or change a record an account created". And the write proof: "A write proof changes only that created resource, as another normal account or without credentials, using its returned identifier, in the request's path or in the body field the finding's request takes it in, and a second generated marker of its own for each sender; the owner's read must show that marker to confirm the change, or retain the first after a 403 or 404 response to that write, or a 401 response where it was sent without credentials, to support blocked-by-control for that sender." A privileged identity stays read-only.

Measuring: the workflow verifies the newest published assessment, `20261222-054836_dev_dfc2caa8`. Its full run reached no access-control finding before its time limit (38 results not attempted), so there is no baseline for that assessment, and the numbers of the baseline above belong to the older one. Before a build, run the chosen findings once on `main`, then the same on the branch. Checked against that assessment and the Juice Shop source on 2026-12-22 (read, not measured): T-114 (list of all complaints, `server.ts:411`) concerns item 1, since no preparation is named for it and a complaint has a text field. T-066 (product update without authentication, `server.ts:400`) concerns item 2 alone, since the assessment already names `POST /api/Products` as its preparation. T-055 (review) is reached by neither, its create being a PUT below a product; T-061 and T-126 (basket items) neither, their records having only numeric fields. T-137 (list of all accounts) is a possible control. Both runs need the maintainer's go and a limit; six findings took 13m29s and USD 2.41.

The maintainer said on 2026-12-22 to test the approaches as experiments with runs of appsec-analyzer-test (`matthiasrohr/appsec-analyzer-test`), and to be told the approach before anything is built.

Experiment (2026-12-22): built on branch `claude/adoring-planck-8fyi7p`, item 1 in the first commit, item 2 in the second; suite 3426 passed, 14 skipped, `ruff` clean. The maintainer account merged it as pull request 51 on 2026-12-22 at 10:47 UTC. The sender of a change is read from the request, not declared in the plan. The access-control prompt in intrusive mode grew by 117 characters (8,687 to 8,804). Runs, all with T-114, T-066 and T-137 and 8 minutes: baseline on `main` 51031654227, branch 51032918544 and 51036752549. Second target: the PoC `e2e/pocs/own-record-desk` on the branch (Flask, no record and no named creating request at the start), live run 51032923182, USD 0.60 per variant.

Result: T-066 (item 2) confirmed in both branch runs and not on `main`. T-114 (item 1) confirmed in the first and undecided in the second, where the agent planned a comparison with the privileged account and created no record. T-137 confirmed in all three. The PoC was run twice (51032923182, 51038614105): the fixed variant never confirmed, the vulnerable one did not either, stopped by steps or cost, so the effect beyond Juice Shop is not shown. The first PoC run led to a defect in the derivation of pull request 50 (a derivation that was not sent used up the one create), fixed in pull request 51. The runs cost USD 3.53 on Juice Shop and at most about USD 2.30 for the PoC; the approved USD 6 are used up. Details in the improvement log (Findings and Open problems), merged with a clearer refusal where a change is sent before the owner's read.

Next, to be decided by the maintainer: the PoC again with a higher limit per variant and a target without the records its check leaves, then the choice of the proof form for lists (T-114).

It must work beyond Juice Shop, as the maintainer asked for the stored-XSS change: tests in several frameworks, and a run against the PoC `e2e/pocs/idor-orders` (vulnerable and fixed). That PoC has no route that creates an order and passes no source to the agent, so it needs both, or a second small target, before it can measure this.

## Full run on `main` after pull request 51 (2026-12-22, 10:50 UTC)

Workflow run 51038107702, `juice-shop-full-test` with 50 minutes, Verifier `3a0c84e` (pull requests 46, 47, 50 and 51 included), Analyzer `dev` at `2b501f2c`; published as `results/juice-shop/standard/20261222-105035_dev_2b501f2c/`. Verification 50m02s, 271 model calls, USD 9.75, stopped by the time limit (exit code 3). Read from the published files; the agent log is only in the workflow artifact and was not read.

- Coverage: 19 of 44 scheduled findings started, 25 not reached. 10 XSS findings were not testable, because the target without `-browser` has no proof browser; 53 have no proof method.
- Verdicts: 6 confirmed (T-007, T-006, T-038, T-040, T-054, T-060), T-050 shown without exploit, T-013 blocked by a control (the server overwrites the forged `UserId`), 11 undecided.
- **It does not measure pull request 51.** The findings items 1 and 2 concern, T-120 (list of all complaints) and T-062 (product update without authentication), were not reached.
- **The finding numbers changed again.** The workflow verifies the newest published assessment, now this one. Same places: T-066 is now T-062, T-114 is T-120, T-137 is T-094 and T-111 (two findings for the route of `routes/authenticatedUsers.ts`), T-027 is T-029, T-028 is T-030, T-029 is T-031, T-030 is T-032, T-077 is T-129.
- T-014 (stored eval in the profile page) could not be planned: the assessment's variant names `GET /profile`, the payload is stored with `POST /profile`. A plan with POST is refused because the method does not match the variant, a plan with GET because `observe_path` needs a write; five refusals, then stopped. Dropping the variant in the plan did not help. For access control the same check already accepts the variant's request as the other half of the plan (`as_change` in `agent/tools.py`); for an injection whose `observe_path` is the variant's GET it does not.
- T-051 (same line, no variant) ran its experiment with the marker after the expression (`#{…}marker`). The handler cuts the first two and the last character and evaluates the rest (`routes/userProfile.ts`), so this form never evaluates. The agent concluded that the challenge is off, which the evidence does not support. Same loss as T-008 in run 50882236470.
- T-003 (basket) took 13m11s for six variants, about a quarter of the run, and confirmed none. Variant 1 shows the access: account-1 read account-2's basket. A basket names its owner only as `UserId`, and VER-067 accepts a user name or a list. The anchor by account id is candidate 3 in [session-cookie-measurement-2026-12-13.md](session-cookie-measurement-2026-12-13.md); it needs a requirement.
- T-003 variant 4, T-059 and T-035 took basket 1 for account-1's; it belongs to user 1, account-1 is user 2. The first two never read `whoami`, T-035 only after two failed creates. T-059 also ended because the agent reported "No such tool available" for its actions; cause unknown, to be checked in the agent log.
- T-054 variant 1 was refused for citing `whoami`, variant 2 confirmed the same access. T-039 found no order of a test account; the run before confirmed it with an order from the administrator's history. T-045 and T-063 were stopped by technical QA (a public key, a configuration the start page may need). T-052, T-053 and T-090 stay at known limits.

## The 35 open findings of that run (2026-12-22, 12:41 UTC)

Workflow run 51060017535, `juice-shop-verify-browser`, Verifier `main` at `83a3106` (same code as `3a0c84e`), published as `verify-20261222-124159/` beside the full verification. 1h05m, 347 model calls, USD 10.70, every selected finding started, no limit reached. Read from the published files, one run.

- 7 confirmed (T-062, T-033, T-098, T-111, T-118, T-032, T-041), 24 undecided, 4 not attempted. Both runs together: 13 confirmed, 1 shown without exploit, 1 blocked by a control, 35 undecided, 4 not attempted, 2 session findings without a prerequisite, for USD 20.45 and 1h55m. The reference run also confirmed 13, on an assessment with other findings.
- **Pull request 51, item 2: confirmed again.** T-062: account-1 created a product, a PUT without credentials changed it, the owner's read shows the second marker (`record-change-without-login`).
- **Item 1 does its step, the verdict stays open.** T-120: the complaint's create was derived and sent, and account-2 read the record. Technical QA objects that the complaint was stored with `UserId: null`, so it is not shown to be account-1's. In the two branch runs the same place confirmed once and stayed undecided once.
- **Defect: a refused write uses up the one create of the test's own record.** T-077: the create sent as `admin-1` was refused because a privileged account only reads; the same create as account-1 was then refused as the second one. `Controller.before` sets `_own_sent` before `agent/tools.py` refuses the role, so nothing was sent. VER-008 already promises one create that is sent, so the fix needs no requirement.
- A route mounted under a prefix is not recognised: T-096 (the assessment names `POST /`, the application serves `POST /dataerasure`; T-033 confirmed the same sink, its assessment entry names the full path) and T-101 (`app.use('/support/logs', …)`, no request in the assessment, and an exposure finding reads nothing of its own). T-072, T-129 and T-119 also stopped at a refused route.
- `GET /metrics` (T-122, T-123) answers without credentials, but its counters change between requests, so the identical answer VER-057 asks for never occurs.
- XSS: T-032 confirmed. T-029 and T-004: the stored comment came back empty, so the payload was removed before storage. T-030 and T-031 stored their payload and did not execute, the two browser limits of the improvement log. T-076 did not execute, although the run of 05:47 UTC confirmed the same place. T-075 and T-130 sent no request.
- Missing test data or no field for the marker: T-115 (no order), T-114 (no colliding address), T-116, T-124. No proof form or capability: T-058 and T-113 (DELETE), T-034 (multipart upload), T-097 (null byte in the path), T-064. T-094 names the route T-111 confirmed. T-049 and T-121 repeated a request and were stopped.
- T-041 evaluated an expression in the profile page. T-014 and T-051 concern the same handler, so their missing verdict comes from the test and not from the target.

Done on 2026-12-22 at the maintainer's request, directly on `main`: the T-077 defect (`2e1d1a2`), suite 3431 passed, 14 skipped, `ruff` clean, not measured. The last commit of `claude/adoring-planck-8fyi7p` (`db91f3b`) is on `main` as well: a clearer refusal where a change is sent before the owner's read, with the improvement-log entries on pull request 51; suite 3433 passed, 14 skipped, `ruff` clean, not measured.

No report shows both runs together. The suite publishes a run of selected findings in a folder of its own, on purpose, so that it does not replace the full one. The annotated report in `verify-20261222-124159/` therefore shows the 74 findings outside the selection as "outside this run", the 6 confirmed by the full run included, and the main report still shows the 7 confirmed later as not tested. Agreed with the maintainer on 2026-12-22, to be built on a branch of appsec-analyzer-test: the suite also writes a combined report after such a run, with the newest result per finding, an earlier definite result not replaced by an undecided one, and the run each result comes from.

Recommended next, not decided: (1) The variant check of T-014 and the mounted prefix of T-096 and T-101. (2) With a requirement first: the owner anchor by account id (T-003) and a comparison for answers that change between requests (T-122, T-123). To measure, run only the findings concerned.

## State

- Branch `claude/compassionate-pasteur-kxqqdr` in appsec-verifier, from `main` at `b9f8844`. Pushed commits: the design document, its section 1a on free hand, the requirement draft for VER-008 and VER-047, the baseline run. No pull request.
- Baseline run 50902453743 on `main` (T-107, T-058, T-004, T-013, T-114, T-053): 7 results, all undecided, 13m29s, about USD 2.41. Read and recorded in the improvement log (Findings) and in the design document (Baseline run). Main result: 8 of 14 refusals concern the route or evidence of a request the test needs, mostly the create of the test's own record (a write), one a read (`whoami`).
- Free reads: built on the branch and pushed as a work-in-progress commit, see below. Tests adapted. Suite 3386 passed, 14 skipped; ruff clean (on the code as committed).
- Not done yet: `requirements.md` (VER-008 first sentence, VER-047), `docs/specification.md`, `docs/cli.md` if users see something different, the module docstrings, the prompt length statement, the improvement log entry for the build, `graphify update .` (not installed in a cloud session), the measuring run.

## What is built (free reads)

- `agent/controller.py`: a GET the finding does not name is admitted without declaration or evidence, with `http_request` and as a page with `browser_check`, and marked `prerequisite: true` in the recorded arguments, as the declared prerequisite read was. `READ_ALLOWANCE = 20` different reads per finding in place of three, `PRIVILEGED_READS = 3` of them as a privileged identity. The GET on a change plan's path for a record the owner did not create is such a read instead of a refusal. Exposure findings (`EXPOSURE_CWES`) still read nothing of their own. Writes, plans, HEAD and OPTIONS on a route the finding does not name stay refused. `_own_state` and the hint that named the prerequisite flag are removed, since the read needs no flag.
- `agent/tools.py`: `browser_check` takes the controller's mark and opens such a page with `safe=True`, so its scripts send no write whatever the mode.
- `agent/proof.py`: a marked read is never a proof (`_unnamed`): not for `proof_ready` (XSS, SSRF, open redirect, path traversal), not in `_xss`, `_ssrf`, `_redirect`, `_traversal`. This guard did not exist for the declared prerequisite read either. Found by `tests/test_browser.py`: without it an executed marker on a page the finding does not name confirmed an XSS finding.
- `agent/prompts.py`: the system prompt says that any GET in scope may be sent, 20 per finding, never proof, in place of the prerequisite instruction; the `prerequisite` field's description is one line. Net about 220 characters shorter in the schema; the prompt text is about the same length. Measure before and after with the bound in `tests/test_hosts.py` and state it.
- Tests changed because the behaviour is meant to change (each now asserts the read is sent, marked and no proof, and that a write or plan there is refused): in `tests/test_controller.py` (`test_an_unnamed_get_needs_no_declaration_and_is_marked` replaces `test_unmarked_unnamed_get_is_still_refused`; new `test_a_privileged_identity_reads_at_most_three_unnamed_requests`; the allowance tests use `READ_ALLOWANCE`), `tests/test_earlier_confirmations.py::test_a_hint_allows_no_request_the_run_would_refuse`, `tests/test_technical_review.py::test_qa_cannot_authorize_an_unrelated_follow_up`, `tests/test_existing_record.py::test_the_plan_allows_a_get_of_the_collection_and_nothing_else_there`, `tests/test_own_access.py` (two tests), `tests/test_reported_verification_steps.py`, `tests/test_browser.py`, `tests/test_request_derivation.py` (six tests; new `test_a_redirect_on_a_read_the_finding_does_not_name_confirms_nothing`).

## Known side effects to state in the summary

- More target responses reach the model: any in-scope GET a normal test identity can read. This reverses the decision of 2026-12-20 ("No undeclared read of a route the finding does not name") in the improvement log; update that entry when the change is kept.
- The agent can send a GET with its own values to a route the finding does not name. It proves nothing, but it is a request the route rule used to keep out; a GET with a side effect is no longer excluded by its route.
- Risk to watch in the measurement: findings that already spend their decisions on reading (T-050, T-035) may read more.
- Not included: the plan-match gate (a GET of another route of the finding under an accepted plan is still refused), the declared-inputs gate, the create of the test's own record without derivation, the change of the test's own record by any sender, and the VER-009 sentence that would let a page showing the test's own stored record count as XSS proof. The baseline run supports the two write items more than the reads.

## Next steps

Steps 1 to 4 are done on branch `claude/youthful-lamport-056za0`, which holds `claude/compassionate-pasteur-kxqqdr` and adds the wording in `requirements.md` (VER-008, VER-047, VER-056) and `docs/specification.md`; the system prompt is 116 characters shorter than on `main`. Suite 3386 passed, 14 skipped; ruff clean. Measuring runs 50909924756 and 50913386612: results in the improvement log (Findings) and the design document. Pull request 46, merged into `main` on 2026-12-22 (merge commit `3492755`); with it the requirement wording of VER-008, VER-047 and VER-056 is confirmed.

1. Done: the maintainer merged pull request 46, so the free reads are kept. Recommended on 2026-12-21 and not answered: put the write side after the injection work.
2. If kept or extended, the next build by the evidence of both runs: a change of the test's own record by any sender, and the create of the own record without derivation. Both are features and need their requirement wording agreed (design document, Requirement drafts).
3. Measured in run 50913386612 (improvement log): T-050 and T-035 sent no unnamed read and confirmed; T-034 confirmed a second time with its read; T-081 stays undecided at the target's "already liked" answer. T-090 has no proof method and belongs in no selection.
4. Done: pull request 47 (merged, `08314dd`) removed the `prerequisite` flag from the three hints that still asked the agent for it; the field stays in the schema, set by the Verifier.
5. Done: the VER-008 change for the stored-XSS findings, full variant, pull request 50, merged on 2026-12-22 (`cdb4f56`); with it the wording of VER-008 is confirmed. On 2026-12-22 the maintainer asked to build the full variant on a feature branch, test it there with a run, and make sure it works generically and not only for Juice Shop.
   - The Verifier derives the one POST that stores the test's own record when the agent sends it or names it in a derivation whose cited step does not show it. It finds the declaration also below a prefix or a router mounted in another file (tests for Express, Flask, FastAPI, Django, Spring, ASP.NET, Gin). Routes a framework generates itself (Rails `resources`, Django REST routers) are not found.
   - Such a write sent as a signed-in identity is refused with a field the sign-in uses. A create that only a signed-in administrator may send with an e-mail address or password is refused with it.
   - Juice Shop, run 51017757576 (10m41s, USD 1.65), T-027, T-028, T-029, T-077 and the control T-030, compared with the full run on `main`: the write was derived and sent without a refused derivation for T-027 to T-029 and stored for T-028 and T-029. No verdict changed: the four stay undecided, T-030 confirmed again.
   - Second target, the PoC `e2e/pocs/stored-xss-board` (Flask), run 51017762359: the vulnerable variant confirmed in 49 s, the fixed one not.
   - After the runs only the origin the result names was corrected (the file with the most route declarations); tested offline, suite 3413 passed, 14 skipped, `ruff` clean.
   - What stops the findings next, each a feature that needs its requirement agreed (improvement log, Open problems, 2026-12-22): the proof browser gets no token in `localStorage`, so a single-page application does not show its logged-in pages (T-028, read from the source, not observed); content that appears only after a click (T-029); a failed create uses up the one own record (T-027); a write below an existing record (T-077).
   - The scan workflow verifies the newest published assessment, `20261222-054836_dev_dfc2caa8`. The finding numbers of the reference assessment (T-026, T-071, T-068, T-069, T-005) no longer fit there.
6. `graphify update .` is still to run where it is installed.

## Recommended order (2026-12-22; only item 0 is decided)

Pull requests 46, 47 and 48 are merged (`main` at `69c1b1c`). Asked what comes next, the order of items 1 to 3 was recommended.

0. Access control, decided by the maintainer on 2026-12-22: see "Start here" above.
1. Afterwards, by the evidence of Next steps 5: the login token in the proof browser's storage, then a second attempt after a failed create. Nothing is proposed in wording or built; each needs its requirement agreed first.
2. Finish the full run of 2026-12-22 (`20261222-054836_dev_dfc2caa8`): in 30 minutes it started 17 of 61 scheduled findings and left 44 at the time limit, so the state of the new assessment with the free reads is unknown, for injection too. State 2026-12-22, later: superseded by the full run above; its open findings were run afterwards (run 51060017535). The workflow cannot resume a verification, since its runner is discarded; it can select the open findings (`verify_findings`). The reference run took 100 minutes and USD 17.52 for everything. It needs the maintainer's go and a time limit. Recommended as the thing to do first where no code is to change.
3. Injection on a second target, before further tuning on Juice Shop ([injection-handover-2026-12-21.md](injection-handover-2026-12-21.md), Next steps). Every measurement so far comes from one target. It needs a target the maintainer is authorised to test.

Smaller open point: T-081, undecided in every run at the handler's "already liked" answer.

## Practical notes

- Checks: Python 3.12 venv in the session's scratchpad (`python3.12 -m venv`, `pip install --require-hashes -r requirements-dev.lock`, `pip install --no-deps --no-build-isolation -e .`); `ruff` is in `~/.local/bin`. The venv does not survive the session.
- Results of selective runs appear in appsec-analyzer-test under `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-<date>-<time>/`.

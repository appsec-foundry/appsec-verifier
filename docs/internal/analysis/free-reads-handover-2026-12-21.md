# Handover: free reads inside the envelope, build and measurement (2026-12-21, night)

A running handover for a fresh session, updated during the work. It continues [agent-rules-handover-2026-12-21.md](agent-rules-handover-2026-12-21.md). The design and its reasoning are in [proof-from-record-design-2026-12-21.md](proof-from-record-design-2026-12-21.md); conclusions go to the [improvement log](../improvement-log.md).

## What the maintainer wants

The maintainer's interest is points 1 and 2 of the direction: a narrow, fixed safety envelope the agent knows from the start (scope, methods, marker, only own records, limits), and free hand inside it, without plan forms. On 2026-12-21 the maintainer said, in this order: wait for the baseline run, then decide; then "does it not make sense to build the free reads once and measure"; then "ok, build it on a feature branch and then let us start a measuring run from it". So the build of the free reads and one measuring run are approved. The requirement wording is to be confirmed with the merge, not before. Asked to keep this handover current. On 2026-12-22 the maintainer asked to maintain this file continuously and directly on `main`, without a pull request for each update; that covers this file only, not code or other documents.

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
5. Built and measured, waiting for the maintainer's decision: the VER-008 change for the stored-XSS findings, full variant, on branch `claude/eager-pasteur-9vg915` (no pull request). On 2026-12-22 the maintainer asked to build the full variant on a feature branch, test it there with a run, and make sure it works generically and not only for Juice Shop. The wording of VER-008 is on the branch and is confirmed with the merge.
   - The Verifier derives the one POST that stores the test's own record when the agent sends it or names it in a derivation whose cited step does not show it. It finds the declaration also below a prefix or a router mounted in another file (tests for Express, Flask, FastAPI, Django, Spring, ASP.NET, Gin). Routes a framework generates itself (Rails `resources`, Django REST routers) are not found.
   - Such a write sent as a signed-in identity is refused with a field the sign-in uses. A create that only a signed-in administrator may send with an e-mail address or password is refused with it.
   - Juice Shop, run 51017757576 (10m41s, USD 1.65), T-027, T-028, T-029, T-077 and the control T-030, compared with the full run on `main`: the write was derived and sent without a refused derivation for T-027 to T-029 and stored for T-028 and T-029. No verdict changed: the four stay undecided, T-030 confirmed again.
   - Second target, the PoC `e2e/pocs/stored-xss-board` (Flask), run 51017762359: the vulnerable variant confirmed in 49 s, the fixed one not.
   - After the runs only the origin the result names was corrected (the file with the most route declarations); tested offline, suite 3413 passed, 14 skipped, `ruff` clean.
   - What stops the findings next, each a feature that needs its requirement agreed (improvement log on the branch, Open problems, 2026-12-22): the proof browser gets no token in `localStorage`, so a single-page application does not show its logged-in pages (T-028, read from the source, not observed); content that appears only after a click (T-029); a failed create uses up the one own record (T-027); a write below an existing record (T-077).
   - The scan workflow verifies the newest published assessment, `20261222-054836_dev_dfc2caa8`. The finding numbers of the reference assessment (T-026, T-071, T-068, T-069, T-005) no longer fit there.
6. `graphify update .` is still to run where it is installed.

## Recommended order (2026-12-22, proposed to the maintainer, not decided)

Pull requests 46, 47 and 48 are merged (`main` at `69c1b1c`). Asked what comes next, this order was recommended; the maintainer asked to have it recorded here and has not chosen yet.

1. Decide on the branch of Next steps 5: merge or discard. If it is kept, the next step by the evidence of its run is the token in the proof browser's storage, then the second attempt after a failed create.
2. Finish the full run of 2026-12-22 (`20261222-054836_dev_dfc2caa8`): in 30 minutes it started 17 of 61 scheduled findings and left 44 at the time limit, so the state of the new assessment with the free reads is unknown, for injection too. It is a run with `--resume` and a higher time limit; the reference run took 100 minutes and USD 17.52 for everything. It needs the maintainer's go and a time limit. Recommended as the thing to do first where no code is to change.
3. Injection on a second target, before further tuning on Juice Shop ([injection-handover-2026-12-21.md](injection-handover-2026-12-21.md), Next steps). Every measurement so far comes from one target. It needs a target the maintainer is authorised to test.

Smaller open point: T-081, undecided in every run at the handler's "already liked" answer.

## Practical notes

- Checks: Python 3.12 venv in the session's scratchpad (`python3.12 -m venv`, `pip install --require-hashes -r requirements-dev.lock`, `pip install --no-deps --no-build-isolation -e .`); `ruff` is in `~/.local/bin`. The venv does not survive the session.
- Results of selective runs appear in appsec-analyzer-test under `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-<date>-<time>/`.

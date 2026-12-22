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
5. Start here. The maintainer named the stored-XSS findings without a request variant as the next topic on 2026-12-22 (T-027, T-028, T-029 of the full run `20261222-054836_dev_dfc2caa8`, run on `main` with the free reads) and asked for a generic solution. The cause and a changed sentence for VER-008 are in the improvement log (Open problems, 2026-12-22): the create of the test's own record without derivation, the first of the two items under 2. Recommended: the full variant, a write the agent sends or names. The maintainer answered "ok"; confirm the wording before building. Nothing is built: the session that proposed it was stopped by a safety filter when it began the build and did not continue it. After the build, with the maintainer's go: T-026, T-071, T-068, T-069 and T-005 as control from the reference assessment, about 12 minutes. Still to find out: why T-029 stopped after 51 s on source searches.
   Read in the code on 2026-12-22 (`main` at `23b6603`), nothing built and no test run:
   - `derive_for_plan` in `agent/derivation.py` already does the derivation; only `_derive_for_plan` in `agent/controller.py` limits it to an injection plan with `observe_path`. The build extends the caller to a write sent with `http_request` and, in the full variant, to a `derive_request` whose cited step does not show the write. It finds only a route declared with its full literal path, not one below a mount or prefix.
   - The one create counts as sent whatever its status (`observe`), so T-027 cannot repeat it with a captcha after the 500. The change alone does not decide T-027.
   - The refusal of fields the sign-in uses (`_own_carrier`) covers injection plans only. A derived own-account write sent with `http_request` is not checked for them, although VER-008 excludes such a field. The gap exists today, and deriving automatically makes it easier to reach. A plain name check does not fit, since creating a user needs an email and a password. To be solved in the build, with a test of the refused case.
6. `graphify update .` is still to run where it is installed.

## Recommended order (2026-12-22, proposed to the maintainer, not decided)

Pull requests 46, 47 and 48 are merged (`main` at `69c1b1c`). Asked what comes next, this order was recommended; the maintainer asked to have it recorded here and has not chosen yet.

1. Build the VER-008 change for the stored-XSS findings in a fresh session (Next steps 5). It needs the maintainer's clear yes to the wording first and a go for the measuring run after the build. Whether a fresh session gets through the build is not known.
2. Finish the full run of 2026-12-22 (`20261222-054836_dev_dfc2caa8`): in 30 minutes it started 17 of 61 scheduled findings and left 44 at the time limit, so the state of the new assessment with the free reads is unknown, for injection too. It is a run with `--resume` and a higher time limit; the reference run took 100 minutes and USD 17.52 for everything. It needs the maintainer's go and a time limit. Recommended as the thing to do first where no code is to change.
3. Injection on a second target, before further tuning on Juice Shop ([injection-handover-2026-12-21.md](injection-handover-2026-12-21.md), Next steps). Every measurement so far comes from one target. It needs a target the maintainer is authorised to test.

Smaller open points: the cause of T-029's stop (needs the run's agent log, which is not published) and T-081, undecided in every run at the handler's "already liked" answer.

## Practical notes

- Checks: Python 3.12 venv in the session's scratchpad (`python3.12 -m venv`, `pip install --require-hashes -r requirements-dev.lock`, `pip install --no-deps --no-build-isolation -e .`); `ruff` is in `~/.local/bin`. The venv does not survive the session.
- Results of selective runs appear in appsec-analyzer-test under `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-<date>-<time>/`.

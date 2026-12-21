# Handover: free reads inside the envelope, build and measurement (2026-12-21, night)

A running handover for a fresh session, updated during the work. It continues [agent-rules-handover-2026-12-21.md](agent-rules-handover-2026-12-21.md). The design and its reasoning are in [proof-from-record-design-2026-12-21.md](proof-from-record-design-2026-12-21.md); conclusions go to the [improvement log](../improvement-log.md).

## What the maintainer wants

The maintainer's interest is points 1 and 2 of the direction: a narrow, fixed safety envelope the agent knows from the start (scope, methods, marker, only own records, limits), and free hand inside it, without plan forms. On 2026-12-21 the maintainer said, in this order: wait for the baseline run, then decide; then "does it not make sense to build the free reads once and measure"; then "ok, build it on a feature branch and then let us start a measuring run from it". So the build of the free reads and one measuring run are approved. The requirement wording is to be confirmed with the merge, not before. Asked to keep this handover current.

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

1. Done: suite and ruff pass. The maintainer wants to continue in a new session; start there with step 2.
2. Add the approved-for-build wording to `requirements.md` on the branch (design document, Requirement drafts: first replacement in VER-008, adjusted to "at most three as a privileged identity", and VER-047), update `docs/specification.md` and the controller docstring, state prompt lengths, commit and push.
3. Start the measuring run, approved by the maintainer with 12 minutes: `gh api -X POST repos/matthiasrohr/appsec-analyzer-test/actions/workflows/scan-suite.yml/dispatches -f ref=main -f 'inputs[target]=juice-shop-verify-browser' -f 'inputs[verify_minutes]=12' -f 'inputs[verify_findings]=T-005,T-090,T-034,T-068,T-058' -f 'inputs[verifier]=claude/compassionate-pasteur-kxqqdr'`. Check first that no run is in progress. Findings: T-005 and T-090 stopped at a page the finding does not name, T-034 at a record to anchor on, T-068 at the page that shows its stored record (expected to stay undecided, VER-009), T-058 is the control from the baseline (its `whoami` was refused).
4. Read the result: first whether unnamed reads were sent and how many decisions went into reading, then refusals, then verdicts. Record it in the improvement log and the design document.
5. Then the maintainer decides: keep, extend to the write side, or discard.

## Practical notes

- Checks: Python 3.12 venv in the session's scratchpad (`python3.12 -m venv`, `pip install --require-hashes -r requirements-dev.lock`, `pip install --no-deps --no-build-isolation -e .`); `ruff` is in `~/.local/bin`. The venv does not survive the session.
- Results of selective runs appear in appsec-analyzer-test under `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-<date>-<time>/`.

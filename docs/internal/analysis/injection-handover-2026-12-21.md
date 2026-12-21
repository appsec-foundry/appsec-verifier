# Handover: injection verification (2026-12-21)

For a fresh session continuing the injection work. Read this first, then [agent-latitude-2026-12-20.md](agent-latitude-2026-12-20.md) only where this file points to it. Update the State section as work proceeds.

## Priority

The maintainer set getting injection findings (SQL, NoSQL, code evaluation, template) to verify cleanly as the absolute focus on 2026-12-21. Other classes wait unless the maintainer says otherwise. Another session worked on access control in parallel (selective run of T-031, T-051, T-053, T-062, all undecided); point it here if it is still active.

## Where things are

- Branch `claude/wonderful-meitner-ssyb4s` in appsec-foundry/appsec-verifier holds this file, the broader handover and the improvement-log entries, with `claude/gracious-galileo-t2m8xg` merged into it. Neither is merged to `main`; check out the newer branch or merge it first.
- Workflow runs of `scan-suite.yml` in matthiasrohr/appsec-analyzer-test run one at a time. Start a run from one session only and only with the maintainer's go and a time limit (`AGENTS.md`, [experiments.md](../experiments.md)).
- Job logs: `gh api repos/matthiasrohr/appsec-analyzer-test/actions/runs/<run>/jobs --jq '.jobs[0].id'`, then `gh api repos/matthiasrohr/appsec-analyzer-test/actions/jobs/<job>/logs`; strip ANSI codes. Published results of a selective run: `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-<time>/` in appsec-analyzer-test. Artifacts with `agent-log.jsonl` cannot be downloaded from a cloud session (blob storage host refused).

## State

- Reference run `20261220-120639_dev_125e6e13` (before the target ran with `NODE_ENV=unsafe`): 11 injection findings tested, 3 confirmed. SQL 2 of 2 (T-006, T-007), NoSQL 1 of 4 (T-062; T-033, T-034, T-081 open), code evaluation and template 0 of 4 (T-008, T-035, T-049, T-050). Causes per finding: agent-latitude handover, section "Injection in the reference run".
- Measuring run 50741153757 (`juice-shop-verify-browser`, Verifier `main` without code change, target with `NODE_ENV=unsafe`, 16 minutes, USD 3.37 for 9 findings, 97 model calls, 96 requests): 4 confirmed, 1 shown without exploit, 4 undecided, against 2 confirmed of the same 9 in the reference. Published in appsec-analyzer-test under `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-20261221-061340/`.
- Per finding, reference then measuring run: T-006 confirmed, confirmed (engine error, 50 s). T-062 confirmed, confirmed (engine error, 62 s). T-033 undecided, confirmed (`&&` predicate, true answers the full review list, false an empty one, 78 s). T-034 undecided, confirmed (a real order id as anchor, then `&&` predicate, 165 s). T-049 undecided, shown without exploit (name-error form: known names 200, fresh unknown names 500; no computed result comes back, 103 s). T-008, T-050, T-035, T-081 undecided in both. The challenge flags that `NODE_ENV=unsafe` turns on explain the change for T-033, T-034 and, presumably, T-049 (its route is behind a challenge flag in the source too; not checked in the log).
- T-008 (138 s): the plan was accepted with `POST /profile` from an Analyzer variant, its controls went to the POST, whose answer is a 302; the evaluated result shows only on `GET /profile`, and a plan's controls go out once. Backs draft 1.
- T-050 (124 s) and T-035 (83 s): the expectation that they end like T-008 is disproved; they stop a step earlier. Their only request is `GET /profile`. The plan with `POST /profile` was refused (no matching route), and so was deriving it from the source (T-050: the cited step shows no POST to the path; T-035: a source search is no evidence). VER-008 admits as preparation only a request that creates a new record; setting a value in the test identity's own profile is an update, so draft 1 alone does not reach them. See draft 4.
- T-081 (102 s): new cause. The probe first went to a route the finding does not name, then a plan lacked its observation, then the error probe showed no engine error, then the write was refused because `id`, the only input, carries the operator and leaves no room for the marker (VER-014). The write would like reviews of other users, so the refusal protects; no change proposed.
- Plan refusals still cost steps: 15 refused steps over the 9 findings (control-character probe first, VER-054, for T-006, T-008, T-049; missing observation for T-034, T-081; route not the finding's for T-035, T-050, T-081; controls already sent twice for T-008). They cost steps; the verdicts above have other causes.

## Waiting for the maintainer

Four drafts. The maintainer approved 1 and 4 as worded on 2026-12-21; both are in `requirements.md` (VER-011, VER-008) and implemented on `claude/wonderful-meitner-ssyb4s` (`observe_path` in the plan; the derived own-account POST may carry the controls of such a plan). 2 and 3 are not approved. Full wording with risks, model cost and simpler variants of 1 to 3: agent-latitude handover, section "Drafts"; of 4: below.

1. VER-011: an experiment may name an observing GET that the Verifier sends after each control as the same identity; the proof applies to its answers. Closes the gap T-008 shows. Simpler variant: only a GET on the same path.
2. VER-054: the Verifier runs the control-character probe itself before the first other experiment on an input instead of refusing the plan. Saves a step per input.
3. VER-079: with `--log-reasoning` the console also shows each accepted experiment (input, form, observation, control classes) and names the rule behind each refusal. Simpler variant without a requirement: the suite passes `--verbose`.
4. VER-008, prompted by T-035 and T-050 in run 50741153757, as a change to "Such a request creates a new record and names no existing one": "Such a request creates a new record and names no existing one, or changes a field of the test identity's own account that the finding's weakness stores and that the sign-in does not use." Together with draft 1, `POST /profile` could then carry the controls and `GET /profile` observe them. Risks: the test account keeps the last control value in that field after the run (VER-014 marks it), which later findings as the same identity see; a field used for sign-in, such as email or password, is excluded so the session survives. In safe mode nothing is sent, as for any write. Model cost: none in the prompt if the route is offered in the finding's plan; the route check is in code. Simpler variant: only the field the finding's evidence names.

The maintainer's direction: more planning room for the agent rather than one proof form per weakness, with the proof still checked in code (VER-009 to VER-013).

## Next steps

1. Done 2026-12-21: run 50741153757 compared and recorded above and in the improvement log; T-035 and T-050 disproved the expectation (draft 4); T-081 and T-049 read; T-033 explained by the flag.
2. Done 2026-12-21: drafts 1 and 4 approved, added to `requirements.md` and implemented with offline tests (`tests/test_observing_request.py`). The injection system prompt grew by 380 characters per call (22,477 to 22,857 in safe mode).
3. Measure drafts 1 and 4 with a selective run on T-008, T-035 and T-050 with the `verifier` input set to the branch (maintainer's limit: 15 minutes, USD 5), and record the result here and in the improvement log. Then decide the merge.
4. Drafts 2 and 3 still wait for the maintainer.

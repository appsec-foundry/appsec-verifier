# Handover: injection verification (2026-12-21)

For a fresh session continuing the injection work. Read this first, then [agent-latitude-2026-12-20.md](agent-latitude-2026-12-20.md) only where this file points to it. Update the State section as work proceeds.

## Priority

The maintainer set getting injection findings (SQL, NoSQL, code evaluation, template) to verify cleanly as the absolute focus on 2026-12-21. Other classes wait unless the maintainer says otherwise. Another session worked on access control in parallel (selective run of T-031, T-051, T-053, T-062, all undecided); point it here if it is still active.

## Where things are

- Branch `claude/gracious-galileo-t2m8xg` in appsec-foundry/appsec-verifier holds this file, the broader handover and the priority entry in the improvement log. It is not merged to `main`; check it out or merge it first.
- Workflow runs of `scan-suite.yml` in matthiasrohr/appsec-analyzer-test run one at a time. Start a run from one session only and only with the maintainer's go and a time limit (`AGENTS.md`, [experiments.md](../experiments.md)).
- Job logs: `gh api repos/matthiasrohr/appsec-analyzer-test/actions/runs/<run>/jobs --jq '.jobs[0].id'`, then `gh api repos/matthiasrohr/appsec-analyzer-test/actions/jobs/<job>/logs`; strip ANSI codes. Published results of a selective run: `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-<time>/` in appsec-analyzer-test. Artifacts with `agent-log.jsonl` cannot be downloaded from a cloud session (blob storage host refused).

## State

- Reference run `20261220-120639_dev_125e6e13` (before the target ran with `NODE_ENV=unsafe`): 11 injection findings tested, 3 confirmed. SQL 2 of 2 (T-006, T-007), NoSQL 1 of 4 (T-062; T-033, T-034, T-081 open), code evaluation and template 0 of 4 (T-008, T-035, T-049, T-050). Causes per finding: agent-latitude handover, section "Injection in the reference run".
- Running at hand-over: workflow run 50741153757, `juice-shop-verify-browser`, 30 minutes, findings T-006, T-008, T-033, T-034, T-035, T-049, T-050, T-062, T-081, Verifier `main` without code change. It measures what `NODE_ENV=unsafe` changed. A scheduled check in the session that started it may report it; otherwise read the job log and the published result.
- Interim from its live log (07:23, 4 of 9 findings done): T-034 verified (undecided in the reference: the disabled challenge flag, not the `&&` rule, blocked it); T-062 verified (control holds); T-081 undecided (first a probe on a route the finding does not name was refused, then a plan without a declared observation, then no signal); T-008 blocked: the eval sink is set with `POST /profile` and its result shows only on `GET /profile`, the experiment's controls went to the POST, whose answer is a redirect, and the proof reads only the answer of the request that carries the input. T-035 and T-050 use the same sink in `routes/userProfile.ts` and are expected to end the same way; check.
- Plan refusals still cost one or two steps per injection finding (control-character probe first, VER-054; missing observation; prefix pattern). They cost steps, rarely verdicts.

## Waiting for the maintainer

Three drafts, shown to the maintainer, not approved, not in `requirements.md`. Full wording with risks, model cost and simpler variants: agent-latitude handover, section "Drafts".

1. VER-011: an experiment may name an observing GET that the Verifier sends after each control as the same identity; the proof applies to its answers. Closes the gap T-008 shows. Simpler variant: only a GET on the same path.
2. VER-054: the Verifier runs the control-character probe itself before the first other experiment on an input instead of refusing the plan. Saves a step per input.
3. VER-079: with `--log-reasoning` the console also shows each accepted experiment (input, form, observation, control classes) and names the rule behind each refusal. Simpler variant without a requirement: the suite passes `--verbose`.

The maintainer's direction: more planning room for the agent rather than one proof form per weakness, with the proof still checked in code (VER-009 to VER-013).

## Next steps

1. When run 50741153757 has finished: compare each of the 9 findings with the reference, record verdict, cause, cost and time in State above and as one entry in the improvement log (Findings).
2. Confirm or disprove the expectation for T-035 and T-050 (observation only on the following GET). If confirmed, it backs draft 1.
3. Read T-081 and T-049 in the log for the cause before proposing anything for them. T-033: check whether the flag also explains it, as for T-034; the OR-predicate idea in the improvement log stays open only if T-033 still fails for lack of a matching record.
4. After the maintainer approves a draft: add it to `requirements.md`, then implement only if asked, with tests for the refused case, and measure it with a selective run on the findings it concerns, before the merge with the `verifier` input of `scan-suite.yml`.

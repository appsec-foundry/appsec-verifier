# Handover: how much room the test agent needs (2026-12-20)

A running handover, updated during the work so a fresh session can continue. Newest state first in "State"; the analysis below grows as data is read. Conclusions that hold go to [improvement-log.md](../improvement-log.md) when the work ends.

## Goal

The maintainer wants the test agent to get the test and decision room it needs, instead of fixing one refusing rule per run. Before proposing a requirement, count from published runs which rules refused which steps, whether they concern reads, writes, pages or plans, and whether the agent gave up afterwards. Then propose one principle (a change to VER-008 and VER-047, possibly VER-009) instead of single exceptions.

## State

- 2026-12-20: Analysis started. Data source decided (see Sources). First run evaluated: the stopped run with the reasoning log (workflow run 50658628521, 16 findings). Next: classify its refusals (below, done), then read the rationales of the reference run (55 tested findings) for the stop reasons, since its console shows no refusals.
- Done before: own-record POST may name body fields (appsec-verifier pull request 39, merged); its measuring run (workflow run 50671984111) showed the next block, no page to render the stored record (improvement log, Findings). A draft for that page as a sentence in VER-008 was shown to the maintainer and put on hold in favour of this analysis; it is in "Drafts" below.
- Selective runs and the `verifier` input of `scan-suite.yml`: appsec-analyzer-test pull request 13 and appsec-verifier pull request 40, both merged; procedure in [experiments.md](../experiments.md).

## Sources and how to read them

- Job logs of `scan-suite.yml` runs in matthiasrohr/appsec-analyzer-test: `gh api repos/matthiasrohr/appsec-analyzer-test/actions/runs/<run>/jobs --jq '.jobs[0].id'`, then `gh api repos/matthiasrohr/appsec-analyzer-test/actions/jobs/<job>/logs`. Strip ANSI codes and the timestamp column. Refused steps show as `→ failed` with `error:` and `why:` lines only in runs with the reasoning log (VER-079): 50658628521, 50669723482, 50670593176, 50670982639, 50671984111. The earlier full runs (50622791143 is the reference run `20261220-120639_dev_125e6e13`, 50599754972) print no refusals.
- Workflow artifacts with `agent-log.jsonl` (every action and refusal) cannot be downloaded from a cloud session: the download redirects to `*.blob.core.windows.net`, which the session's network refuses. A session on the maintainer's machine could fetch them with `gh run download <run>`.
- Published results in `results/juice-shop/standard/<run>/`: `verification-*.yaml` holds per result the verdict, `rationale`, `observations` and `limits_hit`; no refusals.

## Analysis

### Run 50658628521 (reasoning log, stopped after 16 findings)

Verdicts from the progress lines: 5 verified (T-006, T-035, T-043, T-045, T-049), 10 undecided; T-013 has no verdict line in the log, T-014 was still running when the run was stopped. 29 refused steps over 14 findings; T-049, T-089 and T-092 had none.

| Kind | Rule that refused | Findings | Agent gave up afterwards |
| --- | --- | --- | --- |
| Plan form | prefix pattern of `sql_marker`, `{{expression}}` placeholder, missing `baseline` or `observation`, NoSQL engine-error needs JSON | T-006, T-035, T-043, T-044, T-045, T-014 | no for T-006, T-035, T-043, T-045 (verified after); T-014 stopped with the run |
| Plan order | control-character probe first (VER-054) | T-006, T-035, T-013, T-045, T-014 | no (costs a step each) |
| Plan form | template without `||` (OR predicate) | T-044 | yes |
| Plan precondition | login bypass needs operator-declared `auth_checks` | T-013 | verdict not in the log |
| Write, other file | POST/PUT that stores the payload is no route of the finding (`/api/Users`, `/rest/products/1/reviews`, `/api/Products`) | T-047, T-048, T-099, T-144 | yes, all four |
| Derivation | search result cited instead of a `read_source` step; source file not the finding's evidence | T-047, T-048, T-099, T-144 | yes |
| Page or read | browser or GET of a route the finding does not name (`/#/…` pages) | T-005, T-090 | yes |
| Scope | encoded separator in the path (`%2F`) | T-091 | yes |
| Prerequisite | runtime prerequisite cites a source read | T-091 | yes |

Reading (assumed, to check against more runs): plan-form and plan-order refusals cost steps but rarely stop a finding; the agent corrects them. Every stop after a refusal concerns either a write in another file (stored payloads; addressed for one creating POST by VER-008 and pull request 39), a page the finding does not name (the readback page), or a single rule (OR predicate, `auth_checks`, encoded separator). No stop came from a refused plain read of an API route.

## Drafts (not approved)

- Readback page, as a sentence in VER-008: "Where a finding's test created its own record and its weakness shows where stored data is rendered, the browser may also open pages of the application that display such records, also where a file other than the finding's declares them, to observe whether the stored marker executes (VER-009). Such a page is a browser route the source declares, opened with GET only, at most three per finding; scripts on it send no write, whatever the mode." Risk found: in intrusive mode the proof browser lets page scripts send writes through the guarded client (`tools/browser.py` `answer()` aborts them only in safe or read-only mode), so such a page would need read-only.

## Open questions

- Is the pattern above the same in the reference run's 42 inconclusive results? Read their `rationale` and `limits_hit`.
- How many access-control findings stop on a write to a record the Verifier did not create (improvement log: about 13 of 32)? That is the other large block and is not about reads.

# Improvement log

A running record of what runs and analyses have shown about the Verifier and what could make it better. It keeps a later session from repeating an analysis or a rejected idea. The dated documents in [analysis/](analysis/) hold the detail of one analysis or handoff; this file holds the conclusions and their state.

## How to use it

- Read it before analysing a run, proposing an improvement or starting a measurement. If an entry answers the question, use it and say so.
- Add an entry when a session ends with a finding, an open problem, an idea or a decision that a later session would need. Change an entry's state in place when it is resolved or disproved; do not delete it.
- One entry is one list item on one line: the date, a short label in bold, what is known, and the source (a run, a document in `analysis/`, a pull request or a VER-ID). Mark what is measured and what is assumed. Newest entry first within its section.
- An entry is no requirement and no approval. A feature still starts with an agreed requirement (see `AGENTS.md`).
- Name no credentials. Targets are named only as far as the finding depends on them.

## Open problems

- 2026-12-20 **Single fixes do not raise the confirmation rate; the two large blocks need a decision.** Findings without a proof method and access-control findings that need a write on a record the Verifier did not create make up most of what stays unconfirmed (see Findings). Each was left out on purpose (see Decided or rejected). Whether to add proof classes, to allow such writes, or to accept the present ceiling of roughly 15 to 20 confirmations on the reference target is open. The ceiling is an estimate, not measured.
- 2026-12-20 **Effect of VER-078, VER-079 and the unsafe Juice Shop target is unmeasured.** All three were verified by tests only. One acceptance run against Juice Shop is needed to see the change in verdicts, run time and cost. Source: appsec-verifier pull requests 32 and 33, appsec-analyzer-test pull requests 9 and 10.
- 2026-12-20 **Write proofs still flip between runs.** VER-078 moves read comparisons into code; a finding whose proof needs a write, such as a changed review, still depends on the agent's plan and citation. Source: comparison of eight Juice Shop runs in appsec-analyzer-test `results/juice-shop/`.
- 2026-12-20 **Most untested findings have no proof method.** In the reference run 51 of 55 untested findings ended with "no supported proof method" for their CWE, 19 of them with request variants from the Analyzer. Source: run `20261220-120639_dev_125e6e13`, appsec-analyzer-test `docs/handover-referenzlauf-20261220.md`.
- 2026-12-20 **Cost of the reasoning log is unknown.** `--log-reasoning` adds model output to every step; the suite in appsec-analyzer-test turns it on. Measure time and cost per finding in the next run and decide whether it stays on by default there.

## Findings

- 2026-12-20 **A finding that needs its own stored record cannot be tested when another file declares the storing request.** In the first run with the reasoning log, stopped by the maintainer after 15 finished findings (5 confirmed, 10 undecided), 6 of the 10 undecided were XSS findings whose payload must be stored first. The agent found the storing request in the source and was refused: the route is not the finding's, and after the refusal's hint to read the declaring file and cite it, that file is not the finding's evidence. The hint leads nowhere and costs two steps. The revision of VER-008 of this date allows such a request; it is not implemented. Of the other four, one was refused an OR predicate, one an encoded separator in the path, two show no refusal. Source: job log of workflow run 50658628521 in appsec-analyzer-test, Verifier `32adc8fd`.
- 2026-12-20 **The confirmation rate per tested finding has not moved in two weeks.** Eight runs with Verifier `3c9d039b` to `bfa5db36` confirmed 4 of 15, 3 of 11, 6 of 18, 6 of 16, 5 of 19, 5 of 17 and 6 of 18 tested findings at 30 minutes and 13 of 55 at 100 minutes, between 24 and 37 %. At 30 minutes a run tests 11 to 19 of 50 to 81 testable findings, one at a time at about 107 s each, so a change that reaches other findings showed in no run. Measured from `verification-juice-shop-standard.yaml` of the runs in appsec-analyzer-test `results/juice-shop/standard/`.
- 2026-12-20 **Unconfirmed findings have three stacked causes, not one defect.** In the reference run 51 of 110 findings have no proof method. About 13 of the 32 access-control findings name only a write (delete, create for another account, change an existing record); none was confirmed and 10 of their results ended by stagnation after refused plans. The rest is a tail: in 9 results the agent claimed the weakness and the proof check refused the form (a read of another account's record that an anonymous request is denied; an answer that changes between requests is never identical), 7 findings were disabled in the target, 5 were broader than what the target exposes, 4 need a capability the Verifier lacks. Stagnation and refused claims are measured from `limits_hit` and `proof.claimed`; the count of write-only findings is read by hand from the test plan, the other groups from the rationale texts.
- 2026-12-20 **The assessment varies between runs by more than one fix reaches.** The eight runs have 110 to 144 findings with new numbers each time; the fixes so far each reached 1 to 4 findings. A before and after comparison of two runs cannot show such a fix; compare by file, line and CWE on one recorded assessment.
- 2026-12-20 **The time limit, not the proof logic, explained most of the gain of the reference run.** It confirmed 13 findings, with 42 inconclusive and 55 untested. At the earlier limit of 30 minutes the same run had confirmed 5; the run before it confirmed 6. Measured from the run's timings.
- 2026-12-20 **Across eight runs most findings are stable.** 3 findings were confirmed in every run, 21 in none, 5 in some. Three of the changing ones flipped because the agent named the wrong access-control comparison or cited the wrong steps, not because the target answered differently. VER-078 addresses those for reads.
- 2026-12-20 **The Juice Shop image disables 18 challenges when it runs in Docker.** Findings on those code paths could not reproduce whatever the Verifier did. With `NODE_ENV=unsafe` none is disabled; checked against the pinned image. Fixed in appsec-analyzer-test pull request 9.
- 2026-12-20 **An operator's access policy counted a denied role that used the allowed role's session.** It showed once the Verifier sent an additional account itself. The policy check requires an independent identity since VER-078.
- 2026-12-20 **The console showed what the agent attempted for rule refusals, but not for proposals the step contract refused, and cut every reason to 160 characters.** Addressed by VER-079.

## Ideas

- 2026-12-20 **State the result against the testable findings.** 13 of 59 testable findings reads differently from 13 of 123 results, and the count without a proof method is a property of the assessment, not of the run. Not proposed as a requirement yet.
- 2026-12-20 **Compare several runs in one command.** Finding which verdicts flip between runs needed ad-hoc scripts over the published results. `analyze-run` reads one run; a comparison over several would answer "is this finding unstable" directly. Not proposed as a requirement yet.
- 2026-12-20 **Proof forms for writes that need no agent choice.** As VER-078 does for reads, the Verifier could send the comparison of a write proof itself once the agent names the request and the record. Needs a requirement, and care with VER-014 and VER-052.

## Decided or rejected

- 2026-12-20 **Extending the CWE catalogue is no cheap lever.** Classes such as mass assignment need write proof forms that do not exist; adding the CWE alone gives no proof. An earlier estimate that existing proof forms would cover them was wrong.
- 2026-12-20 **No identity comparison for an IDOR on one concrete path.** It would reach 4 findings of the reference run, 2 of them without it as well, and a record of one account has no second record to contrast. Left out of VER-078.
- 2026-12-20 **No capture of the model's internal thinking.** It depends on the model host and is unfiltered. VER-079 asks the agent for a written reasoning instead.
- 2026-12-20 **`analyze-run` shows log text only with `--reasons`.** Its default output stays free of arguments, log text and target details so it can be shared.
- 2026-12-20 **The agent log is not published by the test suite.** appsec-analyzer-test keeps `agent-log.jsonl` in its run directory and the workflow artifact; `results/` gets the console log and the run analysis.
- 2026-12-20 **No new measurement where existing runs answer the question.** The eight published runs answered whether verdicts are stable; check `results/` in appsec-analyzer-test before asking for a run.

# Measurement: why the variants of a current Juice Shop run end inconclusive (2026-12-09)

Follows `inconclusive-results-2026-12-08.md`, whose proposals assumed that most inconclusive variants end at the step bound. Measured offline with `tests/tools/inconclusive_causes.py` on the maintainer's run of 2026-12-09 (Verifier 8e407b4e, after PR #3; safe mode; `claude` profile, Sonnet 5.5; cost limit $10; identities account-1 and account-2, no admin account; 66 results, 4 confirmed, 5 inconclusive, 57 not attempted; $6.55 of model calls in the action log). No target or model was contacted for this analysis. One run with five undecided variants is a small sample; the conclusions below hold for this run and need a second run, preferably intrusive and with an admin account, before they are generalised.

## Causes

All five inconclusive variants ended at the proof check, none at the step bound, by stagnation, at the cost share, at the time limit or in safe mode.

| Variant | Class | Decisions | Plan at | Reads | Refused | Proof feedback | Verdict refused | What the check said last | Cause |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| T-037 v1 | injection | 9 | 2 | 0 | 0 | 2 | not-reproducible | the cited experiment of step 26 (a timing plan) has no true and false controls | negative verdict cites steps the check does not take |
| T-038 v1 | injection | 12 | 7 | 1 | 1 | 2 | not-reproducible | step 5 precedes every plan (the same feedback twice) | negative verdict cites steps the check does not take, and one declared context only |
| T-038 v2 | injection | 12 | 4 | 4 | 1 | 2 | not-reproducible | true and false controls answer differently, so no negative result | the evidence does not support a negative; correctly undecided |
| T-054 v1 | access control | 10 | 8 | 0 | 1 | 2 | confirmed | a privileged comparison needs a privileged account | prerequisite: the run had no admin account |
| T-058 v1 | access control | 12 | 1 | 3 | 2 | 1 | confirmed | cite account-1's read of its own record | prerequisite: no owner anchor (`whoami` answers an empty user, handover task 8); the step bound also cut the second repair |

Decisions are model decisions of the agent loop; reads are `read_context`, `read_source`, `read_response`, `check_prerequisite` and similar; plan at is the decision of the first accepted plan. T-038 v1's first step was a model refusal (`model_refused`, cyber) that technical QA restarted (handover task 14); it cost one decision and the QA call.

Grouped: 3 of 5 are injection negative verdicts the check refused, 2 of 5 are access-control proofs without a prerequisite the code can supply. Of the three negatives, T-037 and T-038 v1 were refused for which steps they cited, not for what the target answered; T-038 v2 was refused for what the target answered.

## What the proposals of 2026-12-08 would have changed in this run

| Measure | Variants affected | Variants rescued | Added model cost |
| --- | --- | --- | --- |
| a) Read allowance of about six outside the step bound, prompt "plan first" | T-038 v1 (+1 decision), T-038 v2 (+4), T-058 (+3) | none: T-038 v2 has no negative to prove, T-058 has no owner anchor, T-038 v1 still repeats the same citation | up to 8 more decisions in this run, about $0.70 at the run's $0.09 per decision |
| b) Second attempt with a code-built summary | all 5 are eligible (rejected proof) | at most T-037 and T-038 v1, and only if the summary names the steps a negative may cite, which the first attempt's feedback can do itself | about 2/3 of the first attempt per variant at a bound of 8: about $3.10 for this run, +47 % on the run's $6.55 |
| c) Cost share by number of variants | none hit the share; T-038 used $2.23 of $2.50 for two variants | none | none |
| d) QA follow-ups that cost steps no proof uses | QA asked in 4 of 5; one unused step in T-054; T-038 v1's 7 steps after QA are the restarted test itself | none | QA's review calls are part of the cost: for T-038 v1 $0.44 of $1.20 |

None of a to d rescues a variant of this run. The measurement of 2026-11-22 (65 of 243 variants at the step bound) came from runs before the step reserve of an accepted plan (VER-015) and before PR #3; this run shows no variant at the step bound.

## Where the levers are in this run

1. **The proof feedback for an injection's negative verdict names one condition at a time.** `_injection_negative` in `agent/proof.py` returns the first failing condition: a cited step before any plan, a cited non-request, an experiment of the wrong kind, fewer than two declared contexts. A variant gets two repairs (VER-043, `repairs < 2`), so a negative that misses two conditions cannot be repaired, and a message without the steps to cite is repeated unchanged (T-038 v1). The code knows which steps a negative may cite: the answered requests of the accepted boolean experiments, and how many contexts are declared. Naming them at once, as `needs` does for access control since a3c8229, restores what VER-043 already promises ("the agent is told which step is missing or must be repeated"). It is a fix, not a feature. Expected effect here: T-037 cited two boolean contexts (plans at steps 2 and 14, every control 200 with the same 30-byte answer) together with step 1 and a timing plan; cited without them it may be accepted as not reproducible, which depends on the observation its plans selected and cannot be checked from the log. T-038 v1 would still need a second context. Cost: one line in the proof feedback when a negative is refused, no prompt text.
2. **Access-control prerequisites the run lacks.** T-054 needs an admin account (`--admin-account`), an option of the run; the report already says so. T-058 needs an owner anchor; handover tasks 8 (a session some applications read from a cookie) and 9 (records without an anchor) are the open causes and change credential use, so they need a requirement first.
3. **Presentation of an inconclusive verdict.** Four of the five variants spent a decision and a model call on `presentation_request` after an inconclusive verdict that cites steps (VER-059). It rescues nothing and costs about $0.08 to $0.13 per variant; whether an inconclusive verdict needs a presentation is a separate question for VER-059.

## Not measured

Whether the findings are exploitable on this Juice Shop instance (several NoSQL paths depend on the application's challenge settings); intrusive runs; runs with an admin account; other targets. The DVWA runs of 2026-11-13 to 2026-11-15 predate the step reserve and PR #3 and were not used.

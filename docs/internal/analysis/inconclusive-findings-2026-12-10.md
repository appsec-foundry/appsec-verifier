# Findings: why results stay inconclusive, and where to go next (2026-12-10)

A standalone summary of four Juice Shop runs measured on 2026-12-10, to continue from. The full per-run measurements and the step-by-step evidence are in `inconclusive-causes-juice-2026-12-09.md` and `inconclusive-causes-handover-2026-12-09.md` on branch `claude/tender-wright-7hm35y` (pull request #6); earlier context in `inconclusive-results-2026-12-08.md` and `inconclusive-causes-juice-2026-12-09.md` on main.

## Goal and guardrails

The goal is fewer inconclusive results through a better agent, not by raising budgets.

- Fix the cause, not the case: no routes, fields or findings of one target go into code.
- Never loosen a code-checked proof, scope rule, budget or write lock.
- New behaviour gets VER wording first and waits for approval; one change at a time, with its model cost.
- Tests run offline with fakes; the operator runs targets and real model calls.
- Never commit run directories or credentials; leave ENGINE_VERSION and INTERFACE_VERSION alone.
- Run `graphify update .` locally after code changes.

## The runs

All on the same Juice Shop assessment (`20261209-175251`), safe mode, `claude` profile (Sonnet 5.5), accounts jim and bender, admin account admin.

| Run | Verifier | Limit | Result | Cost |
| --- | --- | --- | --- | --- |
| T-037 a (`--only T-037`) | d213dcd8 | $3 | inconclusive: the finding's share ($0.75, 25 % of the limit) ran out before a second context | $0.79 |
| T-037 b (`--only T-037`) | d213dcd8 | $10 | not reproducible, proof checked: the prompt's new quoted example was accepted, `negative_ready` named the steps, the agent cited them | $1.27 |
| full 1 | d213dcd8 | $10 | 8 confirmed, 1 not reproducible, 17 inconclusive (10 of them a budget stop the report mislabelled), 108 not attempted | $9.99 |
| full 2 | e24fd826 | $10, raised to $40 | 9 confirmed, 17 inconclusive, 108 not attempted; every testable variant ran | $15.15 |

The 108 not attempted are the same in both full runs and are not a budget effect: no proof method for the CWE, safe mode, no proof browser or a scope prerequisite. A targeted run needs `--cost-limit 10` or more, or the finding's share is too small to finish.

## What changed (pull request #6)

| Change | Requirement | Effect seen in full run 2 |
| --- | --- | --- |
| A `claude` call stopped at all that is left of the cost limit (`budget_exhausted`) is the cost limit, not a failed model call | VER-015 | the run asked for a higher limit instead of ending ten variants inconclusive |
| The first row of the findings under test shows `running` in the ID column | VER-026 | the block no longer reads as part of the log entry above |
| Console and report name the fallback model that answered after a refusal (`meta.model_calls`, `meta.model_fallbacks`) | VER-017 | `92 of 275 model calls answered by claude-sonnet-5 after a refusal (cyber)` |
| A failed comparison without credentials whose anonymous answer had content names the `test_resources` entry with `anonymous_only: true` | VER-057 | T-109 and T-114 carry the hint |

From #4 (already on main): `negative_ready` for injection negatives (VER-043) and the CWE-943 prompt examples for baseline 1 (VER-011). They work when the agent declares the second context; whether it does varies from run to run (T-037 checked negative in 2 of 3 runs, T-122 in 1 of 3).

None of these changes the number of verdicts much: they make the report say what happened.

## Causes of the remaining inconclusive results

From full run 2, every variant ran to its end.

| Cause | Variants | Lever | Certainty |
| --- | --- | --- | --- |
| Model refusal (`cyber`) | T-037, T-131 ended at a refusal no fallback answered; 92 of 275 calls, nearly every injection call, were answered by Sonnet 5 instead of Sonnet 5.5 | the account's access for authorised security testing, with the provider; not code. Rewording prompts to pass the safety check is not an option | high: both full runs show it, and it makes injection results vary between runs |
| Target behaviour | T-038 v1/v2 (the route echoes the id sanitised), T-044 (the readable file is a public key), T-033 and T-039 (a challenge setting gates the sink; v2 needs a write) | none in code; the verdict is correct or needs intrusive mode | high |
| Changing answer anyone can read | T-109, T-114 (`/metrics` counters) | operator: a `test_resources` entry with `anonymous_only: true`, a stable text such as a metric name, `restriction` and `source` | high: VER-057 states it; the report now names it |
| No own-record anchor | T-058, T-130, T-135 | partly the agent (T-058 had the ids in its own `/api/Users` read), partly the target (T-135's accounts own no complaint, creating one is a write), partly the session: Juice Shop's `/rest/user/whoami` reads the `token` cookie while the Verifier sends a header (handover task 8 of 2026-11-22) | medium: a cookie rule would help at most T-058 and perhaps T-130 |
| Second injection context not declared | T-122 (stagnation after three experiments) | agent behaviour; varies between runs | medium |
| Other | T-129 (cited a step that is not a request), T-137 (QA left the intended restriction open), T-128 (needs two accounts whose e-mails collide after masking), T-033 v1 (run time limit) | none proposed | — |

## Next steps, in this order

1. **Model refusals, outside the code.** Ask the provider whether the account can be enabled for authorised security testing. Until then injection results vary with refusals, and agent changes are hard to measure. The report's `Fallback model` line shows the share in each run.
2. **A second target before more code.** Four runs on one application have found mostly causes bound to that application; more code for them would fit one case. Run the same measurement on `VulnerableSpringApp3` (Spring Boot; assessment in `/home/mrohr/assessments/VulnerableSpringApp3`) or DVWA, with `--cost-limit 10`, and measure with `python tests/tools/inconclusive_causes.py RUN_DIR`. Change code only for a cause both targets show.
3. **Held until a second target shows the same pattern:**
   - a session cookie for token logins (T-058, T-130; changes credential use for every target, needs a requirement);
   - a note after several orientation steps without a request (T-038 in the run of 2026-12-09; saves decisions, rescues no verdict);
   - technical QA cost: $0.26 to $0.46 per finding for questions that changed no verdict in the T-037 runs;
   - `presentation_request` after a negative or inconclusive verdict (about $0.10 per variant, VER-059).

## How to measure a run

Install the branch or main with `pipx runpip appsec-verifier install --force-reinstall --no-deps --no-cache-dir "git+https://github.com/appsec-foundry/appsec-verifier.git@BRANCH"` and check `appsec-verifier --version`. Run `appsec-verifier verify` with `--assessment`, `--url`, `--source`, `--account USER=ENVVAR` (twice), `--admin-account USER=ENVVAR`, `--profile claude`, `--cost-limit 10` and `--output DIR`; placeholders in the command must not keep angle brackets, which the shell reads as a redirection. Then measure `DIR` with `python tests/tools/inconclusive_causes.py DIR [--all] [--json]`; a run stopped with Ctrl-C is read from `agent-log.jsonl` alone. For the model's share, read `meta.model_fallbacks` in `verification.yaml` or the `fallback_model` entries in `agent-log.jsonl`.

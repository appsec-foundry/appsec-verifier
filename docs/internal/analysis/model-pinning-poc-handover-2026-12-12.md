# Handover: PoC — does pinning the model to claude-sonnet-5 improve results and cut cost? (2026-12-12)

This handover lets a fresh session run one clean A/B proof of concept and nothing else. Background is the
intrusive-run handover `juice-intrusive-handover-2026-12-12.md` (item 6, model refusals) and the measurements in
`inconclusive-findings-2026-12-10.md`. Read this file first; the A/B is self-contained.

## Goal

Decide, with a measurement rather than an estimate, whether running the `claude` profile with
`--model claude-sonnet-5` instead of the default `claude-sonnet-5-5`:

1. **cuts cost**, and
2. **keeps or improves result quality** (confirmed findings),

on the Juice Shop target. Nothing else is in scope for this PoC: no cookie-session change, no new behaviour, no
code.

## Why we suspect it (evidence from the run of 2026-12-12 06:22, 30 findings)

The uploaded `verification.yaml` / `agent-log.jsonl` of that run (operator's machine; not in the repo) showed:

- `meta.model`: `claude-sonnet-5-5`, profile `claude`.
- **326 model calls, 293 of them fell back** to `claude-sonnet-5` with `refusal_category: cyber` — the primary model
  refused ~90 % of the intrusive planning prompts and the Claude CLI's own fallback answered. The Verifier only
  records this (VER-017); it does not choose the fallback.
- **Total cost ≈ $40.66** (sum of per-step `model[].usd`). The 293 fallback calls were **$39.43 (97 %)**; the 30
  calls the primary answered directly were **$1.23**.
- Per call: clean $0.041 vs fallback $0.135 (3.3×). Driver: the prompt cache is per model, so every switch to the
  fallback rebuilds the context (fallback ~19k cache-creation tokens/call vs ~8k for a clean call;
  run totals cache-creation 5.85M > cache-read 3.8M).
- Result: **0 confirmed of 30** (26 inconclusive, 4 not attempted). Many inconclusive rationales are
  tooling/model blockers (refused plans, budget exhausted), not security signal.
- The run was bounded by **time** (06:22–07:51, ~89 min, limit 5400 s; 5 findings `limits_hit: time`), not by the
  cost limit (that was 100 USD with raises 40→80→100, unspent beyond ~$40).

Hypothesis: `claude-sonnet-5` is already the model doing ~90 % of the work via fallback. Making it the primary
removes the refuse-then-fallback double path and the per-step cache rebuild, so cost should fall and the
refusal-driven agent errors should disappear. **Projection (to be confirmed, not a result): ~$40 → low-teens USD,
roughly 3×; fallbacks ~293 → ~0; confirmed count same or higher.**

## Guardrails (unchanged)

- This PoC **needs real model calls**, so it runs **on the operator's machine**, not from a cloud session. The cloud
  session has the `claude` binary but **no credential** (`ANTHROPIC_API_KEY` / `CLAUDE_CODE_OAUTH_TOKEN` unset) and
  the no-real-runs rule (AGENTS.md) applies regardless.
- The operator runs Juice Shop and the Verifier locally; they are authorised to test it; use a cost limit.
- No routes, fields or findings of the target go into code. Never loosen a code-checked proof, scope, budget or
  write lock. New behaviour needs VER wording and the maintainer's approval first; this PoC introduces none.
- Never commit run directories or credentials.

## Method — one variable only

Run the **same** small `--only` set **twice**, changing **only `--model`**, everything else identical (same
assessment, same identities, same scope, same limits). Do **not** fold in the cookie-session change here, or the
result cannot be attributed to the model.

Pick ONLY findings that already produced evidence in earlier full runs and whose confirmation does **not** depend on
the cookie lever, so the quality axis is meaningful — e.g. `T-001` (XSS in About/search), `T-004` (SQLi in product
search), `T-058` (encryption keys/logs without authz), `T-060` (any authenticated user lists all accounts). These
are the four with committed evidence under `examples/juice-shop/result/`. Adjust to IDs the operator knows confirm.

Run A — baseline (default model):

```
appsec-verifier verify <assessment.yaml> --identities <identities.yaml> --profile claude \
  --only T-001,T-004,T-058,T-060 --cost-limit 10
```

Run B — pinned to sonnet-5:

```
appsec-verifier verify <assessment.yaml> --identities <identities.yaml> --profile claude \
  --model claude-sonnet-5 --only T-001,T-004,T-058,T-060 --cost-limit 10
```

The assessment of the last run was `/home/mrohr/assessments/juice-shop/20261209-175251-_w69wjfi/assessment/appsec-assessment.yaml`;
the operator's `~/juice.sh` wrapper (ONLY=, COST_LIMIT, MAX_DURATION) can drive both runs if preferred.

## What to compare

| Metric | Where | Expectation for B |
| --- | --- | --- |
| `meta.model_fallbacks` (sum of `calls`) | verification.yaml | ~0 (down from a large share in A) |
| `meta.model_calls` | verification.yaml | similar |
| total cost (Σ `model[].usd`) | agent-log.jsonl | clearly lower (projected ~3×) |
| `summary.confirmed` / `inconclusive` | verification.yaml | same or better |
| "budget exhausted" / refused-plan rationales | results[].rationale | fewer |

## How to read the numbers (self-contained)

`verification.yaml` carries `meta.model_calls`, `meta.model_fallbacks` and `summary` directly. Total USD and the
fallback share are summed from the per-step `model[].usd` in `agent-log.jsonl`:

```python
import json, collections
tot=fb=fb_usd=0.0; n=fn=0; cat=collections.Counter()
for line in open("agent-log.jsonl"):
    line=line.strip()
    if not line: continue
    for m in (json.loads(line).get("model") or []):
        u=m.get("usd",0) or 0; tot+=u; n+=1
        if m.get("fallback_model"):
            fb+=1; fb_usd+=u; cat[m.get("refusal_category")]+=1
print(f"calls={n} cost=${tot:.2f} fallbacks={int(fb)} "
      f"({100*fb/n:.0f}% of calls, {100*fb_usd/tot:.0f}% of cost) cats={dict(cat)}")
```

Run it once per run and compare. A clear drop in fallbacks and cost with equal-or-better `confirmed` confirms the
lever.

## Caveats / confounds

- `claude-sonnet-5` is the older model; on the few prompts the primary answered directly it may be marginally weaker.
  Net expectation is cost clearly down, quality same-or-better — the A/B settles it.
- Keep the cookie-session lever out of this PoC. Some Juice Shop findings are also gated by challenge flags
  disabled on Docker/Heroku (`isChallengeEnabled`, `disabledEnv: [Docker, Heroku]`); choosing confirmable, non-gated
  IDs avoids reading a model effect into a target property.
- If A is bounded by time rather than cost (as the 2026-12-12 run was), the cost gap may understate the real saving;
  note which limit each run hit (`limits_hit`, and the wall-clock in `meta.generated` vs the last log line).

## Where things live / open items

- Branch: `claude/happy-pascal-uxzd6z`; parent handover `juice-intrusive-handover-2026-12-12.md` (PR #8 merged to
  main; this branch has the later work).
- An offline PoC proving the *separate* cookie-session lever (that a `method: session` identity attaches both
  `Authorization: Bearer` and `Cookie: token=…`, while `form` sends only the bearer) was built and passed on the real
  code path; it is unrelated to this model PoC and lives only in a prior session's scratchpad.
- This PoC changes no code and needs no approval; it is a measurement the operator runs.

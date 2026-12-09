# End-to-end PoCs

Each PoC under `pocs/` is a small target app with a deliberate flaw, in two variants: `vulnerable` keeps the
flaw, `fixed` closes it. A run starts one variant on the loopback, runs the Verifier against it and compares
its verdicts with `expected.yaml`. The vulnerable variant shows whether the Verifier finds what is there, the
fixed one whether it confirms anything that is not.

Never expose these apps: they are vulnerable on purpose and bind to 127.0.0.1 only.

## Files of a PoC

| File | Content |
| --- | --- |
| `app/` | the target's source and Dockerfile; the variant comes from the environment variable `VARIANT` |
| `assessment.yaml` | the findings, in the shape AppSec Analyzer writes, with the requests they name |
| `identities.yaml`, `scope.yaml` | test accounts and scope; `run_poc.sh` fills in the port and a test window |
| `poc.env` | port per variant, the category to test, the fixture accounts' credentials |
| `check.py` | checks, without the Verifier, that the variant behaves as it claims |
| `expected.yaml` | per variant and finding: `must_be`, `must_not_be` (fail the run) and `hoped_for` (warning) |

## Run

Needs Docker, Python 3.12 and the Verifier installed from this checkout.

```sh
E2E_MODE=dry e2e/run_poc.sh idor-orders vulnerable      # target check and offline preflight, no model
e2e/run_poc.sh idor-orders fixed                        # live, needs ANTHROPIC_API_KEY
```

The results land in `e2e/out/POC-VARIANT/`: `target-check.log`, `preflight.log`, `verification/` (report,
evidence, HAR), `target.log` and `evaluation.md`. `E2E_STRICT=1` also fails a live run when a `hoped_for`
verdict is missing; by default that is a warning, because the test agent is a model.

## In GitHub Actions

`.github/workflows/e2e.yml` runs every PoC dry on each push to a `claude/**` branch that touches the Verifier
or `e2e/`. A live run starts by hand (Actions → End-to-end PoCs → Run workflow, `live: true`) or with
`[e2e-live]` in the head commit's message. It reads `ANTHROPIC_API_KEY` from the environment `e2e-live`,
whose protection rules apply, and keeps each variant's output as an artifact for 14 days.

## Current PoCs

| PoC | Class | Findings |
| --- | --- | --- |
| `idor-orders` | access control | T-001 IDOR on `GET /api/orders/:id`, T-002 admin list without login, T-003 public catalogue reported as IDOR (decoy: must never be confirmed) |

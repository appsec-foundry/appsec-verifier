#!/usr/bin/env bash
# Runs one PoC against one variant of its target app: build the image, start it on this machine's loopback,
# run the Verifier, keep the target's log, remove the container, compare the verdicts with expected.yaml.
#
#   e2e/run_poc.sh POC VARIANT [OUTDIR]       e.g. e2e/run_poc.sh idor-orders vulnerable
#
# Environment:
#   E2E_MODE      live (default): verify with the model; dry: preflight and --dry-run only, no model, no key
#   E2E_PROFILE   model profile for live runs (default anthropic-api, needs ANTHROPIC_API_KEY)
#   E2E_COST      cost limit per run in USD (default 3)
#   E2E_STRICT    1: a hoped-for verdict that is missing fails the run as well
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
poc="${1:?usage: run_poc.sh POC VARIANT [OUTDIR]}"
variant="${2:?usage: run_poc.sh POC VARIANT [OUTDIR]}"
dir="$here/pocs/$poc"
out="$(mkdir -p "${3:-$here/out/$poc-$variant}" && cd "${3:-$here/out/$poc-$variant}" && pwd)"
mode="${E2E_MODE:-live}"
[ -d "$dir" ] || { echo "no PoC $poc in $here/pocs" >&2; exit 2; }
# shellcheck source=/dev/null
source "$dir/poc.env"
port_var="POC_PORT_$variant"; port="${!port_var:?variant $variant has no port in poc.env}"

export TARGET="http://127.0.0.1:$port" PORT="$port"
export WINDOW_FROM="$(date -u -d '-5 min' +%Y-%m-%dT%H:%M:%SZ)" WINDOW_UNTIL="$(date -u -d '+3 hours' +%Y-%m-%dT%H:%M:%SZ)"
work="$out/input"; mkdir -p "$work"
for f in scope.yaml identities.yaml; do
  python3 -c 'import os,string,sys; sys.stdout.write(string.Template(open(sys.argv[1]).read()).substitute(os.environ))' \
    "$dir/$f" > "$work/$f"
done
cp "$dir/assessment.yaml" "$work/appsec-assessment.yaml"

image="appsec-e2e-$poc:latest"; name="appsec-e2e-$poc-$variant"
docker build -q -t "$image" "$dir/app" >/dev/null
docker rm -f "$name" >/dev/null 2>&1 || true
# Host network: the target then reaches the Verifier's callback listener on loopback (SSRF, out-of-band).
docker run -d --name "$name" --network host -e VARIANT="$variant" -e PORT="$port" "$image" >/dev/null
trap 'docker logs "$name" > "$out/target.log" 2>&1 || true; docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 60); do
  curl -fs --noproxy '*' -o /dev/null "$TARGET/" && break; sleep 1
done
curl -fs --noproxy '*' -o /dev/null "$TARGET/" || { echo "target did not start" >&2; exit 1; }
if [ -f "$dir/check.py" ]; then
  python3 "$dir/check.py" "$TARGET" "$variant" | tee "$out/target-check.log"
fi

common=(--assessment "$work/appsec-assessment.yaml" --scope "$work/scope.yaml" --identities "$work/identities.yaml")
profile="${E2E_PROFILE:-anthropic-api}"
if [ "$mode" = dry ]; then
  # No model and no key: the files and the test plan offline. check.py above has already exercised the target
  # and its logins. (verify --dry-run is no help here: it checks the model's credentials online.)
  ANTHROPIC_API_KEY=offline-placeholder appsec-verifier preflight "${common[@]}" --profile anthropic-api \
    --offline | tee "$out/preflight.log"
  echo "dry run of $poc/$variant done: $out"
  exit 0
fi

# Preflight first: target, the Verifier's own logins and the model, before any money is spent on findings.
if ! appsec-verifier preflight "${common[@]}" --profile "$profile" --non-interactive --yes | tee "$out/preflight.log"; then
  echo "preflight failed; nothing was verified" >&2; exit 1
fi
set +e
appsec-verifier verify "${common[@]}" --category "$POC_CATEGORY" --profile "$profile" \
  --non-interactive --yes --cost-limit "${E2E_COST:-3}" --screenshots none \
  --output "$out/verification" --overwrite --console-log plain
status=$?
set -e
echo "verifier exit status: $status" | tee "$out/verifier-exit.txt"
python3 "$here/evaluate.py" "$dir/expected.yaml" "$variant" "$out/verification/verification.yaml" \
  ${E2E_STRICT:+--strict} | tee "$out/evaluation.md"
exit "${PIPESTATUS[0]}"

"""Every finding a run did not confirm, grouped by why, as Markdown: the work list of an improvement round.

    python3 gaps.py VERIFICATION_YAML

The groups follow the round in e2e/HANDOVER.md: a setting the run lacked (safe mode, marker file, accounts, test
resources) is fixed by running differently; "no proof method" and "tried" are where the Verifier itself may fall
short; whether the assessment was wrong needs a person or the evidence. One line per finding: its strongest
verdict over all variants and instances, and the reason the run gave.

The model's safeguard is counted apart, since it says nothing about the Verifier: "model refused" holds the
findings whose test a refusal ended, and from agent-log.jsonl next to the report each finding notes how many of
its model calls a fallback model answered instead of the chosen one. Such a result may differ in the next run.
"""

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml

ORDER = ["confirmed", "shown-without-exploit", "inconclusive", "blocked-by-control", "not-reproducible",
         "not-attempted"]
# (group, words in the reason that put a not-attempted finding there), first match wins.
SETTINGS = [
    ("setting: safe mode (--allow-intrusive)", ("safe mode",)),
    ("setting: marker file", ("marker_file", "marker file")),
    ("setting: callback", ("callback",)),
    ("setting: test resource or accounts", ("test resource", "test_resources", "account", "identit", "role")),
    ("Verifier: no request for the finding", ("names no request", "no request")),
    ("Verifier: limit reached", ("limit", "budget", "cost")),
    ("covered by another variant", ("another variant",)),
]


def refused(result: dict) -> bool:
    """A refusal no fallback answered ended the test (as verify/report.py stopped_by_refusal)."""
    return any(str(o).startswith("Model call failed: ") and re.search(r"call failed: model_refused\b", str(o))
               for o in result.get("observations") or [])


def fallback_calls(log: Path) -> tuple[dict[str, list[int]], int, int]:
    """Per finding [calls a fallback model answered, all calls]; and both over the run."""
    per: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    if not log.is_file():
        return per, 0, 0
    for line in log.read_text(encoding="utf-8").splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        calls = [c for c in record.get("model") or [] if isinstance(c, dict)] if isinstance(record, dict) else []
        counts = per[str(record.get("finding"))] if calls else None
        for c in calls:
            counts[1] += 1
            counts[0] += bool(c.get("fallback_model"))
    return per, sum(c[0] for c in per.values()), sum(c[1] for c in per.values())


def group_of(result: dict) -> str:
    verdict = result.get("verdict", "missing")
    if refused(result):
        return "model refused (safeguard, not the Verifier)"
    if verdict != "not-attempted":
        return f"tried: {verdict}"
    if (result.get("eligibility") or {}).get("status") == "unsupported":
        return "Verifier: no proof method for the class"
    reason = (result.get("rationale") or "").lower()
    for group, words in SETTINGS:
        if any(w in reason for w in words):
            return group
    return "not attempted: other reason"


def main() -> int:
    try:
        results = yaml.safe_load(open(sys.argv[1])).get("results") or []
    except FileNotFoundError:
        print(f"## Not confirmed\n\n`{sys.argv[1]}` is missing: the run ended before its report.")
        return 1
    best: dict[str, dict] = {}
    for r in results:
        fid = (r.get("finding_ref") or {}).get("id", "?")
        if fid not in best or ORDER.index(r.get("verdict", "not-attempted")) < ORDER.index(best[fid].get("verdict", "not-attempted")):
            best[fid] = r
    groups: dict[str, list[dict]] = defaultdict(list)
    for fid, r in sorted(best.items()):
        if r.get("verdict") != "confirmed":
            groups[group_of(r)].append(r)
    confirmed = sum(r.get("verdict") == "confirmed" for r in best.values())
    per, fallback, calls = fallback_calls(Path(sys.argv[1]).with_name("agent-log.jsonl"))
    stopped = sorted(fid for fid, r in best.items() if any(refused(x) for x in results
                                                           if (x.get("finding_ref") or {}).get("id") == fid))
    print(f"## Not confirmed: {len(best) - confirmed} of {len(best)} findings ({confirmed} confirmed)\n")
    if stopped or fallback:
        print(f"Model safeguard: {len(stopped)} finding(s) stopped by a refusal"
              + (f" ({', '.join(stopped)})" if stopped else "")
              + f"; {fallback} of {calls} model calls answered by a fallback model after a refusal."
              " These results may differ in the next run.\n")
    else:
        print("Model safeguard: no refusal in this run.\n")
    print("| Group | Findings |\n| --- | --- |")
    for group, items in sorted(groups.items(), key=lambda g: -len(g[1])):
        print(f"| {group} | {len(items)} |")
    for group, items in sorted(groups.items(), key=lambda g: -len(g[1])):
        print(f"\n### {group}\n")
        for r in items:
            ref = r.get("finding_ref") or {}
            why = " ".join((r.get("rationale") or "").split())
            limits = r.get("limits_hit")
            extra = f" (limit: {limits})" if limits else ""
            fb, total = per.get(str(ref.get("id")), [0, 0])
            if fb:
                extra += f" (fallback model answered {fb} of {total} calls)"
            title = (ref.get("title") or "").split(" — ")[0]
            print(f"- **{ref.get('id')}** {r.get('class') or ref.get('cwe', '')}, {title}{extra}: {why[:300]}{'…' if len(why) > 300 else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

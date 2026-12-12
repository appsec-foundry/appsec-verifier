"""A short, plain account of how each finding was verified, for verification.md / .html
and the console (VER-020).

The account is built from the per-finding action log (`agent-log.jsonl`,
verify/actionlog.py): the accepted test plan, the controls the Verifier sent with their
status and size, the experiment's own check, and the recorded verdict. It is told in four
lines — **Idea · Test · Result · Verdict** — so a reader sees the course of the test, not a
flat stream of steps.

It never adds proof. The verdict rests only on the steps the Verifier checked (see
report.why_not_confirmed / report._shown, "never from the model's words"); the agent's own
notes are kept apart, in a collapsed detail, and marked as the agent's words. The rendered
lines are built from the log's structured fields, not from the agent's prose, which stays in
the fold.

Response bodies and source text are not logged, so the account cites sizes and status, not
content. Colour in the standalone HTML report comes from an emoji marker, since its
Markdown→HTML converter escapes inline styles (verify/annotated_report._md_html); the
console uses its own colour roles (verify/progress.py).
"""

from __future__ import annotations

import json
from pathlib import Path

# A verdict's colour marker for the HTML/Markdown report (the console colours its own line).
_DOT = {
    "confirmed": "\U0001F534",             # red
    "shown-without-exploit": "\U0001F7E0",  # orange
    "blocked-by-control": "\U0001F7E2",     # green
    "not-reproducible": "\U0001F7E2",
    "inconclusive": "\U0001F7E1",           # amber
    "not-attempted": "⚪",              # white
}

# proof_feedback.missing is written for the agent, in citation terms; say it plainly. The
# first pattern found applies; an unknown reason is shown as-is (report._plain also runs).
_FEEDBACK = (
    ("precedes every plan", "a request made before the test plan cannot be the proof; "
     "it must cite the planned experiment's own controls"),
    ("is not an answered request", "a re-read of earlier answers is not a new request; "
     "the proof may cite only the requests the test actually sent"),
    ("answer differently, so this is no negative result",
     "the true and false controls answered differently, so this is not a clean negative result either"),
    ("the class's proof is missing", "the controls did not add up to the proof this weakness needs"),
)


def load_passes(log_path: Path) -> dict[str, list[list[dict]]]:
    """Read `agent-log.jsonl` and group its records by finding, then split each finding into
    passes. A new pass starts whenever the step counter resets (a technical-QA follow-up
    restarts it). Tolerates a truncated final line of an interrupted run."""
    by_finding: dict[str, list[list[dict]]] = {}
    last_step: dict[str, int] = {}
    try:
        text = Path(log_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (ValueError, TypeError):
            continue                                   # a cut-off last line of an interrupted run
        if not isinstance(record, dict):
            continue
        fid = record.get("finding")
        if not isinstance(fid, str):
            continue
        passes = by_finding.setdefault(fid, [[]])
        step = record.get("step")
        if isinstance(step, int) and fid in last_step and step <= last_step[fid]:
            passes.append([])                          # the counter reset: a new pass
        passes[-1].append(record)
        if isinstance(step, int):
            last_step[fid] = step
    return by_finding


def _accepted_plan(records: list[dict]) -> dict:
    """The arguments of the pass's test plan, preferring the last one the Verifier did not
    refuse (an error result means it was rejected and replaced)."""
    plans = [r for r in records if r.get("tool") == "plan_test" and isinstance(r.get("args"), dict)]
    accepted = [r for r in plans if not (isinstance(r.get("result"), dict) and r["result"].get("error"))]
    chosen = (accepted or plans)
    return chosen[-1]["args"] if chosen else {}


def _controls(records: list[dict]) -> list[dict]:
    return [r for r in records
            if r.get("tool") == "http_request" and isinstance(r.get("control"), str) and r.get("control")]


def _experiment_reason(records: list[dict]) -> str:
    """The last experiment's own check reason (the Verifier's, not the agent's)."""
    experiments = [r for r in records if r.get("tool") == "experiment" and isinstance(r.get("result"), dict)]
    return str(experiments[-1]["result"].get("reason") or "") if experiments else ""


def _feedback_reasons(records: list[dict]) -> list[str]:
    out = []
    for r in records:
        if r.get("tool") == "proof_feedback" and isinstance(r.get("result"), dict):
            missing = r["result"].get("missing")
            if isinstance(missing, list) and missing:
                out.append(str(missing[0]))
    return out


def _plain_feedback(reason: str) -> str:
    said = " ".join(str(reason or "").split())
    for needle, plain in _FEEDBACK:
        if needle in said:
            return plain
    from . import report
    return report._plain(said)


def _idea(plan: dict, r: dict) -> str:
    """One plain sentence for what the test suspected, keyed on the finding's class and the
    plan's kind. The agent's own hypothesis stays verbatim in the fold, not here."""
    from . import report

    path = plan.get("path") or ((r.get("finding_ref") or {}).get("path"))
    where = f" in {report._code(path)}" if path else ""
    if r.get("class") == "access-control":
        return (f"The request{where} may return another account's data, or answer an anonymous caller, "
                "without checking who is asking.")
    kind = str(plan.get("kind") or "").lower()
    if kind == "boolean":
        return (f"Input{where} may reach a database query as code. A crafted value could force an "
                "always-true condition and return records it should not.")
    if kind in ("error", "error-based"):
        return (f"A malformed value{where} may reach a database query and surface as a backend error — "
                "a sign that the input is handled as code.")
    if kind == "timing":
        return (f"A crafted value{where} may make the database pause, showing the input reaches a query.")
    if kind == "union":
        return (f"A crafted value{where} may extend a database query and return extra columns or rows.")
    if path:
        return f"A crafted value{where} may change what the request returns — the test probes whether it does."
    return "The test probes whether a crafted input changes what the request returns."


def _test(plan: dict, controls: list[dict], r: dict) -> str:
    """One plain sentence for what was sent, from the controls the Verifier logged."""
    if not controls:
        return "Sent the finding's own requests and compared the answers."
    steps = [c["step"] for c in controls if isinstance(c.get("step"), int)]
    span = ""
    if steps:
        lo, hi = min(steps), max(steps)
        span = f" (steps {lo}–{hi})" if hi > lo else f" (step {lo})"
    rounds = {c["control"].rsplit("#", 1)[1].strip() for c in controls if "#" in c["control"]}
    twice = ", twice over" if len(rounds) > 1 else ""
    if r.get("class") == "access-control":
        return f"Compared the answer for a signed-in account with the answer for a request without credentials{span}."
    if str(plan.get("kind") or "").lower() == "boolean":
        return f"Sent the input with an always-true, then an always-false condition{twice}{span}."
    names = []
    for c in controls:
        name = c["control"].rsplit("#", 1)[0].strip()
        if name and name not in names:
            names.append(name)
    listed = ", ".join(names[:4]) if names else "a set of controls"
    return f"Sent {listed}{twice}{span}."


def _result(r: dict, records: list[dict]) -> str:
    """One plain sentence for what the Verifier's check found."""
    from . import report

    shown = report._shown(r, detail=False)
    if shown:
        return shown
    reason = _experiment_reason(records)
    if reason:
        return report._plain(reason).rstrip(".") + "."
    if _feedback_reasons(records):
        return "The test did not produce controls the Verifier could accept as proof (detail below)."
    return "The controls did not separate into a result the Verifier could accept."


def _verdict_reason(r: dict, variant: dict | None) -> str:
    """The verdict's reason, from the Verifier's record (report helpers), first sentence."""
    from . import report

    text = (report._shown(r, detail=False) or report.not_verified_text(r)
            or report.why_not_confirmed(r, variant) or "")
    # why_not_confirmed already leads with its kind ("No proof: …"); keep it whole but short.
    text = " ".join(str(text).split())
    return text


def _label(verdict: str) -> str:
    from . import report
    return report._LABEL.get(verdict, verdict).capitalize()


def _technical_fold(plan: dict, controls: list[dict], records: list[dict], r: dict) -> list[str]:
    """The exact detail and the agent's own words, for the collapsed inner fold. Everything
    here is raw: sizes, the payload template, the agent's note, the raw check reasons."""
    from . import report

    lines = []
    path, template = plan.get("path"), plan.get("js_predicate_template")
    if path:
        endpoint = f"{plan.get('method') or 'GET'} {path}"
        lines.append(f"Endpoint   {endpoint}")
    if template:
        lines.append(f"Template   {template}")
    base = [r_ for r_ in controls if r_["control"].lower().startswith("baseline")]
    crafted = [r_ for r_ in controls if not r_["control"].lower().startswith("baseline")]

    def sizes(group):
        out = []
        for r_ in group:
            res = r_.get("result") if isinstance(r_.get("result"), dict) else {}
            status, length = res.get("status"), res.get("length")
            if status is None and length is None:
                continue
            out.append(f"{status}, {length} B" if length is not None else f"{status}")
        return list(dict.fromkeys(out))
    if base or crafted:
        parts = []
        if sizes(base):
            parts.append("baseline " + " · ".join(sizes(base)))
        if sizes(crafted):
            parts.append("crafted " + " · ".join(sizes(crafted)))
        if parts:
            lines.append("Responses  " + "; ".join(parts))
    # The agent's own words, verbatim, clearly marked and never used as proof.
    hypothesis = plan.get("hypothesis")
    if hypothesis:
        lines += ["", 'the agent said: "' + " ".join(str(hypothesis).split()) + '"']

    def with_plain(label: str, raw: str, plain: str) -> str:
        raw = " ".join(str(raw).split())
        plain = " ".join(str(plain).split())
        return f"{label}: {raw}" + (f"  (plain: {plain})" if plain.rstrip('.') != raw.rstrip('.') else "")

    reason = _experiment_reason(records)
    if reason:
        lines += ["", with_plain("experiment check", reason, report._plain(reason))]
    for raw in _feedback_reasons(records):
        lines.append(with_plain("verdict not accepted", raw, _plain_feedback(raw)))
    return lines


def narrative_markdown(r: dict, records: list[dict] | None, variant: dict | None = None) -> list[str]:
    """The narrative block for a tested finding's entry (verification.md). `records` are the
    log records of the pass that produced this result; None or empty yields no block."""
    from . import report

    if not records:
        return []
    verdict = r.get("verdict") or "inconclusive"
    plan = _accepted_plan(records)
    controls = _controls(records)
    dot = _DOT.get(verdict, "")
    result_text = _result(r, records)
    why = report._first_sentence(_verdict_reason(r, variant), 240)
    # Avoid repeating the Result sentence when the verdict reason is the same shown proof.
    tail = f" {report._sentence(why)}" if why and why.rstrip(".") != result_text.rstrip(".") else ""
    verdict_line = f"- **Verdict** — {dot} **{_label(verdict)}.**" + tail
    out = [
        "", "**How the verification went**",
        "", "The verdict rests only on the requests the Verifier sent, not on the agent's words.",
        "", f"- **Idea** — {_idea(plan, r)}",
        f"- **Test** — {_test(plan, controls, r)}",
        f"- **Result** — {result_text}",
        verdict_line,
    ]
    fold = _technical_fold(plan, controls, records, r)
    if fold:
        out += ["", "<details>", "<summary>technical detail &amp; the agent's own words</summary>",
                "", report._fenced("\n".join(fold), "text"), "", "</details>"]
    return out


def narrative_console(r: dict, records: list[dict] | None) -> list[tuple[str, str]]:
    """The three process lines for the console digest at the end of a finding; the verdict is
    the finding's own done line, so it is not repeated here. Returns (label, text) pairs."""
    if not records:
        return []
    plan = _accepted_plan(records)
    controls = _controls(records)
    return [
        ("Idea", _idea(plan, r)),
        ("Test", _test(plan, controls, r)),
        ("Result", _result(r, records)),
    ]

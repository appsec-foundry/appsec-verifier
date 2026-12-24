"""Presentation of the saved results in an assessment (VER-027, VER-035, VER-038, VER-039, VER-081).

Keep this projection separate from proof checks, ratings and the machine-readable verdict vocabulary.
One row is one Analyzer finding. Only the results cited by that finding can supply runtime observations.
"""

from __future__ import annotations

from collections import Counter

from ..locations import located, location_results, tested_text
from ..static_evidence import contradiction, with_static_evidence
from .annotation_context import annotation_context, context_counts
from .effort import short_reason
from .probes import proof_shown
from .report import (
    RUN_LIMITS,
    VERIFIED_VERDICTS,
    _application,
    _display_group,
    _gap,
    _lead,
    _overall,
    review_flags,
)


def _mechanism_only(lead: dict) -> bool:
    proof = lead.get("proof") or {}
    return (lead.get("class") == "injection" and lead.get("verdict") == "confirmed"
            and proof.get("checked") is True and proof.get("form") not in ("auth-artifact", "auth-resource"))


def _reason(block: dict, rows: list[dict], lead: dict) -> str:
    """Summarise the recorded limitation without treating an agent explanation as proof."""
    if not rows:
        return "No matching result in this run"
    if block["verdict"] == "not-attempted":
        gap = _gap(rows)
        if gap == "other or unknown":
            return short_reason(rows[0])
        return gap.capitalize()
    if block["verdict"] == "inconclusive":
        if not lead:
            return f"{'Location' if located(rows) else 'Variant'} results differ"
        if lead.get("limits_hit"):
            return short_reason(lead)
        if lead.get("class") == "xss" and not any(
            step.get("tool") == "browser_check" for step in (lead.get("poc") or {}).get("steps") or []
        ):
            reports = [s.lower() for s in lead.get("observations") or [] if isinstance(s, str)]
            if any("browser_check" in s and "refused" in s and "route" in s for s in reports):
                return "Agent reports a route restriction on the browser check"
            if any("refused" in s and ("scope" in s or "outside" in s) for s in reports):
                return "Agent reports a scope restriction before browser verification"
            return "No browser execution proof recorded"
        return short_reason(lead)
    if lead.get("verdict") in VERIFIED_VERDICTS:
        proof = lead.get("proof") or {}
        if proof.get("checked") is not True:
            return "No checked proof recorded"
        if _mechanism_only(lead):
            return "Further impact remains unverified"
        if shown := proof_shown(proof, lead.get("class")):
            return shown[0]
    return ""


def _screenshots(rows: list[dict]) -> dict[str, set[str]]:
    images = {"application": set(), "rendered": set(), "http": set(), "explanation": set(), "other": set()}
    for row in rows:
        application = {e["path"] for e in _application(row)}
        for e in row.get("evidence") or []:
            if e.get("kind") != "screenshot" or not (path := e.get("path")):
                continue
            if path in application:
                group = "rendered" if e.get("source") == "recorded-html" else "application"
            elif e.get("presentation_review") or "-explanation-" in path:
                group = "explanation"
            else:
                group = "http" if "-http-" in path else "other"
            images[group].add(path)
    return images


def findings(annotated: dict, doc: dict) -> tuple[dict, list[dict], list[dict]]:
    """Return original result rows, display copies of all findings and the tested subset."""
    results = {r["result_id"]: r for r in doc["results"] if r.get("result_id")}
    entries, tested = [], []
    for t in annotated.get("threats") or []:
        if not isinstance(t, dict) or not t.get("id"):
            continue
        block = t.get("dynamic_verification") or {}
        refs = block.get("variants") or [block]
        rows = [with_static_evidence(results[v["result_ref"]], t) for v in refs if v.get("result_ref") in results]
        results.update((r["result_id"], r) for r in rows)
        lead = _lead(rows) if rows else {}
        verdict = _display_group(rows) if rows else "unmatched"
        if not rows:
            severity = t.get("effective_severity") or t.get("risk")
            block = {"verdict": verdict, "rating": {"changed": False, "analyzer": {"severity": severity}}}
        skipped = verdict in ("not-attempted", "unmatched")
        reason = _reason(block, rows, lead)
        partial = verdict in VERIFIED_VERDICTS and block.get("coverage") == "partial" and not located(rows)
        if partial:
            reason = " · ".join(filter(None, ("Only some variants have checked results", reason)))
        if verdict in VERIFIED_VERDICTS and located(rows):      # VER-082: the section lists the other locations
            reason = " · ".join(filter(None, (reason, location_results(rows, _overall)[0], tested_text(rows))))
        images = _screenshots(rows)
        view = {**block, "verdict": verdict, "reason": reason, "partial": partial,
                "context": annotation_context(t, rows),
                "mechanism_only": _mechanism_only(lead), "contradiction": contradiction(rows),
                "review_flags": review_flags(rows), "images": images, "tested": not skipped,
                "unsupported": skipped and reason == "Unsupported or incomplete"}
        entry = {**t, "dynamic_verification": view}
        entries.append(entry)
        if not skipped:
            tested.append(entry)
    return results, entries, tested


def context_summary(entries: list[dict]) -> str:
    counts = context_counts(entries)
    unit = "finding" if len(entries) == 1 else "findings"
    return (f"{len(entries)} assessment {unit} · {counts['variants']} with variants · "
            f"{counts['no-variant']} without a variant · "
            f"{counts['none']} without details")


def context_note(block: dict) -> str:
    """Keep the supplied context separate from the provenance recorded for actual attempts."""
    context = block["context"]
    status = {"variants": "Analyzer provided request variants", "no-variant": "Analyzer recorded no request variant",
              "none": "Analyzer context missing"}[context["status"]]
    if not block["tested"]:
        return status
    labels = {"analyzer-variant": "Analyzer variant", "assessment": "other assessment details",
              "verifier-derived": "Verifier derivation", "unknown": "unknown"}
    sources = context["sources"]
    if not sources:
        return status + " · No request source recorded"
    label = "Request source" if len(sources) == 1 else "Request sources"
    note = label + ": " + ", ".join(labels[key] for key in sources)
    if context["status"] == "variants" and "analyzer-variant" in sources:
        return note
    return status + " · " + note


def rating_change(block: dict) -> str:
    rating = block["rating"]
    if not rating.get("changed"):
        return ""
    return " · ".join(
        f"{key.capitalize()} {rating['analyzer'][key]} → {rating['after_verification'][key]}"
        for key in ("severity", "likelihood")
        if rating["analyzer"][key] != rating["after_verification"][key]
    )


def image_note(block: dict) -> str:
    images = block["images"]
    return " · ".join(filter(None, [
        "Application screenshot recorded" if images["application"] else "No application screenshot recorded",
        "Rendered response" if images["rendered"] else "",
        "HTTP evidence image" if images["http"] else "",
        "Explanation image" if images["explanation"] else "",
        "Other evidence image" if images["other"] else "",
    ]))


def summary_lines(doc: dict, entries: list[dict]) -> list[str]:
    """Describe denominators and evidence separately. A run can finish with unsupported findings."""
    blocks = [t["dynamic_verification"] for t in entries]
    tested = [b for b in blocks if b["tested"]]
    total = len(blocks)
    issues = Counter(b["reason"] for b in blocks if not b["tested"])
    rows = [r for r in doc["results"] if not r.get("retained")]
    limit = next((r["limits_hit"] for r in rows if r.get("limits_hit") in RUN_LIMITS), None)
    if doc["meta"].get("interrupted"):
        status = "Partial · interrupted"
    elif limit:
        status = f"Partial · {limit} limit reached"
    else:
        status = "Verification results"
    build = (doc["meta"].get("target") or {}).get("build_match")
    build = build if build in ("match", "mismatch") else "unknown"
    lines = [f"{status} · Build comparison: {build}",
             f"Coverage: {len(tested)} of {total} assessment findings tested · {len(doc['results'])} result records"]
    if issues:
        lines.append("Untested: " + " · ".join(f"{n} {reason.lower()}" for reason, n in issues.most_common()))
    if tested:
        counts = {k: len(set().union(*(b["images"][k] for b in blocks))) for k in blocks[0]["images"]}
        lines.append(f"Recorded images · Application screenshots {counts['application']} · "
                     f"Rendered responses {counts['rendered']} · HTTP {counts['http']} · "
                     f"Explanations {counts['explanation']}"
                     + (f" · Other {counts['other']}" if counts["other"] else ""))
        limited = sum(b["mechanism_only"] for b in tested)
        if limited:
            lines.append(f"Injection mechanism confirmed without further impact evidence: {limited}")
        partial = sum(b["partial"] for b in tested)
        if partial:
            lines.append(f"Confirmed findings with partial variant coverage: {partial}")
    return lines

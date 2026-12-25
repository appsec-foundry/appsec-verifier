"""What the assessment's static analysis established (VER-081).

Reporting only. A finding the Analyzer confirmed in the code, or showed as a weakness without a self-standing
exploit, keeps that statement in the console and the reports when the runtime test ends without a result. The
saved verdict, confidence, rating and proof checks never read it.
"""

from __future__ import annotations

IN_CODE = "confirmed-in-code"      # display group only, never a verdict
LABEL = "confirmed in code"
ATTRIBUTION = "AppSec Analyzer, static analysis"
NO_RESULT = "no result"
FIELD = "confirmed_in_code"        # on a finding's plan and on its result rows, only where it is true
WEAKNESS_IN_CODE = "weakness-in-code"   # display group only, never a verdict
WEAKNESS_LABEL = "weakness only"
WEAKNESS_FIELD = "weakness_in_code"     # on a finding's plan and on its result rows, only where it is true
CODE_STANDS = (IN_CODE, WEAKNESS_IN_CODE)   # the display groups where the code result leads, runtime added none
_ESTABLISHED = ("llm-verified", "absence-verified", "verified-prior")
_LEGACY_ESTABLISHED = ("verified", "verified-prior")
_CONTRADICTION = {
    "not-reproducible": "the tested requests did not reproduce it",
    "blocked-by-control": "the application refused the attack at runtime",
}


def _text(value) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def confirmed_in_code(threat: dict) -> bool:
    """Whether the Analyzer's report says "Exploitation: confirmed by static analysis" for this finding, by its rule
    (is_confirmed in scripts/shared/_finding_state.py, _exploitation_card in compose_threat_model.py). Stricter in
    one point: an assessment that does not state the tier says nothing here, so its report stays as it is."""
    if threat.get("source") == "deployment-check" or threat.get("evidence_review_contradicted"):
        return False
    if isinstance(threat.get("confirmed"), bool):
        return threat["confirmed"]
    if _text(threat.get("evidence_tier")) != "confirmed-exploitable":
        return False
    if basis := _text(threat.get("evidence_basis")):
        return basis in _ESTABLISHED
    return _text(threat.get("evidence_check")) in _LEGACY_ESTABLISHED


def weakness_in_code(threat: dict) -> bool:
    """Whether the Analyzer's static analysis establishes the finding's weakness but not a self-standing exploit
    (code_check "weakness-only": evidence established at the insecure-practice tier, where is_confirmed is False;
    see code_check in scripts/shared/_finding_state.py). Reporting only, like confirmed_in_code, and disjoint from
    it: a finding is at most one of the two."""
    if threat.get("source") in ("deployment-check", "dependency-check") or threat.get("evidence_review_contradicted"):
        return False
    if confirmed_in_code(threat):
        return False
    if _text(threat.get("evidence_tier")) != "insecure-practice":
        return False
    if basis := _text(threat.get("evidence_basis")):
        return basis in _ESTABLISHED
    return _text(threat.get("evidence_check")) in _LEGACY_ESTABLISHED


def with_static_evidence(row: dict, threat: dict | None) -> dict:
    """A copy of a result row that says what its finding's assessment entry says, also for a row an earlier version
    saved. Without the entry the row stays as it is."""
    if threat is None:
        return row
    row = {key: value for key, value in row.items() if key not in (FIELD, WEAKNESS_FIELD)}
    if confirmed_in_code(threat):
        return {**row, FIELD: True}
    if weakness_in_code(threat):
        return {**row, WEAKNESS_FIELD: True}
    return row


def note_static_evidence(doc: dict, assessment: dict | None) -> dict:
    """The report with this statement on its rows, and how many of its inconclusive rows carry each."""
    threats = {t.get("id"): t for t in (assessment or {}).get("threats") or [] if isinstance(t, dict)}
    rows = [with_static_evidence(r, threats.get((r.get("finding_ref") or {}).get("id"))) for r in doc["results"]]
    summary = {k: v for k, v in (doc["meta"].get("summary") or {}).items() if k not in (FIELD, WEAKNESS_FIELD)}
    if count := sum(no_runtime_result(r) for r in rows):
        summary[FIELD] = count
    if count := sum(weakness_no_result(r) for r in rows):
        summary[WEAKNESS_FIELD] = count
    return {**doc, "meta": {**doc["meta"], "summary": summary}, "results": rows}


def no_runtime_result(row: dict) -> bool:
    """The static analysis confirmed the finding's exploitability and the runtime test ended without a result."""
    return row.get("verdict") == "inconclusive" and bool(row.get(FIELD))


def weakness_no_result(row: dict) -> bool:
    """The static analysis showed the finding's weakness but no self-standing exploit, and the runtime test ended
    without a result."""
    return row.get("verdict") == "inconclusive" and bool(row.get(WEAKNESS_FIELD))


def code_no_result(row: dict) -> bool:
    """The code result stands (confirmed exploitability or weakness only) and the runtime test gave no result."""
    return no_runtime_result(row) or weakness_no_result(row)


def contradiction(rows: list[dict]) -> str:
    """Names a negative runtime result on a finding the static analysis confirmed; empty without one."""
    said = dict.fromkeys(_CONTRADICTION[r["verdict"]] for r in rows if r.get(FIELD) and r["verdict"] in _CONTRADICTION)
    return ("The static analysis of AppSec Analyzer confirmed the weakness in the code, but "
            + " and ".join(said) + ".") if said else ""

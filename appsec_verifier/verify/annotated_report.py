"""The Analyzer's reports with the verification results (VER-038, VER-076).

`verify --annotate` also writes `<assessment>.annotated.md` and `<assessment>.annotated.html`: copies of the
Markdown and the HTML report that AppSec Analyzer saved next to the assessment, each written when its report is
there. In both, each tested finding is marked with its result where its entry begins and gets a verification section
at its end (verdict, rationale, rating after verification of VER-039, proof of concept and screenshots, the steps of
the proof of concept linked to their requests and the HAR file linked); a summary of the verification, linked to
those sections, precedes the findings and heads the table of contents; and a label under the title says when the run
tested findings in the running application and how many it verified. The originals are never changed.

The Markdown copy relies on the Analyzer's Markdown layout (scripts/renderers/compose_threat_model.py in AppSec
Analyzer): one `<a id="t-…"></a>` anchor line per finding of the findings register, and the line of labels that
`_run_labels` writes under the title, the last one `not tested at runtime`. Figures the report references by a
plain file name are copied next to the copy so that it renders; nothing else of the Analyzer's directory is read.

The HTML copy relies on what scripts/exporters/export_html.py makes of that layout: the same anchors, each
in a paragraph before its finding's heading or before the `<details class="card …">` that folds a less severe
finding, the labels as a paragraph of code spans, the contents in a `<nav>`, and a content security policy that
allows images only as data: URIs and no scripts. The copy opens a folded finding that was tested, sets its
sections apart in boxes styled in a `<style>` element of its own, and embeds the screenshots, each linked to its
file. Its sections come from the Markdown the other copy holds, converted by a small converter for exactly the
Markdown this module writes: every text is escaped, and only anchors, links within the run's directory and the
run's own PNG or JPEG screenshots become markup.

In both copies a finding without exactly one anchor is listed at the end, never left out. The reports are untrusted
input (VER-005): their size is capped, code fences are respected when the Markdown copy looks for anchors and
headings, and nothing from them is executed. Proofs of concept and screenshots can show target data (VER-022);
the summary says so.
"""

from __future__ import annotations

import base64
import contextlib
import html
import os
import re
import secrets
from pathlib import Path
from urllib.parse import unquote

from .poc import TARGET_DATA_NOTE
from .report import (
    _RESULT_BADGE,
    _VERDICT_LABEL,
    VERIFIED_VERDICTS,
    _display_group,
    _display_id,
    _evidence_markdown,
    _fenced,
    _lead,
    _poc_markdown,
    _proof_limits,
    _shown,
    _supporting_lines,
    _technical_review_markdown,
    _when,
    review_flags,
    write_text_atomically,
)
from .report import _anchor as _slug
from .supporting import LABEL, SUPPORTING

MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_FIGURE_BYTES = 16 * 1024 * 1024

_FINDING_ANCHOR = re.compile(r'^<a id="t-\d+"></a>')
_HEADING = re.compile(r"^(#{1,6}) ")
_FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_FIGURE_REF = re.compile(r'(?:src|srcset)="([^"]+)"|!\[[^\]]*\]\(([^)\s]+)\)')
_FIGURE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.(?:svg|png|jpe?g)", re.IGNORECASE)
_LABELS = re.compile(r"`[^`]+`(?: · `[^`]+`)*")
NOT_TESTED = "`not tested at runtime`"


def annotated_name(assessment: Path, suffix: str) -> str:
    """The name of an annotated copy: the assessment's name with `.annotated`, so `appsec-assessment.yaml` gives
    `appsec-assessment.annotated.yaml` and an assessment under an older name keeps that name (VER-027, VER-038)."""
    return f"{Path(assessment).stem}.annotated{suffix}"


def write_annotated_report(assessment: Path, annotated: dict, doc: dict, out_dir: Path) -> str:
    """Write a copy into out_dir of each report of the Analyzer, Markdown and HTML, that lies next to the assessment.
    Returns the line the run prints: the paths written, and why a copy was not written."""
    written, problems = [], []
    for suffix in (".html", ".md"):           # the HTML report is the Analyzer's report for reading
        source = Path(assessment).with_suffix(suffix)
        if source.is_symlink() or not source.is_file():
            continue
        body = _read_bounded(source, MAX_REPORT_BYTES)
        if len(body) > MAX_REPORT_BYTES:
            problems.append(f"{source.name} is larger than {MAX_REPORT_BYTES // (1024 * 1024)} MiB")
            continue
        text = body.decode("utf-8", errors="replace")
        dest = Path(out_dir) / annotated_name(assessment, suffix)
        if suffix == ".md":
            write_text_atomically(dest, annotate_report(text, annotated, doc))
            copy_figures(text, source.parent, Path(out_dir))
        else:
            write_text_atomically(dest, annotate_html(text, annotated, doc, Path(out_dir)))
        written.append(str(dest))
    if not written and not problems:
        md, page = (Path(assessment).with_suffix(s).name for s in (".md", ".html"))
        return f"not written: no file {md} or {page} next to the assessment"
    line = f"{', '.join(written)} ({TARGET_DATA_NOTE})" if written else ""
    return "; ".join(p for p in (line, "not written: " + "; ".join(problems) if problems else "") if p)


def _tested(annotated: dict, doc: dict) -> tuple[dict, list[dict], list[dict]]:
    """The run's results by id, the findings with a verification block, and those of them that were tested."""
    results = {r.get("result_id"): r for r in doc["results"]}
    blocks = [t for t in annotated.get("threats") or [] if isinstance(t, dict) and t.get("dynamic_verification")]
    # A display group applies only to these human-readable copies. Leave the annotation data intact.
    tested = []
    for t in blocks:
        block = t["dynamic_verification"]
        if block["verdict"] == "not-attempted":
            continue
        rows = [results[v["result_ref"]] for v in block.get("variants") or [block] if v.get("result_ref") in results]
        if block["verdict"] == "inconclusive" and rows and _display_group(rows) == SUPPORTING:
            block = {**block, "verdict": SUPPORTING}
        # Only the readable copies carry these labels. Keep the saved annotation and its schema intact.
        tested.append({**t, "dynamic_verification": {**block, "review_flags": review_flags(rows)}})
    return results, blocks, tested


def annotate_report(markdown: str, annotated: dict, doc: dict) -> str:
    """The report with the verification results; `annotated` is the output of annotate_assessment."""
    lines = markdown.splitlines()
    fenced = _fenced_lines(lines)
    results, blocks, tested = _tested(annotated, doc)

    inserts: list[tuple[int, list[str]]] = []
    placed, unplaced = set(), []
    for t in tested:
        anchor = _anchor(lines, fenced, str(t.get("id") or ""))
        if anchor is None:
            unplaced.append(t)
            continue
        placed.add(t.get("id"))
        # The section first: at the same index the mark, inserted later, comes before it.
        inserts.append((_section_end(lines, fenced, anchor), ["", *_section(t, results)]))
        inserts.append((_after_heading(lines, fenced, anchor), ["", _mark(t)]))

    label = _runtime_label(doc, tested)
    at, labels = _labels(lines, fenced, label)
    if labels is None:
        inserts.append((at, ["", label]))
    else:
        lines[at] = labels                              # same line count: the other positions stay valid
    summary = _summary(annotated, doc, tested, placed, not_tested=len(blocks) - len(tested))
    summary_at = _summary_insert(lines, fenced)
    inserts.append((summary_at, [*summary, ""]))
    toc = _toc_entry(lines, fenced, summary_at)
    if toc is not None:
        inserts.append((toc[0], [f"{toc[1]}- [Dynamic verification](#dynamic-verification)"]))

    for index, block in sorted(inserts, key=lambda item: item[0], reverse=True):
        lines[index:index] = block
    if unplaced:
        lines += ["", "## Dynamic verification: findings not placed", "",
                  "These tested findings have no unique anchor in the Analyzer's report, so their results stand here.",
                  ""]
        for t in unplaced:
            lines += [f"#### {_one_line(_display_id(t.get('id')))} · {_one_line(t.get('title'))}", "",
                      *_section(t, results), ""]
    return "\n".join(lines) + "\n"


def copy_figures(markdown: str, source_dir: Path, out_dir: Path) -> list[str]:
    """Copy the figures the report names by a plain file name (svg, png, jpg) next to the copy.
    A path, a link, a missing or an oversized file is skipped; nothing outside source_dir is read."""
    copied: list[str] = []
    for match in _FIGURE_REF.finditer(markdown):
        name = match.group(1) or match.group(2)
        if not _FIGURE_NAME.fullmatch(name) or name in copied:
            continue
        src, dest = source_dir / name, out_dir / name
        if src.is_symlink() or not src.is_file() or src.stat().st_size > MAX_FIGURE_BYTES:
            continue
        if dest.resolve() == src.resolve():
            continue
        data = _read_bounded(src, MAX_FIGURE_BYTES)
        if len(data) > MAX_FIGURE_BYTES:
            continue
        _write_bytes_atomically(dest, data)
        copied.append(name)
    return copied


def _read_bounded(path: Path, limit: int) -> bytes:
    """At most limit + 1 bytes of a regular file; a link put in its place after the check is not followed."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        return fh.read(limit + 1)


def _write_bytes_atomically(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)       # replaces a link at `path` itself, never the file it points to
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# ── where things go ─────────────────────────────────────────────────────────

def _fenced_lines(lines: list[str]) -> list[bool]:
    """Per line, whether it belongs to a fenced code block (fence lines included)."""
    out, fence = [], None
    for line in lines:
        m = _FENCE.match(line)
        if fence is None:
            if m:
                fence = m.group(1)
            out.append(fence is not None)
        else:
            out.append(True)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not line.strip(fence[0] + " "):
                fence = None
    return out


def _anchor(lines: list[str], fenced: list[bool], threat_id: str) -> int | None:
    """The line of the finding's anchor, when there is exactly one."""
    if not threat_id:
        return None
    needle = f'<a id="{threat_id.lower()}"></a>'
    hits = [i for i, line in enumerate(lines) if not fenced[i] and needle in line]
    return hits[0] if len(hits) == 1 else None


def _after_heading(lines: list[str], fenced: list[bool], anchor: int) -> int:
    """The index after the heading that follows the finding's anchor, or after the anchor when no heading does."""
    i = anchor + 1
    while i < len(lines) and not lines[i].strip():
        i += 1
    return i + 1 if i < len(lines) and not fenced[i] and _HEADING.match(lines[i]) else anchor + 1


def _toc_entry(lines: list[str], fenced: list[bool], summary_at: int) -> tuple[int, str] | None:
    """Where the contents get the summary's entry: before the entry of the section the summary precedes, with its
    indentation. None when the report lists no such entry."""
    if summary_at >= len(lines) or not lines[summary_at].startswith("## "):
        return None
    slug = re.sub(r"[^\w\- ]", "", lines[summary_at][3:].strip().lower()).replace(" ", "-")
    entry = re.compile(rf"(\s*)(?:[-*+]|\d+\.) \[[^\]]*\]\(#{re.escape(slug)}\)\s*")
    for i in range(summary_at):
        m = entry.fullmatch(lines[i])
        if m and not fenced[i]:
            return i, m.group(1)
    return None


def _section_end(lines: list[str], fenced: list[bool], anchor: int) -> int:
    """The index after the last line of the finding that starts at `anchor`: before the next finding's
    anchor or the next heading of level 1 to 4, trailing blank lines left out."""
    i = anchor + 1
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i < len(lines) and not fenced[i] and _HEADING.match(lines[i]):
        i += 1                                              # the finding's own heading
    while i < len(lines):
        heading = _HEADING.match(lines[i])
        if not fenced[i] and (_FINDING_ANCHOR.match(lines[i]) or (heading and len(heading.group(1)) <= 4)):
            break
        i += 1
    while i > anchor + 1 and not lines[i - 1].strip():
        i -= 1
    return i


def _summary_insert(lines: list[str], fenced: list[bool]) -> int:
    """Before the first second-level section that is neither the changelog nor the table of contents."""
    for i, line in enumerate(lines):
        if not fenced[i] and line.startswith("## ") and line[3:].strip() not in ("Changelog", "Table of Contents"):
            return i
    for i, line in enumerate(lines):
        if not fenced[i] and line.startswith("# "):
            return i + 1
    return 0


def _labels(lines: list[str], fenced: list[bool], label: str) -> tuple[int, str | None]:
    """Where the run's label goes under the title.

    The Analyzer writes one line of labels there, `not tested at runtime` last: the run's label takes that one's
    place, or joins a line without it, and the result is (index of that line, the new line). A report without labels
    gets a line of its own after the generator line or the title: (index to insert at, None)."""
    end = next((i for i, line in enumerate(lines) if not fenced[i] and line.startswith("## ")), len(lines))
    for i in range(end):
        line = lines[i].strip()
        if not fenced[i] and _LABELS.fullmatch(line):
            return i, line.replace(NOT_TESTED, label) if NOT_TESTED in line else f"{line} · {label}"
    for prefix in ("_Generated by ", "# "):
        at = next((i for i in range(end) if not fenced[i] and lines[i].startswith(prefix)), None)
        if at is not None:
            return at + 1, None
    return 0, None


# ── what goes there ─────────────────────────────────────────────────────────

def _one_line(value) -> str:
    return " ".join(str(value or "").split())[:300]


def _cell(value) -> str:
    return _one_line(value).replace("|", "\\|") or "–"


def _verdict(block: dict) -> str:
    group = _display_group([block])
    label = _VERDICT_LABEL.get(group, group)
    result = f"{label} ({block['confidence']})" if block.get("confidence") else str(label)
    return " · ".join([result, *block.get("review_flags", [])])


def _rating_line(rating: dict) -> str:
    if not rating["changed"]:
        return f"**Rating after verification:** unchanged ({rating['reason']})."
    return (f"**Rating after verification:** {rating['reason']}; impact unchanged. "
            "The Analyzer's rating above stays as it is.")


def _section_id(t: dict) -> str:
    return f"{_slug(t.get('id'))}-verification"


def _mark(t: dict) -> str:
    """The line under a tested finding's heading: its result, linked to its section."""
    block = t["dynamic_verification"]
    return (f"{_RESULT_BADGE.get(block['verdict'], '')} **Runtime test: {_verdict(block)}** · "
            f"[result below](#{_section_id(t)})")


def _section(t: dict, results: dict, *, head: bool = True) -> list[str]:
    """A tested finding's section; without `head`, for the HTML copy that draws its own, no anchor, heading or
    result square."""
    block = t["dynamic_verification"]
    square = f"{_RESULT_BADGE.get(block['verdict'], '')} " if head else ""
    out = [f'<a id="{_section_id(t)}"></a>', "##### Dynamic verification", ""] if head else []
    out += [f"**Verdict:** {square}{_verdict(block)} · tested {_when(block.get('verified_at'))} "
            f"by AppSec Verifier {block.get('verifier_version')}",
            "", _rating_line(block["rating"])]
    if block.get("coverage") == "partial":
        out += ["", "Not every declared variant has a checked result; the verdict covers the tested variants only."]
    refs = [v.get("result_ref") for v in block.get("variants") or []] or [block.get("result_ref")]
    rows = [results[ref] for ref in refs if ref in results]
    if rows:
        lead = _lead(rows)
        if lead and (shown := _shown(lead, detail=False)):
            out += ["", "**What the test showed:** " + shown]
        if limits := _proof_limits(rows):
            out += ["", "**Limits:** " + limits]
    for r in rows:
        ref = r["result_id"]
        if block.get("variants"):
            out += ["", f"**Variant {_one_line(r['finding_ref'].get('variant'))}:** {_verdict(r)}"]
        out += _supporting_lines(r)
        if r.get("retained"):
            build = r.get("tested_build") or {}
            out += ["", "Retained from a previous run. Tested build: "
                    + _one_line(build.get("detected_build") or build.get("build_match") or "unknown") + "."]
        if r.get("rationale"):            # the model's words as text, as in verification.md: no section, no markup
            out += ["", "**Test agent's explanation** (not proof)", "", _fenced(str(r["rationale"]), "text")]
        out += _poc_markdown(r, level=6, links=f"{_slug(t.get('id'))}-{_slug(ref)}")
        out += _technical_review_markdown(r, 6)
    return out + _evidence_markdown(rows, 6)


def _counts(tested: list[dict]) -> str:
    tally: dict[str, int] = {}
    for t in tested:
        verdict = t["dynamic_verification"]["verdict"]
        tally[verdict] = tally.get(verdict, 0) + 1
    return " · ".join(f"{n} {_VERDICT_LABEL.get(v, v)}" for v, n in tally.items()) or "none"


def _runtime_label(doc: dict, tested: list[dict]) -> str:
    """The label that says when the run tested findings in the running application and how many it verified."""
    when = _when(doc["meta"].get("generated"))
    if not tested:
        return f"`runtime test {when}: no finding tested`"
    verified = sum(1 for t in tested if t["dynamic_verification"]["verdict"] in VERIFIED_VERDICTS)
    return f"`runtime-tested {when}: {verified} of {len(tested)} verified`"


def _summary(annotated: dict, doc: dict, tested: list[dict], placed: set, *, not_tested: int) -> list[str]:
    meta, run = doc["meta"], annotated.get("dynamic_verification") or {}
    target = (meta.get("target") or {}).get("base_url")
    report = _one_line(run.get("verification_report"))
    out = ["## Dynamic verification", "",
           f"_Added by AppSec Verifier {run.get('verifier_version')} from `{report}`, "
           f"generated {_when(run.get('generated'))}. The Analyzer's ratings stay as they are; the rating after "
           f"verification stands next to them and follows fixed rules. The proofs of concept and screenshots in "
           f"this copy {TARGET_DATA_NOTE}._", "",
           f"Target `{_one_line(target)}` · {len(tested)} findings tested: {_counts(tested)}"
           + (f" · {not_tested} not tested." if not_tested else ".")]
    if not tested:
        return out
    out += ["", "| Finding | Verdict | Severity (Analyzer) | After verification |", "| --- | --- | --- | --- |"]
    changed = 0
    for t in tested:
        block, rating = t["dynamic_verification"], t["dynamic_verification"]["rating"]
        tid = _cell(_display_id(t.get("id")))          # the id the Analyzer's report shows, F-NNN for T-NNN
        link = f"[{tid}](#{str(t.get('id')).lower()})" if t.get("id") in placed else tid
        after = _cell(rating["after_verification"]["severity"]) + (" (changed)" if rating["changed"] else "")
        changed += rating["changed"]
        verdict = f"[{_RESULT_BADGE.get(block['verdict'], '')} {_cell(_verdict(block))}](#{_section_id(t)})"
        out.append(f"| {link} {_cell(t.get('title'))} | {verdict} | "
                   f"{_cell(rating['analyzer']['severity'])} | {after} |")
    out += ["", f"{changed} of {len(tested)} ratings changed." if changed else "No rating changed."]
    return out


# ── the HTML copy ───────────────────────────────────────────────────────────

_BADGE_TEXT = {"confirmed": "verified", "shown-without-exploit": "verified without exploit",
               "not-reproducible": "not reproduced", "blocked-by-control": "blocked by a control",
               SUPPORTING: LABEL, "inconclusive": "undecided"}
_STYLE = """<style>
/* AppSec Verifier: the results of the runtime test (VER-038) */
.ver-badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:.78em;font-weight:700;
letter-spacing:.04em;text-transform:uppercase;white-space:nowrap;vertical-align:middle;background:#6e7781;color:#fff}
.ver-badge.is-verified{background:#cf222e}
.ver-badge.is-supporting{background:#ff983d;color:#1a1a1a}
.ver-badge.is-undecided{background:#d4a72c;color:#1a1a1a}
.ver-box,.ver-summary{border:1px solid #d0d7de;border-left:5px solid #6e7781;border-radius:6px;
background:#f6f8fa;padding:2px 14px 8px;margin:12px 0 16px}
.ver-box.is-verified{border-left-color:#cf222e;background:#fff8f8}
.ver-box.is-supporting{border-left-color:#ed7917;background:#fff5e8}
.ver-box.is-undecided{border-left-color:#d4a72c;background:#fffbeb}
.ver-summary{border-left-color:#0969da}
.ver-head{margin:8px 0}
.ver-box table,.ver-summary table{table-layout:auto}
.ver-box h5,.ver-box h6{font-size:1em;margin:14px 0 6px}
.ver-mark{margin:4px 0 10px}
img.ver-shot{max-width:100%;border:1px solid #d0d7de}
</style>
"""
_HTML_AFTER_ANCHOR = re.compile(r'(?:<a id="[^"<>]*"></a>|\s)*(?:</p>)?\s*', re.I)
_HTML_CARD = re.compile(r'<(details|section)\b[^>]*\bclass="[^"]*\bcard\b[^"]*"[^>]*>', re.I)
_HTML_OPEN = re.compile(r"\sopen\b", re.I)
_HTML_NESTED = {"details": re.compile(r"</?details\b[^>]*>", re.I), "section": re.compile(r"</?section\b[^>]*>", re.I)}
_HTML_HEADING = re.compile(r"\s*<h[1-6]\b[^>]*>.*?</h[1-6]>", re.I | re.S)
_HTML_NAV = re.compile(r"<nav\b.*?</nav>", re.I | re.S)
_HTML_STOP = re.compile(r'<p>\s*<a id="t-\d+"></a>|<h[1-4][\s>]|</?(?:details|div|section)\b[^>]*>|</body>', re.I)
_HTML_H2 = re.compile(r"<h2\b([^>]*)>", re.I)
_HTML_ID = re.compile(r'\bid="([^"]*)"')
_HTML_LABELS = re.compile(r"<p><code>[^<]*</code>(?: · <code>[^<]*</code>)*</p>")
_HTML_NOT_TESTED = "<code>not tested at runtime</code>"
_MD_ANCHOR = re.compile(r'<a id="[a-z0-9_-]{1,200}"></a>')
_MD_SUMMARY = re.compile(r"<summary>([^<>]*)</summary>")
_MD_FENCE = re.compile(r"(`{3,})([A-Za-z0-9_-]*)")
_MD_HEADING = re.compile(r"(#{1,6}) (.+)")
_MD_IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
_MD_LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)\)")
_MD_CELL = re.compile(r"(?<!\\)\|")
_HREF = re.compile(r"#[A-Za-z0-9_-]{1,200}|(?!/)[A-Za-z0-9._~%/-]{1,400}(?:#[A-Za-z0-9_-]{1,200})?")
_SHOT = re.compile(r"evidence/[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.(?:png|jpe?g)", re.I)


def annotate_html(page: str, annotated: dict, doc: dict, out_dir: Path) -> str:
    """The HTML report with the verification results; `annotated` is the output of annotate_assessment and
    `out_dir` the run's directory, whose screenshots are embedded."""
    results, blocks, tested = _tested(annotated, doc)
    edits: list[tuple[int, int, str]] = []
    placed, unplaced = set(), []
    for t in tested:
        card = _html_card(page, str(t.get("id") or ""))
        if card is None:
            unplaced.append(t)
            continue
        placed.add(t.get("id"))
        mark_at, end_at, open_at = card
        # The section first: at the same position the mark, applied later, comes before it.
        edits.append((end_at, end_at, "\n" + _html_section(t, results, out_dir) + "\n"))
        edits.append((mark_at, mark_at, "\n" + _html_mark(t) + "\n"))
        if open_at is not None:
            edits.append((open_at, open_at, " open"))
    edits += _html_label(page, _runtime_label(doc, tested).strip("`"))
    summary_at, target = _html_summary_insert(page)
    summary = _html_summary(annotated, doc, tested, placed, not_tested=len(blocks) - len(tested))
    edits.append((summary_at, summary_at, summary + "\n"))
    for at in _html_contents_entries(page, target, summary_at) if target else []:
        edits.append((at, at, '<li><a href="#dynamic-verification">Dynamic verification</a></li>\n'))
    head = page.lower().find("</head>")
    edits.append((head, head, _STYLE) if head >= 0 else (summary_at, summary_at, _STYLE))
    if unplaced:
        end = page.lower().rfind("</body>")
        end = end if end >= 0 else len(page)
        edits.append((end, end, _html_unplaced(unplaced, results, out_dir)))
    for start, stop, text in sorted(edits, key=lambda edit: edit[0], reverse=True):
        page = page[:start] + text + page[stop:]
    return page


def _html_card(page: str, threat_id: str) -> tuple[int, int, int | None] | None:
    """Where a finding's mark and section go, and where ` open` unfolds it: (after its heading, the end of its
    entry, the position before the `>` of a folded card's tag or None). None without exactly one anchor.
    A finding's card is a `<section>`, or a `<details>` that folds it; mark and section go inside."""
    if not threat_id:
        return None
    needle = f'<a id="{threat_id.lower()}"></a>'
    at = page.find(needle)
    if at < 0 or page.find(needle, at + 1) >= 0:
        return None
    pos = _HTML_AFTER_ANCHOR.match(page, at + len(needle)).end()
    card = _HTML_CARD.match(page, pos)
    if card:
        tag, depth = card.group(1).lower(), 1
        for m in _HTML_NESTED[tag].finditer(page, card.end()):
            depth += -1 if m.group().startswith("</") else 1
            if depth == 0:
                break
        else:
            return None
        if tag == "section":
            heading = _HTML_HEADING.match(page, card.end())
            return (heading.end() if heading else card.end()), m.start(), None
        summary = page.find("</summary>", card.end(), m.start())
        mark_at = summary + len("</summary>") if summary >= 0 else card.end()
        return mark_at, m.start(), None if _HTML_OPEN.search(card.group()) else card.end() - 1
    heading = _HTML_HEADING.match(page, pos)
    mark_at = heading.end() if heading else pos
    depth = 0
    for m in _HTML_STOP.finditer(page, mark_at):
        token = m.group().lower()
        if token.startswith(("<details", "<div", "<section")):
            depth += 1
        elif token.startswith("</") and token != "</body>":
            if depth == 0:                      # the end of a container the finding stands in
                return mark_at, m.start(), None
            depth -= 1
        elif depth == 0:                        # the next finding, a heading of level 1 to 4, or the end
            return mark_at, m.start(), None
    return mark_at, len(page), None


def _html_label(page: str, label: str) -> list[tuple[int, int, str]]:
    """The run's label under the title, as for the Markdown copy (_labels): in place of `not tested at runtime`,
    added to the labels without it, or in a paragraph of its own after the generator line or the title."""
    h2 = _HTML_H2.search(page)
    end = h2.start() if h2 else len(page)
    code = f"<code>{html.escape(label)}</code>"
    at = page.find(_HTML_NOT_TESTED, 0, end)
    if at >= 0:
        return [(at, at + len(_HTML_NOT_TESTED), code)]
    labels = _HTML_LABELS.search(page, 0, end)
    if labels:
        return [(labels.end() - 4, labels.end() - 4, f" · {code}")]
    for pattern in (r"<p><em>Generated by [^<]*</em></p>", r"</h1>"):
        m = re.compile(pattern, re.I).search(page, 0, end)
        if m:
            return [(m.end(), m.end(), f"\n<p>{code}</p>")]
    return []


def _html_summary_insert(page: str) -> tuple[int, str | None]:
    """Before the first second-level section outside the contents that is neither the changelog nor the table of
    contents, with that section's id; else after the title, else at the start of the body."""
    navs = [m.span() for m in _HTML_NAV.finditer(page)]
    for m in _HTML_H2.finditer(page):
        found = _HTML_ID.search(m.group(1))
        target = found.group(1) if found else None
        if target not in ("changelog", "table-of-contents") and not any(a <= m.start() < b for a, b in navs):
            return m.start(), target
    for pattern in (r"</h1>", r"<body\b[^>]*>"):
        m = re.compile(pattern, re.I).search(page)
        if m:
            return m.end(), None
    return 0, None


def _html_contents_entries(page: str, target: str, before: int) -> list[int]:
    """Where the lists of contents ahead of the summary list the section it precedes, folded or not; the summary's
    entry goes before each."""
    entry = re.compile(rf'<li>\s*(?:<details>\s*<summary>\s*)?<a href="#{re.escape(target)}"', re.I)
    return [m.start() for m in entry.finditer(page, 0, before)]


def _kind(verdict: str) -> str:
    """The colour of a result, by what it asks of the reader, as in verification.md (VER-013)."""
    if verdict == SUPPORTING:
        return "is-supporting"
    return ("is-verified" if verdict in VERIFIED_VERDICTS else "is-undecided" if verdict == "inconclusive"
            else "is-not-verified")


def _html_badge(block: dict) -> str:
    verdict = block["verdict"]
    label = _BADGE_TEXT.get(verdict, _one_line(verdict))
    text = " · ".join([label, *block.get("review_flags", [])])
    return f'<span class="ver-badge {_kind(verdict)}">Runtime · {html.escape(text)}</span>'


def _html_mark(t: dict) -> str:
    block = t["dynamic_verification"]
    confidence = f" {html.escape(_one_line(block['confidence']))} confidence" if block.get("confidence") else ""
    return (f'<p class="ver-mark">{_html_badge(block)}{confidence} · '
            f'<a href="#{_section_id(t)}">result of the runtime test below</a></p>')


def _html_section(t: dict, results: dict, out_dir: Path) -> str:
    block = t["dynamic_verification"]
    return (f'<div class="ver-box {_kind(block["verdict"])}" id="{_section_id(t)}">\n'
            f'<p class="ver-head">{_html_badge(block)} <strong>Dynamic verification</strong></p>\n'
            f"{_md_html(_section(t, results, head=False), out_dir)}\n</div>")


def _html_summary(annotated: dict, doc: dict, tested: list[dict], placed: set, *, not_tested: int) -> str:
    """The summary of the Markdown copy (_summary), with the results as badges linked to their sections."""
    e = html.escape
    meta, run = doc["meta"], annotated.get("dynamic_verification") or {}
    target = (meta.get("target") or {}).get("base_url")
    out = ['<h2 id="dynamic-verification">Dynamic verification</h2>', '<div class="ver-summary">',
           f"<p><em>Added by AppSec Verifier {e(_one_line(run.get('verifier_version')))} from "
           f"<code>{e(_one_line(run.get('verification_report')))}</code>, generated {e(_when(run.get('generated')))}."
           " The Analyzer's ratings stay as they are; the rating after verification stands next to them and follows "
           f"fixed rules. The proofs of concept and screenshots in this copy {TARGET_DATA_NOTE}.</em></p>",
           f"<p>Target <code>{e(_one_line(target))}</code> · {len(tested)} findings tested: {e(_counts(tested))}"
           + (f" · {not_tested} not tested." if not_tested else ".") + "</p>"]
    if tested:
        out += ["<table>", "<thead><tr><th>Finding</th><th>Result</th><th>Severity (Analyzer)</th>"
                "<th>After verification</th></tr></thead>", "<tbody>"]
        changed = 0
        for t in tested:
            block, rating = t["dynamic_verification"], t["dynamic_verification"]["rating"]
            finding = e(_one_line(_display_id(t.get("id"))))
            if t.get("id") in placed:
                finding = f'<a href="#{_slug(t.get("id"))}">{finding}</a>'
            confidence = f" {e(_one_line(block['confidence']))}" if block.get("confidence") else ""
            after = e(_one_line(rating["after_verification"]["severity"]))
            after = f"<strong>{after} (changed)</strong>" if rating["changed"] else after
            changed += rating["changed"]
            out.append(f"<tr><td>{finding} {e(_one_line(t.get('title')))}</td>"
                       f'<td><a href="#{_section_id(t)}">{_html_badge(block)}</a>{confidence}</td>'
                       f"<td>{e(_one_line(rating['analyzer']['severity']))}</td><td>{after}</td></tr>")
        out += ["</tbody>", "</table>",
                f"<p>{changed} of {len(tested)} ratings changed.</p>" if changed else "<p>No rating changed.</p>"]
    return "\n".join([*out, "</div>"])


def _html_unplaced(unplaced: list[dict], results: dict, out_dir: Path) -> str:
    out = ['<h2 id="dynamic-verification-findings-not-placed">Dynamic verification: findings not placed</h2>',
           "<p>These tested findings have no unique anchor in the Analyzer's report, so their results stand here.</p>"]
    for t in unplaced:
        out += [f"<h4>{html.escape(_one_line(_display_id(t.get('id'))))} · {html.escape(_one_line(t.get('title')))}"
                "</h4>", _html_section(t, results, out_dir)]
    return "\n".join(out) + "\n"


# ── Markdown of this module as HTML ─────────────────────────────────────────

def _md_html(lines: list[str], out_dir: Path, hrefs: frozenset = frozenset()) -> str:
    """The Markdown this module and verification.md write as HTML: headings, paragraphs, lists, tables, code fences,
    anchor lines, the appendix's folds and screenshots. Every text is escaped; nothing else becomes markup. `hrefs`
    are links the code wrote that may leave the run's directory, such as the one to the Analyzer's report."""
    lines = "\n".join(lines).split("\n")           # a fenced block (_fenced) comes as one item
    out: list[str] = []
    para: list[str] = []
    items: list[str] = []

    def flush() -> None:
        if para:
            out.append(f"<p>{_md_inline(' '.join(para), hrefs)}</p>")
            para.clear()
        if items:
            out.append("<ul>" + "".join(f"<li>{_md_inline(item, hrefs)}</li>" for item in items) + "</ul>")
            items.clear()

    i = 0
    while i < len(lines):
        line = lines[i]
        fence = _MD_FENCE.fullmatch(line)
        if fence:                                   # until a line of at least as many backticks (_fenced)
            flush()
            ticks, body = fence.group(1), []
            i += 1
            while i < len(lines) and not (lines[i].startswith(ticks) and not lines[i].strip("`")):
                body.append(lines[i])
                i += 1
            lang = f' class="language-{fence.group(2)}"' if fence.group(2) else ""
            out.append(f"<pre><code{lang}>{html.escape(chr(10).join(body))}</code></pre>")
        elif _MD_ANCHOR.fullmatch(line) or line in ("<details>", "</details>"):
            flush()
            out.append(line)
        elif summary := _MD_SUMMARY.fullmatch(line):
            flush()
            out.append(f"<summary>{_md_plain(summary.group(1))}</summary>")
        elif heading := _MD_HEADING.fullmatch(line):
            flush()
            level = len(heading.group(1))
            out.append(f"<h{level}>{_md_inline(heading.group(2), hrefs)}</h{level}>")
        elif line.startswith("|") and i + 1 < len(lines) and re.fullmatch(r"\|[\s:|-]*-[\s:|-]*", lines[i + 1]):
            flush()
            rows = [_md_cells(line)]
            i += 2
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(_md_cells(lines[i]))
                i += 1
            head = "".join(f"<th>{_md_inline(c, hrefs)}</th>" for c in rows[0])
            body = "".join("<tr>" + "".join(_md_cell(c, n, hrefs) for n, c in enumerate(row)) + "</tr>"
                           for row in rows[1:])
            out.append(f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
            continue
        elif image := _MD_IMAGE.fullmatch(line.strip()):
            flush()
            out.append(_md_figure(image.group(1), image.group(2), out_dir))
        elif not line.strip():
            flush()
        elif line.startswith("- "):
            if para:
                flush()
            items.append(line[2:].strip())
        elif items and line.startswith("  "):       # a list item continued on the next line
            items[-1] += " " + line.strip()
        else:
            if items:
                flush()
            para.append(line.strip())
        i += 1
    flush()
    return "\n".join(out)


def _md_cell(text: str, column: int, hrefs: frozenset) -> str:
    """Only the generated anchor immediately before its own finding id can be markup in a table."""
    anchor = ""
    if column == 0 and (match := _MD_ANCHOR.match(text)):
        name, sep, _ = text[match.end():].partition(" · ")
        if sep and match.group() == f'<a id="{_slug(name)}"></a>':
            anchor, text = match.group(), text[match.end():]
    return f"<td>{anchor}{_md_inline(text, hrefs)}</td>"


def _md_cells(row: str) -> list[str]:
    cells = row.strip().removeprefix("|")
    cells = cells[:-1] if cells.endswith("|") and not cells.endswith("\\|") else cells
    return [c.strip().replace("\\|", "|") for c in _MD_CELL.split(cells)]


def _md_inline(text: str, hrefs: frozenset = frozenset()) -> str:
    """Code spans, links to anchors and files of the run, and bold; all text escaped."""
    out = []
    for piece in re.split(r"(`[^`]+`)", text):
        if len(piece) > 1 and piece.startswith("`") and piece.endswith("`"):
            out.append(f"<code>{html.escape(piece[1:-1])}</code>")
            continue
        last = 0
        for m in _MD_LINK.finditer(piece):
            out.append(_md_plain(piece[last:m.start()]))
            bang, label, href = m.groups()
            if bang or not (_safe_href(href) or href in hrefs):
                out.append(_md_plain(m.group(0) if bang else label))
            else:
                out.append(f'<a href="{html.escape(href)}">{_md_plain(label)}</a>')
            last = m.end()
        out.append(_md_plain(piece[last:]))
    return "".join(out)


def _md_plain(text: str) -> str:
    """Text as a Markdown renderer shows it (_inline writes < as &lt;), escaped, with **bold**."""
    return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", html.escape(html.unescape(text)))


def _safe_href(href: str) -> bool:
    """An anchor, or a relative path below the run's directory: no scheme, no absolute path, no way up."""
    return bool(_HREF.fullmatch(href)) and ".." not in unquote(href.split("#")[0]).split("/")


def _md_figure(alt: str, src: str, out_dir: Path) -> str:
    """A screenshot of the run, embedded since the report's content security policy allows images only as data:
    URIs, and linked to its file; any other image is named, not shown."""
    uri = _data_uri(out_dir, src)
    if uri is None:
        return f"<p>Screenshot not embedded: <code>{html.escape(src)}</code></p>"
    image = f'<img class="ver-shot" src="{uri}" alt="{html.escape(html.unescape(alt))}" />'
    return f'<p><a href="{html.escape(src)}">{image}</a></p>'


def _data_uri(out_dir: Path, src: str) -> str | None:
    """A PNG or JPEG file in the run's evidence directory as a data: URI; None for any other path or content."""
    if not _SHOT.fullmatch(src):
        return None
    path = Path(out_dir) / src
    if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
        return None
    data = _read_bounded(path, MAX_FIGURE_BYTES)
    if len(data) > MAX_FIGURE_BYTES:
        return None
    kind = ("image/png" if data.startswith(b"\x89PNG\r\n\x1a\n") else
            "image/jpeg" if data.startswith(b"\xff\xd8\xff") else None)
    return f"data:{kind};base64,{base64.b64encode(data).decode('ascii')}" if kind else None

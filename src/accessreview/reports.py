"""Write findings, per-reviewer recertification files and an HTML summary."""
from __future__ import annotations

import html
from collections import Counter, defaultdict
from pathlib import Path

from .model import SEVERITY_ORDER, Finding, Identity
from .recommend import REVIEW_COLUMNS, ReviewLine
from .util import slug, write_csv, write_json

RISK_ORDER = {**SEVERITY_ORDER, "none": 9}

FINDING_COLUMNS = ["finding_id", "rule_id", "rule_name", "category", "severity", "effect", "status",
                   "identity", "display_name", "department", "entitlements", "message", "remediation", "exception_id"]

CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#1f2328;background:#f6f8fa}
header{background:#0d2538;color:#fff;padding:20px 32px}
header h1{margin:0;font-size:22px} header p{margin:4px 0 0;opacity:.8;font-size:14px}
main{padding:24px 32px;max-width:1400px}
.kpis{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:24px}
.kpi{background:#fff;border:1px solid #d0d7de;border-radius:8px;padding:14px 18px;min-width:140px}
.kpi b{display:block;font-size:26px} .kpi span{font-size:13px;color:#57606a}
h2{font-size:17px;margin:28px 0 10px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;border:1px solid #d0d7de}
th,td{padding:7px 9px;border-bottom:1px solid #eaeef2;text-align:left;vertical-align:top}
th{background:#f0f3f6;position:sticky;top:0}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600}
.critical{background:#ffd8d3;color:#82071e}.high{background:#ffe2c2;color:#7a3600}
.medium{background:#fff3b0;color:#6b5000}.low{background:#dbeafe;color:#0b3d91}.none{background:#eaeef2;color:#57606a}
.REVOKE{color:#b42318;font-weight:700}.KEEP{color:#1a7f37;font-weight:700}
.note{background:#fff8c5;border:1px solid #d4a72c;border-radius:8px;padding:12px 16px;font-size:14px}
a{color:#0969da}
.nw{white-space:nowrap}
"""


def _e(v) -> str:
    return html.escape(str(v if v is not None else ""))


def _page(title: str, subtitle: str, body: str) -> str:
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{_e(title)}</title>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'><style>{CSS}</style></head>"
            f"<body><header><h1>{_e(title)}</h1><p>{_e(subtitle)}</p></header><main>{body}</main></body></html>")


def finding_rows(findings: list[Finding], identities: dict[str, Identity]) -> list[dict]:
    ents = {e.eid: e for i in identities.values() for e in i.entitlements}
    rows = []
    for f in sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.rule_id, f.identity_key)):
        ident = identities[f.identity_key]
        rows.append({
            "finding_id": f.finding_id, "rule_id": f.rule_id, "rule_name": f.rule_name, "category": f.category,
            "severity": f.severity, "effect": f.effect, "status": f.status,
            "identity": ident.upn or (ident.aws.username if ident.aws else ident.key),
            "display_name": ident.display_name, "department": ident.department,
            "entitlements": "; ".join(f"{ents[i].system}:{ents[i].label}" for i in f.entitlement_ids if i in ents),
            "message": f.message, "remediation": f.remediation, "exception_id": f.exception_id,
            "evidence": f.evidence,
        })
    return rows


def write_reports(out: Path, meta: dict, findings: list[Finding], identities: dict[str, Identity],
                  lines: list[ReviewLine], rules: list[dict]) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    frows = finding_rows(findings, identities)
    write_csv(out / "findings.csv", frows, FINDING_COLUMNS)
    write_json(out / "findings.json", frows)
    write_json(out / "review-lines.json", [l.as_dict() for l in lines])

    by_reviewer: dict[str, list[ReviewLine]] = defaultdict(list)
    for l in lines:
        by_reviewer[l.reviewer].append(l)
    reviewer_files = {}
    for reviewer, rlines in sorted(by_reviewer.items()):
        # Reviewers see what needs attention first: REVOKE, then flagged KEEPs, then the rest.
        rlines.sort(key=lambda l: (l.recommendation != "REVOKE", RISK_ORDER.get(l.risk, 9), l.display_name, l.system, l.entitlement))
        name = slug(reviewer)
        write_csv(out / "recert" / f"{name}.csv", [l.as_dict() for l in rlines], REVIEW_COLUMNS)
        (out / "recert" / f"{name}.html").write_text(_reviewer_html(meta, reviewer, rlines), encoding="utf-8")
        reviewer_files[reviewer] = name

    summary = _summary(meta, findings, identities, lines, rules, by_reviewer)
    write_json(out / "summary.json", summary)
    (out / "index.html").write_text(_index_html(meta, summary, frows, by_reviewer, reviewer_files), encoding="utf-8")
    return summary


def _summary(meta, findings, identities, lines, rules, by_reviewer) -> dict:
    open_f = [f for f in findings if f.status == "open"]
    per_rule = Counter(f.rule_id for f in open_f)
    return {
        "campaign_id": meta["campaign_id"],
        "as_of": meta["as_of"],
        "identities": len(identities),
        "identities_by_source": {
            "entra_and_aws": sum(1 for i in identities.values() if i.entra and i.aws),
            "entra_only": sum(1 for i in identities.values() if i.entra and not i.aws),
            "aws_only": sum(1 for i in identities.values() if i.aws and not i.entra),
        },
        "review_lines": len(lines),
        "recommend_revoke": sum(1 for l in lines if l.recommendation == "REVOKE"),
        "recommend_keep": sum(1 for l in lines if l.recommendation == "KEEP"),
        "reviewers": len(by_reviewer),
        "findings_open": len(open_f),
        "findings_excepted": sum(1 for f in findings if f.status == "excepted"),
        "findings_by_severity": {s: sum(1 for f in open_f if f.severity == s) for s in SEVERITY_ORDER if s != "info"},
        "findings_by_rule": {r["id"]: per_rule.get(r["id"], 0) for r in rules if r.get("enabled", True)},
        "identities_with_findings": len({f.identity_key for f in open_f}),
        "rules_evaluated": sum(1 for r in rules if r.get("enabled", True)),
        "rules_triggered": sum(1 for r in rules if per_rule.get(r["id"])),
    }


def _index_html(meta, s, frows, by_reviewer, files) -> str:
    kp = [("Identities", s["identities"]), ("Review lines", s["review_lines"]),
          ("Recommend revoke", s["recommend_revoke"]), ("Open findings", s["findings_open"]),
          ("Critical", s["findings_by_severity"]["critical"]), ("High", s["findings_by_severity"]["high"]),
          ("Reviewers", s["reviewers"])]
    kpis = "".join(f"<div class='kpi'><b>{v}</b><span>{_e(k)}</span></div>" for k, v in kp)
    rule_rows = "".join(f"<tr><td>{_e(r)}</td><td>{n}</td></tr>" for r, n in s["findings_by_rule"].items())
    rev_rows = "".join(
        f"<tr><td><a href='recert/{files[r]}.html'>{_e(r)}</a></td><td>{len(ls)}</td>"
        f"<td class='REVOKE'>{sum(1 for l in ls if l.recommendation == 'REVOKE')}</td>"
        f"<td><a href='recert/{files[r]}.csv'>{files[r]}.csv</a></td></tr>"
        for r, ls in sorted(by_reviewer.items()))
    f_rows = "".join(
        f"<tr><td><span class='sev {_e(f['severity'])}'>{_e(f['severity'])}</span></td><td>{_e(f['rule_id'])}</td>"
        f"<td>{_e(f['display_name'])}<br><small>{_e(f['identity'])}</small></td><td>{_e(f['department'])}</td>"
        f"<td>{_e(f['message'])}</td><td>{_e(f['effect'])}</td><td>{_e(f['status'])}"
        f"{'<br><small>' + _e(f['exception_id']) + '</small>' if f['exception_id'] else ''}</td></tr>"
        for f in frows)
    body = (f"<div class='kpis'>{kpis}</div>"
            "<div class='note'><b>Nothing has been changed.</b> This report only recommends. Reviewers record KEEP or REVOKE "
            "in their CSV, then <code>accessreview plan</code> builds a change plan that a separate approver must sign off "
            "with <code>accessreview approve</code> before <code>accessreview apply</code> will act on it.</div>"
            f"<h2>Recertification packets</h2><table><tr><th>Reviewer</th><th>Lines</th><th>Revoke recommended</th><th>Decision file</th></tr>{rev_rows}</table>"
            f"<h2>Findings by rule</h2><table style='width:auto'><tr><th>Rule</th><th>Open findings</th></tr>{rule_rows}</table>"
            f"<h2>All findings</h2><table><tr><th>Severity</th><th>Rule</th><th>Identity</th><th>Department</th><th>Detail</th><th>Effect</th><th>Status</th></tr>{f_rows}</table>")
    return _page(f"Access review {meta['campaign_id']}", f"As of {meta['as_of']} · generated {meta['generated_at']}", body)


def _reviewer_html(meta, reviewer: str, lines: list[ReviewLine]) -> str:
    revoke = sum(1 for l in lines if l.recommendation == "REVOKE")
    people = len({l.identity for l in lines})
    rows = "".join(
        f"<tr><td class='nw'>{_e(l.review_id)}</td><td>{_e(l.display_name)}<br><small>{_e(l.identity)}</small></td>"
        f"<td>{_e(l.system)}</td><td>{_e(l.entitlement)}<br><small>{_e(l.entitlement_type)}{' · privileged' if l.privileged else ''}</small></td>"
        f"<td class='nw'>{_e(l.last_activity)}</td><td><span class='sev {_e(l.risk)}'>{_e(l.risk)}</span></td>"
        f"<td class='{_e(l.recommendation)}'>{_e(l.recommendation)}</td><td>{_e(l.reason)}</td></tr>"
        for l in lines)
    body = (f"<div class='kpis'><div class='kpi'><b>{people}</b><span>People</span></div>"
            f"<div class='kpi'><b>{len(lines)}</b><span>Entitlements</span></div>"
            f"<div class='kpi'><b>{revoke}</b><span>Recommended revoke</span></div></div>"
            "<div class='note'>Record your decision for every line in the <b>decision</b> column of "
            f"<code>{_e(slug(reviewer))}.csv</code>: <b>KEEP</b> or <b>REVOKE</b>. If you keep access the tool "
            "recommends revoking, a <b>decision_comment</b> with the business justification is required.</div>"
            f"<h2>Lines to certify</h2><table><tr><th>ID</th><th>Person</th><th>System</th><th>Entitlement</th>"
            f"<th>Last activity</th><th>Risk</th><th>Recommendation</th><th>Why</th></tr>{rows}</table>")
    return _page(f"Access recertification: {reviewer}", f"Campaign {meta['campaign_id']} · as of {meta['as_of']}", body)

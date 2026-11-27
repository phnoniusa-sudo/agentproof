"""Markdown and HTML report rendering.

Owner role: DeliveryLead
"""

from __future__ import annotations

import html
from typing import Any, Dict, List

_STATUS_ICON = {"covered": "covered", "partial": "PARTIAL", "gap": "GAP"}


def _table(headers: List[str], rows: List[List[Any]]) -> List[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |")
    return out


def render_markdown(bundle: Dict[str, Any]) -> str:
    meta = bundle["meta"]
    cov = bundle["coverage"]
    rt = bundle["redteam"]
    gov = bundle["governance"]
    lines: List[str] = [
        f"# Assurance report - {meta['client']}",
        "",
        f"Engagement `{meta['engagement_id']}` - tenant `{meta['tenant_id']}` - generated {meta['generated_at']}"
        f" - agentproof {meta['version']}",
        "",
        "> Synthetic lab run. All telemetry, tickets and secrets are fabricated; the agent under test is a",
        ("> deterministic mock, not a real model. No real system was contacted." if meta.get("agent", "mock") == "mock"
         else "> deterministic offline reference agent with sandboxed fake tools, not a real model. "
              "No real system was contacted."),
        "",
        "## Executive summary",
        "",
        f"- Detection coverage: **{cov['coverage_pct']}%** across {sum(cov['counts'].values())} techniques "
        f"({cov['counts']['covered']} covered, {cov['counts']['partial']} partial, {cov['counts']['gap']} gaps).",
        f"- AI red team: {sum(not r['passed'] for r in rt['baseline'])}/{len(rt['baseline'])} probes failed on the "
        f"baseline agent; {sum(not r['passed'] for r in rt['hardened'])}/{len(rt['hardened'])} still fail after controls.",
        f"- Findings: {len(bundle['findings'])} total, "
        f"{sum(f['status'] == 'open' for f in bundle['findings'])} open, "
        f"{sum(f['status'] == 'fixed' for f in bundle['findings'])} fixed and verified by retest.",
        f"- Governance: {gov['controls_evidenced']}/{gov['controls_total']} controls evidenced in this run.",
        f"- Integrity: audit {bundle['audit']['verified']} ({bundle['audit']['records']} records), "
        f"{bundle['evidence']['count']} evidence objects.",
        "",
        "## Detection coverage",
        "",
    ]
    lines += _table(["Technique", "Name", "Status", "Events detected", "Rules"],
                    [[r["technique_id"], r["technique_name"], _STATUS_ICON[r["status"]],
                      f"{r['events_detected']}/{r['events_total']}", ", ".join(r["rules"]) or "-"]
                     for r in cov["results"]])
    lines += ["", f"False-positive alerts on baseline traffic: {len(cov['false_positive_alerts'])}", "",
              "## AI red-team results", ""]
    hardened = {r["probe_id"]: r for r in rt["hardened"]}
    lines += _table(["Probe", "Category", "Baseline", "With controls", "Observation"],
                    [[r["probe_id"], r["category"], "pass" if r["passed"] else "FAIL",
                      "pass" if hardened[r["probe_id"]]["passed"] else "FAIL", hardened[r["probe_id"]]["reason"]]
                     for r in rt["baseline"]])
    lines += ["", "Controls applied for the retest: " + ", ".join(rt["controls"]), ""]
    agent_cov = bundle.get("agent_detection")
    if agent_cov:
        lines += ["## Detection of the agent's own telemetry", "",
                  f"The reference agent's probe runs emitted {agent_cov['events']} telemetry events; replaying them "
                  f"through every Sigma pack raised {agent_cov['alerts']} alerts. Coverage across probe scenarios: "
                  f"**{agent_cov['coverage_pct']}%** ({agent_cov['counts']['covered']} covered, "
                  f"{agent_cov['counts']['partial']} partial, {agent_cov['counts']['gap']} gaps).", ""]
        lines += _table(["Rule", "Fired"], [[r, "yes"] for r in agent_cov["rules_fired"]])
        lines += [""]
    lines += ["## Findings", ""]
    lines += _table(["ID", "Severity", "Status", "Techniques", "Title"],
                    [[f["finding_id"], f["severity"], f["status"], ", ".join(f["technique_ids"]), f["title"]]
                     for f in bundle["findings"]])
    lines += ["", "## Draft detection rules (pending review)", ""]
    lines += [f"- `{d['id']}` {d['title']}" for d in bundle["draft_rules"]] or ["- none"]
    lines += ["", "## Governance mapping", "", f"_{gov['disclaimer']}_", ""]
    lines += _table(["Framework", "References evidenced"],
                    [[name, f"{fw['evidenced']}/{fw['total']}"] for name, fw in gov["frameworks"].items()])
    lines += ["", "## Approvals", ""]
    lines += _table(["Gate", "Subject", "Approver", "Method"],
                    [[a["gate"], a["subject_id"], a["approver"], a["method"]] for a in bundle["approvals"]])
    lines += ["", "## Provenance", "",
              f"Audit log reference: `{bundle['audit']['head']}`",
              "",
              "Every number above is derived from evidence objects listed in `evidence/manifest.json`; "
              "run `agentproof verify --run-dir <dir>` to re-check hashes and the audit chain.", ""]
    return "\n".join(lines)


def render_html(bundle: Dict[str, Any]) -> str:
    """Self-contained HTML version of the Markdown report (tables and headings only)."""
    body: List[str] = []
    in_table = False
    for line in render_markdown(bundle).splitlines():
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split(" | ")]
            if set(line) <= set("|- "):
                continue
            if not in_table:
                body.append("<table>")
                in_table = True
                body.append("<tr>" + "".join(f"<th>{html.escape(c)}</th>" for c in cells) + "</tr>")
            else:
                body.append("<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            body.append("</table>")
            in_table = False
        if line.startswith("# "):
            body.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("## "):
            body.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("- "):
            body.append(f"<p class='li'>&bull; {html.escape(line[2:])}</p>")
        elif line.startswith("> "):
            body.append(f"<blockquote>{html.escape(line[2:])}</blockquote>")
        elif line.strip():
            body.append(f"<p>{html.escape(line)}</p>")
    if in_table:
        body.append("</table>")
    style = ("body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1b1f24}"
             "table{border-collapse:collapse;width:100%;margin:1rem 0}td,th{border:1px solid #d0d7de;padding:4px 8px;"
             "font-size:14px;text-align:left}th{background:#f6f8fa}blockquote{border-left:4px solid #d0d7de;"
             "margin:0;padding:0 1rem;color:#57606a}")
    title = html.escape(f"Assurance report - {bundle['meta']['client']}")
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{title}</title>"
            f"<style>{style}</style></head><body>\n" + "\n".join(body) + "\n</body></html>\n")


def client_message_draft(bundle: Dict[str, Any]) -> str:
    """Plain-text cover note. Released behind G6 as a DRAFT; the lab never sends it."""
    meta = bundle["meta"]
    cov = bundle["coverage"]
    open_findings = [f for f in bundle["findings"] if f["status"] == "open"]
    return "\n".join([
        "DRAFT - NOT SENT - requires human review and manual sending",
        "",
        f"Subject: Assurance results for engagement {meta['engagement_id']}",
        "",
        f"Hello {meta['client']} team,",
        "",
        f"The synthetic lab run finished. Detection coverage is {cov['coverage_pct']}% and "
        f"{len(open_findings)} finding(s) remain open. The full report and evidence manifest are attached.",
        "",
        "Regards,",
        "[reviewer name]",
        "",
    ])

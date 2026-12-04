from __future__ import annotations

import json
import uuid
from datetime import datetime

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from cairn.server.db import get_conn
from cairn.server.services import get_project_or_404, vuln_from_row

router = APIRouter(tags=["reports"])

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SARIF_SEVERITY_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _format_timestamp(value: str | None) -> str:
    if not value:
        return "N/A"
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _load_report_data(conn, project_id: str):
    proj = get_project_or_404(conn, project_id)

    vulns = conn.execute(
        "SELECT * FROM vulnerabilities WHERE project_id = ? ORDER BY created_at",
        (project_id,),
    ).fetchall()
    vulns = [vuln_from_row(r) for r in vulns]
    vulns.sort(key=lambda v: SEVERITY_ORDER.get(v.severity, 99))

    facts = conn.execute(
        "SELECT id, description FROM facts WHERE project_id = ?",
        (project_id,),
    ).fetchall()
    facts_by_id = {f["id"]: f["description"] for f in facts}

    return proj, vulns, facts_by_id


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def _generate_json_report(conn, project_id: str) -> str:
    proj, vulns, facts_by_id = _load_report_data(conn, project_id)

    summary = {
        "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
    }
    for v in vulns:
        summary[v.severity] = summary.get(v.severity, 0) + 1

    report = {
        "project": {
            "id": proj["id"],
            "title": proj["title"],
            "status": proj["status"],
            "created_at": proj["created_at"],
        },
        "generated_at": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "total": len(vulns),
            "by_severity": summary,
        },
        "vulnerabilities": [
            {
                "id": v.id,
                "title": v.title,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "cwe_id": v.cwe_id,
                "owasp_category": v.owasp_category,
                "affected_component": v.affected_component,
                "description": v.description,
                "poc": v.poc,
                "remediation": v.remediation,
                "status": v.status,
                "fact_id": v.fact_id,
                "fact_description": facts_by_id.get(v.fact_id, ""),
                "created_at": v.created_at,
            }
            for v in vulns
        ],
    }
    return json.dumps(report, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def _generate_markdown_report(conn, project_id: str) -> str:
    proj, vulns, facts_by_id = _load_report_data(conn, project_id)

    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in vulns:
        summary[v.severity] = summary.get(v.severity, 0) + 1

    confirmed = [v for v in vulns if v.status == "confirmed"]
    potential = [v for v in vulns if v.status == "potential"]

    lines: list[str] = []
    lines.append(f"# Penetration Test Report: {proj['title']}")
    lines.append("")
    lines.append(f"**Project ID:** {proj['id']}")
    lines.append(f"**Status:** {proj['status']}")
    lines.append(f"**Created:** {_format_timestamp(proj['created_at'])}")
    lines.append(f"**Report generated:** {_format_timestamp(datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'))}")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"Total vulnerabilities found: **{len(vulns)}**")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ("critical", "high", "medium", "low", "info"):
        count = summary[sev]
        lines.append(f"| {sev.upper()} | {count} |")
    lines.append("")

    if confirmed:
        lines.append(f"- **Confirmed:** {len(confirmed)}")
    if potential:
        lines.append(f"- **Potential:** {len(potential)}")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## Vulnerability Details")
    lines.append("")

    for i, v in enumerate(vulns, 1):
        sev_badge = v.severity.upper()
        lines.append(f"### {i}. [{sev_badge}] {v.title}")
        lines.append("")

        lines.append(f"- **ID:** {v.id}")
        lines.append(f"- **Severity:** {v.severity.upper()}")
        if v.cvss_score is not None:
            lines.append(f"- **CVSS Score:** {v.cvss_score}")
        if v.cwe_id:
            lines.append(f"- **CWE:** {v.cwe_id}")
        if v.owasp_category:
            lines.append(f"- **OWASP:** {v.owasp_category}")
        if v.affected_component:
            lines.append(f"- **Affected Component:** {v.affected_component}")
        lines.append(f"- **Status:** {v.status}")
        lines.append(f"- **Source Fact:** {v.fact_id}")
        lines.append("")

        if v.description:
            lines.append("**Description:**")
            lines.append("")
            lines.append(v.description)
            lines.append("")

        fact_desc = facts_by_id.get(v.fact_id, "")
        if fact_desc:
            lines.append("**Fact Context:**")
            lines.append("")
            lines.append(f"> {fact_desc}")
            lines.append("")

        if v.poc:
            lines.append("**Proof of Concept:**")
            lines.append("")
            lines.append("```")
            lines.append(v.poc)
            lines.append("```")
            lines.append("")

        if v.remediation:
            lines.append("**Remediation:**")
            lines.append("")
            lines.append(v.remediation)
            lines.append("")

        lines.append("---")
        lines.append("")

    if not vulns:
        lines.append("*No vulnerabilities have been recorded for this project.*")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# SARIF 2.1.0 report
# ---------------------------------------------------------------------------

def _generate_sarif_report(conn, project_id: str) -> str:
    proj, vulns, facts_by_id = _load_report_data(conn, project_id)

    rules = []
    results = []

    for v in vulns:
        rule_id = v.cwe_id or v.id
        rule = {
            "id": rule_id,
            "name": v.title,
            "shortDescription": {"text": v.title},
            "fullDescription": {"text": v.description or v.title},
            "defaultConfiguration": {
                "level": SARIF_SEVERITY_MAP.get(v.severity, "note"),
            },
        }
        if v.cwe_id:
            rule["properties"] = {"tags": [v.cwe_id]}
            if v.owasp_category:
                rule["properties"]["tags"].append(v.owasp_category)
        rules.append(rule)

        result = {
            "ruleId": rule_id,
            "level": SARIF_SEVERITY_MAP.get(v.severity, "note"),
            "message": {
                "text": v.description or v.title,
            },
            "properties": {
                "cairn_vuln_id": v.id,
                "cairn_fact_id": v.fact_id,
                "severity": v.severity,
                "status": v.status,
            },
        }
        if v.cvss_score is not None:
            result["properties"]["cvss_score"] = v.cvss_score
        if v.affected_component:
            result["locations"] = [
                {
                    "logicalLocations": [
                        {
                            "name": v.affected_component,
                            "kind": "module",
                        }
                    ]
                }
            ]
        if v.remediation:
            result["fixes"] = [
                {
                    "description": {"text": v.remediation},
                }
            ]
        results.append(result)

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Cairn",
                        "informationUri": "https://github.com/cairn",
                        "version": "0.1.0",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "project_id": proj["id"],
                            "project_title": proj["title"],
                        },
                    }
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Endpoint
# ---------------------------------------------------------------------------

@router.get("/projects/{project_id}/report")
def generate_report(project_id: str, format: str = "markdown"):
    if format not in ("json", "markdown", "sarif"):
        raise HTTPException(400, "Supported formats: json, markdown, sarif")

    with get_conn() as conn:
        get_project_or_404(conn, project_id)

        if format == "json":
            text = _generate_json_report(conn, project_id)
            return Response(content=text, media_type="application/json")
        elif format == "sarif":
            text = _generate_sarif_report(conn, project_id)
            return Response(content=text, media_type="application/json")
        else:
            text = _generate_markdown_report(conn, project_id)
            return Response(content=text, media_type="text/markdown")

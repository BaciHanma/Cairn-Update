from fastapi import APIRouter, HTTPException

from cairn.server.db import get_conn
from cairn.server.models import (
    CreateVulnerabilityRequest,
    UpdateVulnerabilityRequest,
    Vulnerability,
)
from cairn.server.services import (
    get_project_or_404,
    next_vuln_id,
    utcnow,
    vuln_from_row,
)

router = APIRouter(tags=["vulnerabilities"])


@router.get(
    "/projects/{project_id}/vulnerabilities",
    response_model=list[Vulnerability],
)
def list_vulnerabilities(
    project_id: str,
    severity: str | None = None,
    status: str | None = None,
):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        query = "SELECT * FROM vulnerabilities WHERE project_id = ?"
        params: list = [project_id]

        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if status:
            query += " AND status = ?"
            params.append(status)

        query += " ORDER BY created_at"
        rows = conn.execute(query, params).fetchall()
        return [vuln_from_row(r) for r in rows]


@router.post(
    "/projects/{project_id}/vulnerabilities",
    response_model=Vulnerability,
    status_code=201,
)
def create_vulnerability(project_id: str, body: CreateVulnerabilityRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)

        fact = conn.execute(
            "SELECT 1 FROM facts WHERE id = ? AND project_id = ?",
            (body.fact_id, project_id),
        ).fetchone()
        if fact is None:
            raise HTTPException(404, f"Fact {body.fact_id} not found")

        vid = next_vuln_id(conn, project_id)
        now = utcnow()

        conn.execute(
            """INSERT INTO vulnerabilities
               (id, project_id, fact_id, title, severity, cvss_score,
                cwe_id, owasp_category, affected_component,
                description, poc, remediation, status, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                vid, project_id, body.fact_id, body.title, body.severity,
                body.cvss_score, body.cwe_id, body.owasp_category,
                body.affected_component, body.description, body.poc,
                body.remediation, body.status, now, now,
            ),
        )

        row = conn.execute(
            "SELECT * FROM vulnerabilities WHERE id = ? AND project_id = ?",
            (vid, project_id),
        ).fetchone()
        return vuln_from_row(row)


@router.get(
    "/projects/{project_id}/vulnerabilities/{vuln_id}",
    response_model=Vulnerability,
)
def get_vulnerability(project_id: str, vuln_id: str):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM vulnerabilities WHERE id = ? AND project_id = ?",
            (vuln_id, project_id),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Vulnerability not found")
        return vuln_from_row(row)


@router.patch(
    "/projects/{project_id}/vulnerabilities/{vuln_id}",
    response_model=Vulnerability,
)
def update_vulnerability(
    project_id: str, vuln_id: str, body: UpdateVulnerabilityRequest,
):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM vulnerabilities WHERE id = ? AND project_id = ?",
            (vuln_id, project_id),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Vulnerability not found")

        updates = body.model_dump(exclude_none=True)
        if not updates:
            return vuln_from_row(row)

        updates["updated_at"] = utcnow()
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [vuln_id, project_id]
        conn.execute(
            f"UPDATE vulnerabilities SET {set_clause} WHERE id = ? AND project_id = ?",
            values,
        )

        updated = conn.execute(
            "SELECT * FROM vulnerabilities WHERE id = ? AND project_id = ?",
            (vuln_id, project_id),
        ).fetchone()
        return vuln_from_row(updated)


@router.delete(
    "/projects/{project_id}/vulnerabilities/{vuln_id}",
    status_code=204,
)
def delete_vulnerability(project_id: str, vuln_id: str):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT 1 FROM vulnerabilities WHERE id = ? AND project_id = ?",
            (vuln_id, project_id),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Vulnerability not found")
        conn.execute(
            "DELETE FROM vulnerabilities WHERE id = ? AND project_id = ?",
            (vuln_id, project_id),
        )

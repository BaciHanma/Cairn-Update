from __future__ import annotations

import shutil

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from cairn.server.db import get_conn
from cairn.server.models import CreateStrixScanRequest, Fact, StrixScan
from cairn.server.services import (
    get_project_or_404,
    next_fact_id,
    next_intent_id,
    next_strix_scan_id,
    strix_scan_from_row,
    utcnow,
)

router = APIRouter(tags=["strix"])


@router.get("/strix/status")
def strix_status():
    available = shutil.which("strix") is not None
    return {"available": available}


@router.get("/strix/pending")
def list_pending_scans():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM strix_scans WHERE status = 'pending' ORDER BY created_at"
        ).fetchall()
        return [strix_scan_from_row(r).model_dump() for r in rows]


@router.get("/projects/{project_id}/strix/scans", response_model=list[StrixScan])
def list_strix_scans(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        rows = conn.execute(
            "SELECT * FROM strix_scans WHERE project_id = ? ORDER BY created_at DESC",
            (project_id,),
        ).fetchall()
        return [strix_scan_from_row(r) for r in rows]


@router.post("/projects/{project_id}/strix/scans", response_model=StrixScan, status_code=201)
def create_strix_scan(project_id: str, body: CreateStrixScanRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        sid = next_strix_scan_id(conn, project_id)
        now = utcnow()
        conn.execute(
            """INSERT INTO strix_scans
               (id, project_id, status, scan_mode, target, max_budget_usd, strix_model, created_at)
               VALUES (?, ?, 'pending', ?, ?, ?, ?, ?)""",
            (sid, project_id, body.scan_mode, body.target, body.max_budget_usd, body.strix_model, now),
        )
        row = conn.execute(
            "SELECT * FROM strix_scans WHERE id = ? AND project_id = ?",
            (sid, project_id),
        ).fetchone()
        return strix_scan_from_row(row)


@router.get("/projects/{project_id}/strix/scans/{scan_id}", response_model=StrixScan)
def get_strix_scan(project_id: str, scan_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        row = conn.execute(
            "SELECT * FROM strix_scans WHERE id = ? AND project_id = ?",
            (scan_id, project_id),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Strix scan not found")
        return strix_scan_from_row(row)


@router.post("/projects/{project_id}/strix/scans/{scan_id}/stop")
def stop_strix_scan(project_id: str, scan_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        row = conn.execute(
            "SELECT * FROM strix_scans WHERE id = ? AND project_id = ?",
            (scan_id, project_id),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Strix scan not found")
        if row["status"] not in ("pending", "running"):
            raise HTTPException(409, f"Scan is {row['status']}")
        conn.execute(
            "UPDATE strix_scans SET status = 'stopped', completed_at = ? WHERE id = ? AND project_id = ?",
            (utcnow(), scan_id, project_id),
        )
    return {"status": "stopped"}


class CreateStrixFactRequest(BaseModel):
    source_facts: list[str]
    description: str
    worker: str = "strix"


class CreateStrixFactResponse(BaseModel):
    fact: Fact
    intent_id: str


@router.post("/projects/{project_id}/strix/facts", response_model=CreateStrixFactResponse, status_code=201)
def create_strix_fact(project_id: str, body: CreateStrixFactRequest):
    """Create a fact + concluded intent from Strix findings, injecting into the Cairn DAG."""
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        for fid in body.source_facts:
            row = conn.execute(
                "SELECT 1 FROM facts WHERE id = ? AND project_id = ?", (fid, project_id)
            ).fetchone()
            if row is None:
                raise HTTPException(404, f"Source fact {fid} not found")

        now = utcnow()
        fact_id = next_fact_id(conn, project_id)
        intent_id = next_intent_id(conn, project_id)

        conn.execute(
            "INSERT INTO facts (id, project_id, description) VALUES (?, ?, ?)",
            (fact_id, project_id, body.description),
        )
        conn.execute(
            "INSERT INTO intents (id, project_id, to_fact_id, description, creator, worker, last_heartbeat_at, created_at, concluded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (intent_id, project_id, fact_id, f"[strix] {body.description[:100]}", body.worker, body.worker, now, now, now),
        )
        for fid in body.source_facts:
            conn.execute(
                "INSERT INTO intent_sources (intent_id, project_id, fact_id) VALUES (?, ?, ?)",
                (intent_id, project_id, fid),
            )

        return CreateStrixFactResponse(
            fact=Fact(id=fact_id, description=body.description),
            intent_id=intent_id,
        )


@router.delete("/projects/{project_id}/strix/scans/{scan_id}", status_code=204)
def delete_strix_scan(project_id: str, scan_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        row = conn.execute(
            "SELECT * FROM strix_scans WHERE id = ? AND project_id = ?",
            (scan_id, project_id),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Strix scan not found")
        if row["status"] == "running":
            raise HTTPException(409, "Cannot delete a running scan")
        conn.execute(
            "DELETE FROM strix_scans WHERE id = ? AND project_id = ?",
            (scan_id, project_id),
        )

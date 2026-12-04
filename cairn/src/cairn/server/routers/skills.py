from __future__ import annotations

from fastapi import APIRouter, HTTPException

from cairn.server.db import get_conn
from cairn.server.models import (
    CreateSkillRequest,
    ProjectSkillsRequest,
    Skill,
    UpdateSkillRequest,
)
from cairn.server.services import (
    get_project_or_404,
    next_skill_id,
    skill_from_row,
    utcnow,
)

router = APIRouter(tags=["skills"])


@router.get("/skills", response_model=list[Skill])
def list_skills(category: str | None = None):
    with get_conn() as conn:
        if category:
            rows = conn.execute(
                "SELECT * FROM skills WHERE category = ? ORDER BY name", (category,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM skills ORDER BY name").fetchall()
        return [skill_from_row(r) for r in rows]


@router.post("/skills", response_model=Skill, status_code=201)
def create_skill(body: CreateSkillRequest):
    with get_conn() as conn:
        sid = next_skill_id(conn)
        now = utcnow()
        conn.execute(
            "INSERT INTO skills (id, name, content, category, created_at) VALUES (?, ?, ?, ?, ?)",
            (sid, body.name, body.content, body.category, now),
        )
        row = conn.execute("SELECT * FROM skills WHERE id = ?", (sid,)).fetchone()
        return skill_from_row(row)


@router.get("/skills/{skill_id}", response_model=Skill)
def get_skill(skill_id: str):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM skills WHERE id = ?", (skill_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Skill not found")
        return skill_from_row(row)


@router.patch("/skills/{skill_id}", response_model=Skill)
def update_skill(skill_id: str, body: UpdateSkillRequest):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM skills WHERE id = ?", (skill_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Skill not found")
        updates: list[str] = []
        params: list[str] = []
        if body.name is not None:
            updates.append("name = ?")
            params.append(body.name)
        if body.content is not None:
            updates.append("content = ?")
            params.append(body.content)
        if body.category is not None:
            updates.append("category = ?")
            params.append(body.category)
        if updates:
            updates.append("updated_at = ?")
            params.append(utcnow())
            params.append(skill_id)
            conn.execute(f"UPDATE skills SET {', '.join(updates)} WHERE id = ?", params)
        updated = conn.execute("SELECT * FROM skills WHERE id = ?", (skill_id,)).fetchone()
        return skill_from_row(updated)


@router.delete("/skills/{skill_id}", status_code=204)
def delete_skill(skill_id: str):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM skills WHERE id = ?", (skill_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Skill not found")
        conn.execute("DELETE FROM skills WHERE id = ?", (skill_id,))


@router.get("/projects/{project_id}/skills", response_model=list[Skill])
def list_project_skills(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        rows = conn.execute(
            """SELECT s.* FROM skills s
               JOIN project_skills ps ON ps.skill_id = s.id
               WHERE ps.project_id = ?
               ORDER BY s.name""",
            (project_id,),
        ).fetchall()
        return [skill_from_row(r) for r in rows]


@router.put("/projects/{project_id}/skills")
def set_project_skills(project_id: str, body: ProjectSkillsRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        conn.execute("DELETE FROM project_skills WHERE project_id = ?", (project_id,))
        for sid in body.skill_ids:
            row = conn.execute("SELECT 1 FROM skills WHERE id = ?", (sid,)).fetchone()
            if row is None:
                raise HTTPException(404, f"Skill {sid} not found")
            conn.execute(
                "INSERT INTO project_skills (project_id, skill_id) VALUES (?, ?)",
                (project_id, sid),
            )
    return {"assigned": len(body.skill_ids)}

from __future__ import annotations

import io
import re
import stat
import zipfile

from fastapi import APIRouter, HTTPException, Request

from cairn.dispatcher.toolbox import get_scripts_base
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

_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)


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


def _parse_skill_md(text: str) -> dict[str, str]:
    """Parse a SKILL.md with YAML frontmatter into name, description, category, content."""
    m = _FRONTMATTER_RE.match(text)
    meta: dict[str, str] = {}
    body = text
    if m:
        for line in m.group(1).splitlines():
            if ":" in line:
                key, _, val = line.partition(":")
                val = val.strip().strip('"').strip("'")
                meta[key.strip()] = val
        body = text[m.end():]
    name = meta.get("name", "").strip()
    description = meta.get("description", "").strip()
    category = meta.get("category", "").strip() or "pentest"
    content = body.strip()
    if description and content:
        content = f"{description}\n\n{content}"
    return {"name": name, "description": description, "category": category, "content": content}


@router.post("/skills/import-zip")
async def import_skills_zip(request: Request):
    """Import skills from a ZIP file. Each skill is a folder with a SKILL.md file.

    Accepts the raw ZIP bytes as the request body (Content-Type: application/zip
    or application/octet-stream).
    """
    raw = await request.body()
    if len(raw) > 100 * 1024 * 1024:
        raise HTTPException(413, "ZIP file too large (max 100MB)")
    if len(raw) < 4:
        raise HTTPException(400, "Empty or invalid body — send the ZIP file as raw bytes")

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        raise HTTPException(400, "Invalid ZIP file")

    skill_files: dict[str, str] = {}
    for name in zf.namelist():
        if name.endswith("/SKILL.md"):
            try:
                skill_files[name] = zf.read(name).decode("utf-8")
            except (UnicodeDecodeError, KeyError):
                continue

    if not skill_files:
        raise HTTPException(400, "No SKILL.md files found in ZIP")

    scripts_base = get_scripts_base()
    skill_scripts: dict[str, str] = {}
    for name in zf.namelist():
        parts = name.split("/")
        if len(parts) >= 3 and "scripts/" in name and not name.endswith("/"):
            skill_folder = parts[1] if parts[0] == "skills" else parts[0]
            try:
                script_data = zf.read(name)
                scripts_idx = next(i for i, p in enumerate(parts) if p == "scripts")
                rel_path = "/".join(parts[scripts_idx + 1:])
                dest = scripts_base / skill_folder / rel_path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(script_data)
                if rel_path.endswith((".sh", ".py", ".rb", ".pl")):
                    dest.chmod(dest.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
                skill_scripts[skill_folder] = str(scripts_base / skill_folder)
            except Exception:
                continue

    imported = 0
    skipped = 0
    updated = 0
    with get_conn() as conn:
        now = utcnow()
        for path, text in skill_files.items():
            parsed = _parse_skill_md(text)
            if not parsed["name"] or not parsed["content"]:
                skipped += 1
                continue

            skill_folder = path.split("/")[-2] if "/" in path else ""
            sd = skill_scripts.get(skill_folder)

            existing = conn.execute(
                "SELECT id FROM skills WHERE name = ?", (parsed["name"],)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE skills SET content = ?, category = ?, scripts_dir = COALESCE(?, scripts_dir), updated_at = ? WHERE id = ?",
                    (parsed["content"], parsed["category"], sd, now, existing["id"]),
                )
                updated += 1
            else:
                sid = next_skill_id(conn)
                conn.execute(
                    "INSERT INTO skills (id, name, content, category, scripts_dir, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (sid, parsed["name"], parsed["content"], parsed["category"], sd, now),
                )
                imported += 1

    # Also collect reference files content and append to relevant skills
    ref_contents: dict[str, list[str]] = {}
    for name in zf.namelist():
        parts = name.split("/")
        if len(parts) >= 3 and name.endswith(".md") and not name.endswith("SKILL.md"):
            skill_folder = parts[1] if parts[0] == "skills" else parts[0]
            try:
                ref_text = zf.read(name).decode("utf-8").strip()
                if ref_text:
                    ref_contents.setdefault(skill_folder, []).append(ref_text)
            except (UnicodeDecodeError, KeyError):
                continue

    if ref_contents:
        with get_conn() as conn:
            now = utcnow()
            for skill_name, refs in ref_contents.items():
                row = conn.execute(
                    "SELECT id, content FROM skills WHERE name = ?", (skill_name,)
                ).fetchone()
                if row:
                    combined = row["content"]
                    for ref in refs:
                        combined += f"\n\n---\n\n{ref}"
                    conn.execute(
                        "UPDATE skills SET content = ?, updated_at = ? WHERE id = ?",
                        (combined, now, row["id"]),
                    )

    zf.close()
    return {"imported": imported, "updated": updated, "skipped": skipped, "total": len(skill_files)}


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

from __future__ import annotations

from pydantic import BaseModel
from fastapi import APIRouter

from cairn.server.db import get_conn

router = APIRouter(tags=["models"])


class AvailableModel(BaseModel):
    name: str
    worker_type: str
    worker_name: str
    registered_at: str


class RegisterModelsRequest(BaseModel):
    models: list[AvailableModel]


@router.get("/models", response_model=list[AvailableModel])
def list_models():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT name, worker_type, worker_name, registered_at FROM available_models ORDER BY name"
        ).fetchall()
        return [
            AvailableModel(
                name=row["name"],
                worker_type=row["worker_type"],
                worker_name=row["worker_name"],
                registered_at=row["registered_at"],
            )
            for row in rows
        ]


@router.put("/models")
def register_models(body: RegisterModelsRequest):
    with get_conn() as conn:
        conn.execute("DELETE FROM available_models")
        for m in body.models:
            conn.execute(
                "INSERT INTO available_models (name, worker_type, worker_name, registered_at) VALUES (?, ?, ?, ?)",
                (m.name, m.worker_type, m.worker_name, m.registered_at),
            )
    return {"registered": len(body.models)}

"""Authentication endpoints — login, register, session management."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, field_validator

from cairn.server.auth import (
    authenticate_user,
    create_token,
    create_user,
    get_current_user,
    has_any_users,
    revoke_token,
)
from cairn.server.db import get_conn

router = APIRouter(tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str

    @field_validator("username", "password")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value.strip()


class RegisterRequest(BaseModel):
    username: str
    password: str
    display_name: str = ""

    @field_validator("username", "password")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value.strip()

    @field_validator("password")
    @classmethod
    def validate_password_length(cls, value: str) -> str:
        if len(value.strip()) < 4:
            raise ValueError("password must be at least 4 characters")
        return value.strip()


@router.get("/auth/status")
def auth_status():
    """Check if any users exist (for first-time setup detection)."""
    return {"has_users": has_any_users()}


@router.post("/auth/register")
def register(body: RegisterRequest, response: Response):
    """Register a new user. First user becomes admin."""
    with get_conn() as conn:
        is_first = conn.execute("SELECT COUNT(*) as cnt FROM users").fetchone()["cnt"] == 0
        try:
            user = create_user(conn, body.username, body.password, body.display_name)
        except ValueError as exc:
            raise HTTPException(409, str(exc))
        if is_first:
            conn.execute("UPDATE users SET role = 'admin' WHERE id = ?", (user["id"],))
            user["role"] = "admin"
        token = create_token(conn, user["id"])
    response.set_cookie(
        "cairn_token", token,
        httponly=True, samesite="lax", max_age=30 * 24 * 3600,
    )
    return {"user": user, "token": token}


@router.post("/auth/login")
def login(body: LoginRequest, response: Response):
    """Authenticate and return a session token."""
    with get_conn() as conn:
        user = authenticate_user(conn, body.username, body.password)
        if user is None:
            raise HTTPException(401, "Invalid username or password")
        token = create_token(conn, user["id"])
    response.set_cookie(
        "cairn_token", token,
        httponly=True, samesite="lax", max_age=30 * 24 * 3600,
    )
    return {"user": user, "token": token}


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    """Revoke the current session token."""
    token = request.headers.get("authorization", "")
    if token.startswith("Bearer "):
        token = token[7:]
    else:
        token = request.cookies.get("cairn_token", "")
    if token:
        with get_conn() as conn:
            revoke_token(conn, token)
    response.delete_cookie("cairn_token")
    return {"ok": True}


@router.get("/auth/me")
def me(request: Request):
    """Return the currently authenticated user."""
    user = get_current_user(request)
    return {"user": user}

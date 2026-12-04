"""Authentication module — password hashing, token management, FastAPI dependency."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
from typing import Any

from fastapi import HTTPException, Request

from cairn.server.db import get_conn
from cairn.server.services import utcnow

TOKEN_BYTES = 32
PBKDF2_ITERATIONS = 260_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"{salt.hex()}:{dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
    except (ValueError, AttributeError):
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return secrets.compare_digest(dk, expected)


def generate_token() -> str:
    return secrets.token_hex(TOKEN_BYTES)


def create_user(conn: sqlite3.Connection, username: str, password: str, display_name: str = "") -> dict[str, Any]:
    existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing:
        raise ValueError("Username already exists")
    pw_hash = hash_password(password)
    now = utcnow()
    conn.execute(
        "INSERT INTO users (username, password_hash, display_name, created_at) VALUES (?, ?, ?, ?)",
        (username, pw_hash, display_name or username, now),
    )
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return _user_dict(row)


def authenticate_user(conn: sqlite3.Connection, username: str, password: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    return _user_dict(row)


def create_token(conn: sqlite3.Connection, user_id: int) -> str:
    token = generate_token()
    now = utcnow()
    conn.execute(
        "INSERT INTO auth_tokens (token, user_id, created_at) VALUES (?, ?, ?)",
        (token, user_id, now),
    )
    return token


def validate_token(conn: sqlite3.Connection, token: str) -> dict[str, Any] | None:
    row = conn.execute(
        """SELECT u.* FROM users u
           JOIN auth_tokens t ON t.user_id = u.id
           WHERE t.token = ?""",
        (token,),
    ).fetchone()
    if row is None:
        return None
    return _user_dict(row)


def revoke_token(conn: sqlite3.Connection, token: str) -> None:
    conn.execute("DELETE FROM auth_tokens WHERE token = ?", (token,))


def get_current_user(request: Request) -> dict[str, Any]:
    token = _extract_token(request)
    if not token:
        raise HTTPException(401, "Authentication required")
    with get_conn() as conn:
        user = validate_token(conn, token)
    if user is None:
        raise HTTPException(401, "Invalid or expired token")
    return user


def has_any_users() -> bool:
    with get_conn() as conn:
        row = conn.execute("SELECT COUNT(*) as cnt FROM users").fetchone()
        return row["cnt"] > 0


def _extract_token(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return request.cookies.get("cairn_token")


def _user_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "role": row["role"],
        "created_at": row["created_at"],
    }

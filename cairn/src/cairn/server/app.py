from contextlib import asynccontextmanager
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from cairn import __version__
from cairn.server import db
from cairn.server.auth import get_current_user, has_any_users
from cairn.server.routers import auth, export, hints, intents, models, projects, reports, settings, skills, strix, templates, tools, vulnerabilities

STATIC_DIR = Path(__file__).parent / "static"

PUBLIC_PATHS = frozenset({
    "/auth/login",
    "/auth/register",
    "/auth/status",
    "/",
    "/docs",
    "/openapi.json",
    "/redoc",
})


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.configure(db.DEFAULT_DB)
    yield


app = FastAPI(
    title="Cairn",
    description="Fact-graph based collaborative exploration protocol",
    version=__version__,
    lifespan=lifespan,
)


CAIRN_API_KEY = os.environ.get("CAIRN_API_KEY", "")


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path = request.url.path
    if (
        path in PUBLIC_PATHS
        or path.startswith("/static/")
        or path.startswith("/auth/")
    ):
        return await call_next(request)

    if not has_any_users():
        return await call_next(request)

    if CAIRN_API_KEY:
        auth_header = request.headers.get("authorization", "")
        if auth_header == f"Bearer {CAIRN_API_KEY}":
            return await call_next(request)

    try:
        get_current_user(request)
    except Exception:
        return JSONResponse(status_code=401, content={"detail": "Authentication required"})

    return await call_next(request)


app.include_router(auth.router)
app.include_router(settings.router)
app.include_router(projects.router)
app.include_router(hints.router)
app.include_router(intents.router)
app.include_router(export.router)
app.include_router(vulnerabilities.router)
app.include_router(reports.router)
app.include_router(models.router)
app.include_router(skills.router)
app.include_router(strix.router)
app.include_router(templates.router)
app.include_router(tools.router)


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

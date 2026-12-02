# FastAPI Entrypoint - Production Engine Active
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from src.utils.config import settings
from src.utils.logger import logger
from src.api.database import init_db
from fastapi import Depends
from src.api.routes import alerts, approvals, auth, detect, drift, incidents, stats
from src.api.security import get_current_user, require_role


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting up...")
    await init_db()
    from src.ml.detection_engine import DetectionEngine
    engine = DetectionEngine.get_instance()
    app.state.engine = engine
    if engine.is_ready:
        logger.success("Detection engine ready")
    else:
        logger.warning("Engine not ready — train models first")
    yield
    logger.info("Shutting down...")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router,      prefix="/api", tags=["Auth"])
# Users: Overview (stats) and the Alert queue. Everything else is admin-only.
_user = [Depends(get_current_user)]
_admin = [Depends(require_role("admin"))]
app.include_router(alerts.router,    prefix="/api", tags=["Alerts"],    dependencies=_user)
app.include_router(stats.router,     prefix="/api", tags=["Stats"],     dependencies=_user)
app.include_router(detect.router,    prefix="/api", tags=["Detection"], dependencies=_admin)
app.include_router(incidents.router, prefix="/api", tags=["Incidents"], dependencies=_admin)
app.include_router(approvals.router, prefix="/api", tags=["Approvals"], dependencies=_admin)
app.include_router(drift.router,     prefix="/api", tags=["Drift"],     dependencies=_admin)


@app.get("/api/health", tags=["System"])
async def health():
    from src.ml.detection_engine import DetectionEngine
    engine = DetectionEngine.get_instance()
    status = engine.status()
    return {
        "status":        "ok" if engine.is_ready else "degraded",
        "version":       settings.app_version,
        "model_origin":  getattr(engine, "data_origin", "unloaded"),
        "run_id":        getattr(engine, "active_run_id", "none"),
        "certified":     status.get("certified", False),
        "run_type":      status.get("run_type", "unknown"),
        "is_ready":      engine.is_ready,
        "engine":        status,
    }


# Serve the built website (frontend/dist) from the same address as the API, so a
# single `python run_kopo.py` gives the whole app on one port with no proxy or CORS.
# Registered last: /api/* and /docs keep priority over the static files.
from pathlib import Path
from fastapi.staticfiles import StaticFiles

_SITE_DIR = Path(os.environ.get("KOPO_SITE_DIR") or Path(__file__).resolve().parents[2] / "frontend" / "dist")

if (_SITE_DIR / "index.html").exists():
    app.mount("/", StaticFiles(directory=str(_SITE_DIR), html=True), name="site")
else:
    @app.get("/", tags=["System"])
    async def root():
        return {
            "name":    settings.app_name,
            "version": settings.app_version,
            "docs":    "/docs",
            "site":    "not built - run `python run_kopo.py` or `npm run build` in frontend/",
        }

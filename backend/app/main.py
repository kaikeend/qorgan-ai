from contextlib import asynccontextmanager

from fastapi.staticfiles import StaticFiles
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
import uvicorn

from backend.app.api import lab, routes
from backend.app.database import db
from backend.app.websocket import events
from lab.generator.seed import seed
from lab.safety import area
from monitoring.base import register_host


@asynccontextmanager
async def lifespan(app):
    db.init_db()
    if not area("workspace").exists():
        seed()
    register_host(lab.LOCAL)
    yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
app.add_middleware(CORSMiddleware, allow_origins=events.ORIGINS,
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


@app.middleware("http")
async def local_origin(request: Request, call_next):
    if request.headers.get("origin") not in [None, *events.ORIGINS]:
        return JSONResponse({"detail": "Local origins only"}, status_code=403)
    return await call_next(request)


@app.exception_handler(ValueError)
@app.exception_handler(OSError)
async def conflict(request, exc):
    return JSONResponse({"detail": "Operation unavailable or state changed"}, status_code=409)


app.include_router(routes.router)
app.include_router(lab.router)
app.include_router(events.router)
app.mount("/", StaticFiles(directory=db.ROOT / "frontend", html=True), name="ui")

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000, proxy_headers=False, access_log=False)

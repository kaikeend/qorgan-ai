import asyncio
from contextlib import contextmanager
import socket
import threading
import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session
import uvicorn

from ai_agent.orchestrator import investigate
from backend.app.database import db
from backend.app.models.tables import Action, Event, Incident, QuarantineItem
from backend.app.websocket.events import publish
from lab.generator import scenarios
from lab.generator.seed import HOST, PORTS, seed
from lab.receiver import server
from lab.safety import reset_lab
from monitoring.detector import Detector
from monitoring.file_monitor import FileMonitor
from response.audit import audit

router = APIRouter(prefix="/api/lab")
lab_lock = threading.Lock()
LOCAL = "local"


@contextmanager
def receiver(port):
    # Use an existing Sprint 1 listener or bind only the requested loopback port.
    try:
        sock = socket.create_server((HOST, port))
    except OSError:
        with socket.create_connection((HOST, port), timeout=1):
            pass
        yield
        return
    with sock:
        service = uvicorn.Server(uvicorn.Config(server.app, host=HOST, port=port, ws="none",
            log_level="error", access_log=False, proxy_headers=False, lifespan="off"))
        worker = threading.Thread(target=service.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()
        try:
            for _ in range(150):
                if service.started:
                    break
                time.sleep(.02)
            else:
                raise TimeoutError("Receiver unavailable")
            yield
        finally:
            service.should_exit = True
            worker.join(timeout=3)


def generate(run):
    detector = Detector(LOCAL)
    with FileMonitor(detector) as monitor:
        outcome = run()
        with Session(db.engine) as s:
            # Wait for actual activity, including the last file of a batch.
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline:
                seen = set(s.scalars(select(Event.file_path).where(
                    Event.host_id == LOCAL, Event.source == "watchdog", Event.timestamp >= detector.started)))
                ids = list(s.scalars(select(Incident.id).where(
                    Incident.created_at >= detector.started, Incident.host_id == LOCAL,
                    Incident.trigger_source.in_(["watchdog", "lab_event_log"]))))
                s.rollback()
                if ids and set(outcome.get("files", [])) <= seen:
                    break
                time.sleep(.05)
            else:
                raise ValueError("No correlated incident within detection window")
    if monitor.errors or len(ids) != 1:
        raise ValueError("Incomplete or ambiguous collection")
    return ids[0]


async def run_lab(run, port=None):
    if not lab_lock.acquire(blocking=False):
        raise HTTPException(409, "Lab busy")
    try:
        def capture():
            if port is None:
                return generate(run)
            with receiver(port):
                return generate(run)
        incident_id = await asyncio.to_thread(capture)
        return await investigate(incident_id, callback=publish)
    finally:
        lab_lock.release()


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scenario: int = Field(ge=1, le=7)


@router.get("/scenarios")
def choices():
    return [{"scenario": i} for i in range(1, len(scenarios.SCENARIOS)+1)]


@router.post("/run")
async def run(body: Selection):
    return await run_lab(scenarios.SCENARIOS[body.scenario-1],
                         {3: PORTS[1], 4: PORTS[0]}.get(body.scenario))


@router.post("/custom")
async def custom(body: scenarios.Options):
    return await run_lab(lambda: scenarios.run_custom_scenario(body.model_dump()),
                         body.port if body.action == "backup" else None)


@router.post("/reset")
def reset():
    if not lab_lock.acquire(blocking=False):
        raise HTTPException(409, "Lab busy")
    try:
        with Session(db.engine) as s, s.begin():
            if s.scalar(select(QuarantineItem.id).filter_by(status="quarantined")):
                raise ValueError("Restore quarantined files first")
            s.execute(update(Action).where(Action.status == "pending").values(status="cancelled"))
            audit(s, "lab_reset")
        reset_lab()
        seed()
        return {"status": "ready"}
    finally:
        lab_lock.release()

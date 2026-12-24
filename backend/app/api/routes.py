import csv
import io
import json

from fastapi import APIRouter, HTTPException, Response
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ai_agent.deepseek_client import DeepSeek, LLMClient, Settings
from ai_agent.orchestrator import investigate
from ai_agent.prompts import sanitize
from backend.app.api.lab import LOCAL, lab_lock
from backend.app.database import db
from backend.app.models.tables import (
    Action, Alert, AuditLog, Device, Evidence, Incident, Investigation, InvestigationStep,
    QuarantineItem, Verdict,
)
from backend.app.websocket.events import publish
from monitoring.processes import Processes
from monitoring.network import Network
from monitoring.event_logs import EventLogs, CHANNELS
from response.approval import decide, request_restore

router = APIRouter(prefix="/api")


def rows(table, **filters):
    with Session(db.engine) as s:
        q = select(table.__table__).filter_by(**filters)
        return [dict(r) for r in s.execute(q.order_by(*table.__table__.primary_key.columns)).mappings()]


def one(table, **filters):
    found = rows(table, **filters)
    if not found:
        raise HTTPException(404, "Not found")
    return found[0]


@router.get("/health")
def health():
    with db.engine.connect() as c:
        c.exec_driver_sql("SELECT 1")
    return {"status": "ok"}


@router.get("/dashboard")
def dashboard():
    with Session(db.engine) as s:
        counts = {t.__tablename__: s.scalar(select(func.count()).select_from(t))
                for t in (Device, Incident, Investigation, Alert, Action, QuarantineItem)}
        counts["pending"] = s.scalar(select(func.count()).select_from(Action).filter_by(status="pending"))
        counts["attacks"] = s.scalar(select(func.count()).select_from(Incident).filter_by(verdict="attack"))
        return counts


@router.get("/devices")
def devices():
    return rows(Device)


@router.get("/incidents")
def incidents():
    return rows(Incident)


@router.get("/incidents/export/csv")
def export_csv():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(Incident.__table__.columns.keys())
    for row in rows(Incident):
        writer.writerow(["'" + x if isinstance(x, str) and x.lstrip().startswith(("=", "+", "-", "@"))
                         else x for x in row.values()])
    return Response(out.getvalue(), media_type="text/csv")


@router.get("/incidents/{id}")
def incident(id: int):
    return dict(one(Incident, id=id), alerts=rows(Alert, incident_id=id),
                investigations=rows(Investigation, incident_id=id))


class AlertIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    title: str = Field(min_length=1, max_length=180)
    event_type: str = Field(default="manual", pattern=r"^[a-z0-9_]{1,64}$")


@router.post("/alerts")
def alert(body: AlertIn):
    with Session(db.engine) as s, s.begin():
        inc = Incident(host_id=LOCAL, title=sanitize(body.title, Settings.load().key),
                       event_type=body.event_type,
                       trigger_source="manual", status="new")
        s.add(inc)
        s.flush()
        s.add(Alert(incident_id=inc.id, rule=body.event_type, status="new", event_ids=[]))
        return {"incident_id": inc.id}


@router.post("/incidents/{id}/investigate")
async def launch(id: int, repeat: bool = False):
    return await investigate(id, callback=publish, repeat=repeat)


@router.get("/investigations/{id}")
def job(id: int):
    verdict = rows(Verdict, investigation_id=id)
    return dict(one(Investigation, id=id), verdict=verdict[0] if verdict else None,
                actions=rows(Action, investigation_id=id))


@router.get("/investigations/{id}/steps")
def steps(id: int):
    return rows(InvestigationStep, investigation_id=id)


@router.get("/investigations/{id}/evidence")
def evidence(id: int):
    return rows(Evidence, investigation_id=id)


@router.get("/investigations/{id}/export/json")
def export_json(id: int):
    return dict(investigation=job(id), steps=steps(id), evidence=evidence(id))


@router.get("/investigations/{id}/export/jsonl")
def export_jsonl(id: int):
    bundle = jsonable_encoder(export_json(id))
    body = "".join(json.dumps({"type": key, "data": row}, ensure_ascii=False) + "\n"
                   for key, group in bundle.items()
                   for row in (group if isinstance(group, list) else [group]))
    return Response(body, media_type="application/x-ndjson")


@router.get("/actions")
def actions():
    return rows(Action)


@router.post("/actions/{id}/approve")
def approve(id: int):
    if not lab_lock.acquire(blocking=False):
        raise HTTPException(409, "Lab busy")
    try:
        return decide(id, True)
    finally:
        lab_lock.release()


@router.post("/actions/{id}/reject")
def reject(id: int):
    return decide(id, False)


@router.get("/quarantine")
def quarantine():
    return rows(QuarantineItem)


@router.post("/quarantine/{id}/request-restore")
def restore(id: int):
    return request_restore(id)


@router.get("/audit")
def audit():
    return rows(AuditLog)


@router.get("/settings")
def settings():
    config = Settings.load()
    return dict(model=config.model, timeout=config.timeout, budget=config.budget,
                enabled=config.enabled, provider=config.provider, llm_status="unchecked" if config.key and config.enabled else config.status,
                **{config.provider: config.status})


@router.get("/diagnostics")
def diagnostics():
    sources = {ch: EventLogs(LOCAL).collect(ch) for ch in CHANNELS}
    sources["processes"] = Processes(LOCAL).collect(1, tree=True)
    sources["network"] = Network(LOCAL).collect(1)
    return {name: {k: v for k, v in entry.items() if k != "data"}
            for name, entry in sources.items()}


@router.post("/llm/test")
async def test_llm():
    client = LLMClient()
    return dict(provider=client.config.provider, model=client.config.model, **await client.test())


@router.post("/groq/test")
async def test_groq():
    return await LLMClient(Settings.load("groq")).test()


@router.post("/deepseek/test")
async def test_connection():
    return await DeepSeek().test()

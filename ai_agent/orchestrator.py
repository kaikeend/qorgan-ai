import asyncio
import inspect
import json
import threading
from time import monotonic

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ai_agent.deepseek_client import DeepSeek, LLMClient, Settings
from ai_agent.evidence_validator import validate_evidence
from ai_agent.fallback import analyze
from ai_agent.prompts import sanitize
from ai_agent.tools import InvestigationTools, collect_baseline_evidence
from backend.app.database import db
from backend.app.models.tables import (
    Action, Incident, Investigation, InvestigationStep, Verdict, now,
)
from lab.safety import safe_resolve_lab_path
from response.audit import audit

LOG_DIR = db.ROOT / "logs"
log_lock = threading.Lock()


def begin(incident_id, repeat=False):
    with Session(db.engine) as s, s.begin():
        claimed = s.execute(update(Incident).where(Incident.id == incident_id,
            Incident.status == ("completed" if repeat else "new")).values(status="investigating"))
        if not claimed.rowcount:
            raise ValueError("Incident missing or already investigated")
        job = Investigation(incident_id=incident_id, analysis_mode="local_rules", status="running")
        s.add(job)
        s.flush()
        return job.id


class Run:
    def __init__(self, job_id, callback=None, client=None):
        self.start = monotonic()
        if client is None:
            config = Settings.load()
            client = DeepSeek(config) if config.provider == "deepseek" else LLMClient(config)
        self.client = client
        self.cfg = self.client.config
        self.deadline = self.start + min(50, self.cfg.budget)
        self.job_id = job_id
        self.tools = InvestigationTools(job_id)
        self.incident = self.tools.incident_id
        self.host = self.tools.host_id
        self.callback = callback
        self.index = 0
        self.mode = "local_rules"
        self.llm_ms = 0

    def remaining(self):
        return self.deadline - monotonic()

    async def step(self, name, status, elapsed, refs=(), error=None, params=None, actor="collector"):
        self.index += 1
        error = sanitize(error, self.cfg.key)
        row = dict(investigation_id=self.job_id, step_index=self.index, timestamp=now(),
                   actor=actor, tool_name=name, sanitized_params=sanitize(params or {}, self.cfg.key),
                   result_summary=f"{name}: {status}", evidence_ids=list(refs),
                   duration_ms=round(elapsed), status=status, error=error)
        with Session(db.engine) as s, s.begin():
            step = InvestigationStep(**row)
            s.add(step)
            s.flush()
            record = dict(row, schema_version=1, incident_id=self.incident, step_id=step.id,
                          timestamp=row["timestamp"].isoformat(), host_id=self.host,
                          analysis_mode=self.mode,
                          model_name=self.cfg.model if self.mode == self.cfg.provider else None)
        record = {k: sanitize(v, self.cfg.key) for k, v in record.items()}
        with log_lock:
            path = safe_resolve_lab_path("traces.jsonl", LOG_DIR)
            path.parent.mkdir(exist_ok=True)
            with path.open("a", encoding="utf8") as log:
                log.write(json.dumps(record, ensure_ascii=False) + "\n")
        if self.callback:
            try:
                response = self.callback(record)
                if inspect.isawaitable(response):
                    await asyncio.wait_for(response, .25)
            except Exception:
                pass  # Disconnected observers cannot block the investigation.

    async def record(self, name, entry, params=None):
        await self.step(name, entry["status"], entry["duration_ms"], [entry["evidence_id"]],
                        entry.get("reason"), params)

    async def invoke(self, method, *args):
        start = monotonic()
        left = self.remaining() - 1
        if left <= 0:
            raise TimeoutError()
        self.tools.timeout = min(5, left)
        try:
            entry = await asyncio.wait_for(asyncio.to_thread(getattr(self.tools, method), *args), left)
        except Exception as exc:
            await self.step(method, "timeout" if isinstance(exc, TimeoutError) else "error",
                            (monotonic()-start)*1000, error=type(exc).__name__)
            raise
        await self.record(method, entry, {"args": list(args)})
        return entry

    async def collect(self, facts):
        baseline = await asyncio.to_thread(collect_baseline_evidence, self.host, self.job_id)
        facts.update(baseline["categories"])
        for name, method in zip(("processes", "network", "logins", "file_changes"),
                                ("get_processes", "get_network_connections",
                                 "get_recent_logins", "get_file_changes")):
            await self.record(method, facts[name])
        for key, method, args in (
            ("related", "get_related_events", (self.incident,)),
            ("baseline_v1", "check_file_integrity", ("baseline_v1",)),
            ("changes", "get_change_requests", (True,)),
            ("destinations", "get_approved_destinations", ()),
            ("receipts", "get_transfer_receipts", ()),
        ):
            facts[key] = await self.invoke(method, *args)
        if any(not r["matches"] for r in facts["baseline_v1"]["data"] or []):
            facts["baseline_v2"] = await self.invoke("check_file_integrity", "baseline_v2")

    async def execute(self):
        facts = {}
        collected = False
        try:
            if self.remaining() <= 1:
                raise TimeoutError()
            await asyncio.wait_for(self.collect(facts), self.remaining() - 1)
            collected = True
        except Exception as exc:
            await self.step("collection", "timeout" if isinstance(exc, TimeoutError) else "error",
                            (monotonic()-self.start)*1000, error=type(exc).__name__)
        local, points = analyze(facts)
        local = validate_evidence(local, self.job_id)
        decision = local
        if collected and self.cfg.enabled and self.cfg.key.strip() and self.remaining() > 5:
            start = monotonic()
            self.mode = self.cfg.provider
            try:
                # Only this task owns finalization. A late model task has no DB write path.
                pending = asyncio.create_task(self.client.analyze(facts, self.remaining, self.invoke))
                done, _ = await asyncio.wait({pending}, timeout=self.remaining()-5)
                if not done:
                    pending.cancel()
                    raise TimeoutError()
                candidate = validate_evidence(sanitize(pending.result(), self.cfg.key), self.job_id)
                if (not candidate["findings"] or candidate["verdict"] != local["verdict"]
                        or self.remaining() <= 0):
                    raise ValueError("Unconfirmed result")
                # Decisions about risk contributions, scope and file actions stay deterministic.
                decision = dict(local, findings=candidate["findings"], summary=candidate["summary"],
                                explanation=candidate["explanation"])
                self.client.status = "connected"
                error = None
            except Exception as exc:
                self.client.status = "unavailable"
                error = self.client.reason or type(exc).__name__
            self.llm_ms = round((monotonic() - start)*1000)
            await self.step(self.cfg.provider, self.client.status, self.llm_ms, error=error, actor="model")
            if error:
                self.mode = "local_rules"
        else:
            await self.step(self.cfg.provider, self.client.status, 0, actor="model")
        refs = sorted({eid for f in decision["findings"] for eid in f["evidence_ids"]})
        await self.step("validate_evidence", "validated" if refs else "insufficient", 0,
                        refs, actor="validator")
        total = round((monotonic() - self.start)*1000)
        with Session(db.engine) as s, s.begin():
            claimed = s.execute(update(Investigation).where(Investigation.id == self.job_id,
                Investigation.status == "running").values(status="completed", finished_at=now(),
                    total_ms=total, analysis_mode=self.mode, llm_ms=self.llm_ms,
                    model_name=self.cfg.model if self.mode == self.cfg.provider else None))
            if not claimed.rowcount:
                raise ValueError("Already finalized")
            incident = s.get(Incident, self.incident)
            incident.status = "completed"
            incident.duration_ms = total
            incident.analysis_mode = self.mode
            for k in ("verdict", "risk_score", "severity"):
                setattr(incident, k, decision[k])
            fields = decision.copy()
            for action in fields.pop("recommended_actions"):
                pending_action = Action(incident_id=self.incident, investigation_id=self.job_id,
                                        status="pending", **action)
                s.add(pending_action)
                s.flush()
                audit(s, "pending", actor="agent", action_id=pending_action.id,
                      investigation_id=self.job_id)
            s.add(Verdict(investigation_id=self.job_id, risk_breakdown=points, **fields))
        await self.step("finalize", "completed", total, refs, actor=self.mode)
        return dict(decision, investigation_id=self.job_id, incident_id=self.incident,
                    analysis_mode=self.mode, risk_breakdown=points, duration_ms=total,
                    provider=self.cfg.provider, llm_status=self.client.status,
                    **{self.cfg.provider + "_status": self.client.status})


async def investigate(incident_id, callback=None, client=None, repeat=False):
    return await Run(begin(incident_id, repeat), callback, client).execute()

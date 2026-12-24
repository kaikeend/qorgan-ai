import hashlib
import json
import platform
import socket
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from datetime import timedelta
from functools import wraps
from inspect import signature
from pathlib import Path
from time import perf_counter
from typing import Annotated, Literal
from uuid import UUID

from pydantic import ConfigDict, Field, validate_call
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import (
    Alert, ApprovedDestination, ChangeRequest, Event, Evidence, Incident,
    Investigation, TransferReceipt, now,
)
from lab.safety import area, safe_resolve_lab_path
from monitoring.base import result, unavailable
from monitoring.event_logs import EventLogs, enabled
from monitoring.file_monitor import Integrity, file_hash
from monitoring.network import Network
from monitoring.normalizer import as_dict
from monitoring.processes import Processes

Host = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[\w.-]+$")]
Limit = Annotated[int, Field(ge=1, le=100)]
Minutes = Annotated[int, Field(ge=1, le=1440)]
Identifier = Annotated[int, Field(ge=1, le=2**63 - 1)]
STRICT = ConfigDict(strict=True, arbitrary_types_allowed=True)
MAX_BYTES = 32768
_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="read-only")


def _encoded(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      default=str).encode()


def _bounded(response):
    def project(obj):
        return {k: v for k, v in obj.items()
                if k.casefold() not in {"receiver_kind", "expected_label", "expected_verdict"}}

    raw = json.loads(_encoded(response), object_hook=project)
    if len(_encoded(raw)) <= MAX_BYTES:
        return raw
    raw["truncated"] = True
    rows = raw.get("data")
    if isinstance(rows, dict):
        rows = rows.get("nodes")
    if isinstance(rows, list):
        while rows and len(_encoded(raw)) > MAX_BYTES:
            del rows[max(1, len(rows) * 3 // 4):]
            if len(rows) <= 1:
                break
    if len(_encoded(raw)) > MAX_BYTES:
        raw["data"] = {"omitted": "output limit"}
    return raw


def _save(investigation_id, name, raw, duration):
    digest = hashlib.sha256(_encoded(raw)).hexdigest()
    with Session(db.engine) as s, s.begin():
        # Serialize allocation across concurrent tools and processes in SQLite.
        s.execute(text("BEGIN IMMEDIATE"))
        highest = s.scalar(text("SELECT max(CAST(substr(evidence_id,4) AS INTEGER)) "
                                "FROM evidence WHERE investigation_id=:id"),
                           {"id": investigation_id}) or 0
        eid = f"EV-{highest + 1:03d}"
        s.add(Evidence(investigation_id=investigation_id, evidence_id=eid, category=name,
                       source=name, summary=f"{name}: {raw['status']} ({duration} ms)",
                       raw_excerpt=raw, sha256=digest))
    return dict(raw, duration_ms=duration, evidence_id=eid, sha256=digest)


def tool(fn):
    sig = signature(fn)

    @wraps(fn)
    def run(self, *args, **kwargs):
        bound = sig.bind(self, *args, **kwargs).arguments
        if bound.get("host_id", self.host_id) != self.host_id:
            raise ValueError("Wrong host")
        if bound.get("incident_id", self.incident_id) != self.incident_id:
            raise ValueError("Wrong incident")
        if "relative_path" in bound:
            path = bound["relative_path"]
            if Path(path).anchor or not Path(path).parts:
                raise ValueError("Expected a relative file path")
            safe_resolve_lab_path(path, area("workspace"))
        start = perf_counter()
        work = _POOL.submit(fn, self, *args, **kwargs)
        try:
            response = work.result(timeout=self.timeout)
        except TimeoutError:
            work.cancel()
            response = {"status": "timeout", "data": None}
        except (FileNotFoundError, PermissionError) as exc:
            response = unavailable(type(exc).__name__)
        except Exception as exc:
            response = {"status": "error", "reason": type(exc).__name__, "data": None}
        raw = _bounded(response)
        duration = round((perf_counter() - start) * 1000, 3)
        return _save(self.investigation_id, fn.__name__, raw, duration)

    return validate_call(config=STRICT)(run)


def _rows(query):
    with Session(db.engine) as s:
        return result([dict(row) for row in s.execute(query.limit(100)).mappings()])


class InvestigationTools:
    @validate_call(config=STRICT)
    def __init__(self, investigation_id: Identifier,
                 timeout: Annotated[float, Field(gt=0, le=30)] = 5.0):
        self.investigation_id = investigation_id
        self.timeout = timeout
        with Session(db.engine) as s:
            row = s.execute(select(Incident.id, Incident.host_id).join(Investigation)
                            .where(Investigation.id == investigation_id)).one_or_none()
            if not row:
                raise ValueError("Unknown investigation")
            self.incident_id, self.host_id = row

    @tool
    def get_host_info(self, host_id: Host):
        return result(dict(host_id=host_id, hostname=socket.gethostname(),
                           os=platform.platform(), architecture=platform.machine()))

    @tool
    def get_processes(self, host_id: Host, limit: Limit = 50):
        return Processes(host_id).collect(limit)

    @tool
    def get_process_tree(self, host_id: Host,
                         root_pid: Annotated[int, Field(ge=0, le=2**32 - 1)] | None = None):
        return Processes(host_id).tree(root_pid)

    @tool
    def get_network_connections(self, host_id: Host, limit: Limit = 50):
        return Network(host_id).collect(limit)

    @tool
    def get_recent_logins(self, host_id: Host, minutes: Minutes = 60):
        return EventLogs(host_id).collect(minutes=minutes, logins=True)

    @tool
    def get_file_changes(self, host_id: Host, minutes: Minutes = 30):
        if not enabled("control_log"):
            return unavailable("control_log disabled or missing")
        with Session(db.engine) as s:
            events = s.scalars(select(Event).where(
                Event.host_id == host_id, Event.source == "watchdog",
                Event.timestamp >= now() - timedelta(minutes=minutes)
            ).order_by(Event.timestamp.desc()).limit(100))
            return result([as_dict(e) for e in events])

    @tool
    def get_file_hash(self, relative_path: Annotated[str, Field(min_length=1, max_length=512)]):
        return result({"file_path": relative_path, "sha256": file_hash(relative_path)})

    @tool
    def check_file_integrity(self, manifest_id: Literal["baseline_v1", "baseline_v2"] = "baseline_v1"):
        return Integrity(self.host_id).collect(manifest_id)

    @tool
    def get_approved_destinations(self):
        return _rows(select(ApprovedDestination.__table__).where(ApprovedDestination.active.is_(True)))

    @tool
    def get_change_requests(self, active_only: bool = False):
        q = select(ChangeRequest.__table__).order_by(ChangeRequest.id.desc())
        if active_only:
            stamp = now()
            q = q.where(ChangeRequest.status == "active",
                        ChangeRequest.valid_from <= stamp, ChangeRequest.valid_to > stamp)
        return _rows(q)

    @tool
    def get_transfer_receipts(self, minutes: Minutes = 60):
        r = TransferReceipt
        return _rows(select(r.id, r.timestamp, r.destination_host, r.destination_port, r.filename,
                            r.sha256, r.size_bytes, r.client_ip, r.is_control_doc, r.control_sha256)
                     .where(r.timestamp >= now() - timedelta(minutes=minutes))
                     .order_by(r.timestamp.desc()))

    @tool
    def get_related_events(self, incident_id: Identifier):
        with Session(db.engine) as s:
            ids = s.scalar(select(Alert.event_ids).where(Alert.incident_id == incident_id)) or []
            records = s.scalars(select(Event).where(Event.host_id == self.host_id,
                Event.event_id.in_([UUID(key) for key in ids[-100:]])).order_by(Event.timestamp))
            return result([as_dict(e) for e in records])

    @tool
    def get_evidence_details(self, evidence_id: Annotated[str, Field(pattern=r"^EV-[0-9]{3,12}$")]):
        with Session(db.engine) as s:
            record = s.get(Evidence, (evidence_id, self.investigation_id))
            if not record:
                return result([])
            return result(dict(evidence_id=record.evidence_id, sha256=record.sha256,
                               summary=record.summary, raw_excerpt=record.raw_excerpt))


@validate_call(config=STRICT)
def collect_baseline_evidence(host_id: Host, investigation_id: Identifier):
    start = perf_counter()
    tools = InvestigationTools(investigation_id)
    calls = {"processes": tools.get_processes, "network": tools.get_network_connections,
             "logins": tools.get_recent_logins, "file_changes": tools.get_file_changes}
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {key: pool.submit(call, host_id) for key, call in calls.items()}
        categories = {key: job.result() for key, job in jobs.items()}
    elapsed = round((perf_counter() - start) * 1000, 3)
    with Session(db.engine) as s, s.begin():
        s.execute(update(Investigation).where(Investigation.id == investigation_id)
                  .values(collect_ms=round(elapsed)))
    return {"categories": categories, "collect_ms": elapsed}

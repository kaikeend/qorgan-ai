from datetime import timedelta
from pathlib import PurePosixPath
from threading import RLock

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import Alert, Event, Incident, TransferReceipt, now
from lab.generator.seed import CONFIG, HOST, PORTS
from monitoring.base import register_host
from monitoring.event_logs import EventLogs, SECURITY, SYSMON, enabled
from monitoring.normalizer import normalize

ARCHIVES = (".zip", ".tar", ".tgz", ".tar.gz")


class Detector:
    def __init__(self, host_id, window_seconds=15, threshold=2):
        if window_seconds <= 0 or threshold < 2:
            raise ValueError("Invalid window or threshold")
        self.host_id = host_id
        self.window = timedelta(seconds=window_seconds)
        self.threshold = threshold
        self.lock = RLock()
        self.started = now()
        self.last_id = 0
        logs = EventLogs(host_id)
        register_host(host_id, logs.collect(SECURITY)["status"], logs.collect(SYSMON)["status"])

    def poll_receipts(self):
        if not enabled("control_log"):
            return
        with Session(db.engine) as session:
            receipts = session.scalars(select(TransferReceipt).where(
                TransferReceipt.id > self.last_id, TransferReceipt.timestamp >= self.started,
                TransferReceipt.destination_host == HOST, TransferReceipt.client_ip == HOST,
                TransferReceipt.destination_port.in_(PORTS)).order_by(TransferReceipt.id))
            for r in receipts:
                self.ingest(normalize(self.host_id, "lab_event_log", "transfer",
                    timestamp=r.timestamp, file_path=r.filename, file_hash=r.sha256,
                    source_ip=r.client_ip, destination_ip=r.destination_host,
                    destination_port=r.destination_port, metadata={"receipt_id": r.id}))
                self.last_id = r.id

    def ingest(self, event):
        if event.host_id != self.host_id:
            raise ValueError("Wrong host")
        with self.lock, Session(db.engine) as session, session.begin():
            session.add(event)
            session.flush()
            if event.source not in ("watchdog", "lab_event_log") or not event.file_path:
                return
            time = event.timestamp
            recent = list(session.scalars(select(Event).where(
                Event.host_id == self.host_id,
                Event.timestamp.between(max(self.started, time - self.window), time + self.window),
                Event.source.in_(("watchdog", "lab_event_log")))))
            kind, events = self.classify(event, recent)
            if not kind:
                return
            rules = ("file_integrity", "mass_change") if kind in ("file_integrity", "mass_change") else (kind,)
            alerts = session.scalars(select(Alert).join(Incident).where(
                Incident.host_id == self.host_id, Alert.rule.in_(rules), Alert.status == "new",
                Alert.created_at.between(max(self.started, time - self.window), time + self.window)))
            ids = [str(e.event_id) for e in events]
            # One archive can be sent to two destinations within a single window.
            anchors = {str(e.event_id) for e in events if e.event_type == "transfer"} or set(ids)
            alert = next((a for a in alerts if anchors.intersection(a.event_ids)), None)
            if not alert:
                incident = Incident(host_id=self.host_id, title=kind, trigger_source=event.source,
                                    event_type=kind, status="new")
                session.add(incident)
                session.flush()
                alert = Alert(incident_id=incident.id, rule=kind, status="new", event_ids=[], created_at=time)
                session.add(alert)
            elif kind == "mass_change":
                incident = session.get(Incident, alert.incident_id)
                incident.title = incident.event_type = alert.rule = kind
            alert.event_ids = list(dict.fromkeys(alert.event_ids + ids))
            event.metadata_json = dict(event.metadata_json, incident_id=alert.incident_id,
                                       status="new", rule=alert.rule)
            return alert.incident_id

    def classify(self, event, recent):
        path = event.file_path
        if path.lower().endswith(ARCHIVES):
            matches = [e for e in recent if e.file_hash and e.file_hash == event.file_hash
                       and e.file_path and PurePosixPath(e.file_path).name == PurePosixPath(path).name]
            receipts = [e for e in matches if e.source == "lab_event_log" and e.event_type == "transfer"]
            writes = [e for e in matches if e.source == "watchdog"
                      and e.event_type in ("created", "modified", "moved")]
            if receipts and writes:
                receipt = event if event in receipts else max(receipts, key=lambda e: e.timestamp)
                related = [e for e in receipts if e.destination_port == receipt.destination_port]
                return "archive_transfer", writes + related
            return None, []
        files = [e for e in recent if e.source == "watchdog" and e.file_path
                 and not e.file_path.lower().endswith(ARCHIVES)]
        if path.casefold() == CONFIG or event.metadata_json.get("old_path", "").casefold() == CONFIG:
            return "protected_config", [e for e in files if e.file_path.casefold() == CONFIG
                                        or e.metadata_json.get("old_path", "").casefold() == CONFIG]
        files = [e for e in files if e.file_path.casefold() != CONFIG]
        if len({e.file_path.casefold() for e in files}) >= self.threshold:
            return "mass_change", files
        if event.metadata_json.get("manifest_status") == "unavailable":
            return "integrity_unavailable", files
        if event.metadata_json.get("matches") is False:
            return "file_integrity", [e for e in files if e.metadata_json.get("matches") is False]
        return None, []

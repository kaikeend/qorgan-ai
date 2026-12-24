import json
import sys
from datetime import timedelta
from xml.etree import ElementTree

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import Event, now
from lab.generator.seed import location
from monitoring.base import Collector, result, unavailable
from monitoring.normalizer import as_dict

CHANNELS = {"Security": (4624, 4625, 4634, 4688, 4663),
            "Microsoft-Windows-Sysmon/Operational": (1, 3, 5, 11, 13, 22)}
SECURITY, SYSMON = CHANNELS


def enabled(source):
    try:
        flags = json.loads(location("policies", "sources.json").read_bytes())
        return flags.get(source) is True
    except (ValueError, AttributeError, OSError):
        return False


class EventLogs(Collector):
    def collect(self, channel=SECURITY, minutes=60, logins=False):
        if channel not in CHANNELS:
            raise ValueError("Unknown channel")
        if sys.platform != "win32":
            return unavailable("Windows required")
        try:
            import win32evtlog as evt
        except ImportError:
            return unavailable("pywin32 unavailable")
        ids = (4624, 4625, 4634) if logins else CHANNELS[channel]
        predicate = " or ".join(f"EventID={code}" for code in ids)
        query = f"*[System[({predicate}) and TimeCreated[timediff(@SystemTime) <= {minutes * 60000}]]]"
        records = []
        try:
            handle = evt.EvtQuery(channel, evt.EvtQueryChannelPath | evt.EvtQueryReverseDirection,
                                  query)
            while len(records) < 100:
                batch = evt.EvtNext(handle, min(20, 100 - len(records)), 1000)
                if not batch:
                    break
                for item in batch:
                    xml = ElementTree.fromstring(evt.EvtRender(item, evt.EvtRenderEventXml))
                    system = xml.find("{*}System")
                    fields = {v.get("Name"): v.text for v in xml.findall("./{*}EventData/{*}Data")}
                    records.append(dict(source=channel, host_id=self.host_id,
                        event_code=int(system.findtext("{*}EventID")),
                        record_id=system.findtext("{*}EventRecordID"),
                        timestamp=system.find("{*}TimeCreated").get("SystemTime"),
                        username=fields.get("TargetUserName") or fields.get("User"),
                        source_ip=fields.get("IpAddress") or fields.get("SourceIp"),
                        process_id=fields.get("ProcessId"), process_guid=fields.get("ProcessGuid")))
            return result(records)
        except Exception as exc:
            code = getattr(exc, "winerror", None)
            if code == 259:  # ERROR_NO_MORE_ITEMS
                return result(records)
            reason = {5: "access denied", 15007: "channel not installed",
                      2: "channel not found"}.get(code, type(exc).__name__)
            return unavailable(f"{channel}: {reason} ({code})")

    def lab(self, minutes=60):
        if not enabled("control_log"):
            return unavailable("control_log disabled or missing")
        since = now() - timedelta(minutes=minutes)
        with Session(db.engine) as session:
            events = session.scalars(select(Event).where(
                Event.source == "lab_event_log", Event.host_id == self.host_id,
                Event.timestamp >= since).order_by(Event.timestamp.desc()).limit(100))
            return result([as_dict(e) for e in events])

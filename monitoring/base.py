from abc import ABC, abstractmethod
import platform
import socket

from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import Device, now


def result(data):
    return {"status": "collected" if data else "empty", "data": data}


def unavailable(reason):
    return {"status": "unavailable", "reason": reason, "data": None}


class Collector(ABC):
    def __init__(self, host_id):
        if not isinstance(host_id, str) or not host_id.strip() or len(host_id) > 128:
            raise ValueError("Invalid host_id")
        self.host_id = host_id

    @abstractmethod
    def collect(self):
        ...


def register_host(host_id, security="unchecked", sysmon="unchecked"):
    with Session(db.engine) as session, session.begin():
        host = session.get(Device, host_id)
        if not host:
            host = Device(host_id=host_id, hostname=socket.gethostname(),
                          os=platform.platform(), ip="127.0.0.1")
            session.add(host)
        host.last_seen = now()
        host.agent_status = "running"
        host.sysmon_status = sysmon
        host.eventlog_status = security

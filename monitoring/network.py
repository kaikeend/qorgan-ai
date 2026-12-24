import socket
import psutil
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import ApprovedDestination, now
from monitoring.base import Collector, result, unavailable


class Network(Collector):
    def collect(self, limit=None):
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError, RuntimeError) as exc:
            return unavailable(type(exc).__name__)
        with Session(db.engine) as session:
            approved = set(session.execute(select(ApprovedDestination.host, ApprovedDestination.port)
                                          .where(ApprovedDestination.active.is_(True))))
        rows = []
        observed = now().isoformat()
        for conn in connections[:limit]:
            try:
                name = psutil.Process(conn.pid).name() if conn.pid is not None else None
            except (psutil.Error, OSError):
                name = None
            rows.append(dict(laddr=list(conn.laddr), raddr=list(conn.raddr),
                             proto="tcp" if conn.type == socket.SOCK_STREAM else "udp",
                             status=conn.status, pid=conn.pid, process_name=name,
                             observed_at=observed,
                             approved=tuple(conn.raddr) in approved if conn.raddr else None))
        return result(rows)

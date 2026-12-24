from datetime import UTC
from uuid import uuid4

from backend.app.models.tables import Event, now


def normalize(host_id, source, event_type, *, timestamp=None, metadata=None,
              collection_status="collected", **attributes):
    timestamp = timestamp or now()
    if timestamp.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone")
    row = dict(event_id=uuid4(), timestamp=timestamp.astimezone(UTC), host_id=host_id,
               source=source, event_type=event_type, metadata_json=metadata or {},
               collection_status=collection_status)
    for key in ("process_id", "process_guid", "parent_process_id", "username", "file_path",
                "file_hash", "source_ip", "destination_ip", "destination_port"):
        row[key] = attributes.pop(key, None)
    if attributes:
        raise ValueError("Unknown event attributes")
    return Event(**row)


def as_dict(event):
    row = {c.name: getattr(event, c.name) for c in Event.__table__.columns if c.name != "metadata"}
    return dict(row, timestamp=event.timestamp.isoformat(), event_id=str(event.event_id),
                metadata=event.metadata_json)

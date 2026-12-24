import hashlib
from pathlib import Path
from uuid import uuid4

from sqlalchemy import select

from backend.app.models.tables import QuarantineItem, now
from lab.safety import area, safe_resolve_lab_path


def verified_move(src, dst, expected):
    if dst.exists() or not src.is_file():
        raise ValueError("Source absent or destination occupied")
    with src.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError("SHA-256 mismatch")
    src.rename(dst)


def prepare_move(session, action):
    if not action.target_path or Path(action.target_path).anchor:
        raise ValueError("Invalid target")
    work = safe_resolve_lab_path(action.target_path, area("workspace"))
    if action.action_type == "quarantine_lab_file":
        if session.scalar(select(QuarantineItem.id).filter_by(
                original_path=action.target_path, status="quarantined")):
            raise ValueError("Original path already quarantined")
        name = uuid4().hex + ".quarantine"
        dest = safe_resolve_lab_path(name, area("quarantine"))
        session.add(QuarantineItem(action_id=action.id, original_path=action.target_path,
                   quarantine_path=name, sha256=action.target_sha256, status="quarantined"))
        return work, dest
    if action.action_type != "restore_lab_file":
        raise ValueError("Unknown action")
    item = session.scalars(select(QuarantineItem).where(
        QuarantineItem.original_path == action.target_path,
        QuarantineItem.status == "quarantined",
        QuarantineItem.sha256 == action.target_sha256)).one_or_none()
    if not item or action.reason != f"Восстановление записи {item.id}":
        raise ValueError("No matching quarantine item")
    src = safe_resolve_lab_path(item.quarantine_path, area("quarantine"))
    item.status, item.restored_at = "restored", now()
    return src, work

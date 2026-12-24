from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import Action, QuarantineItem, now
from response.audit import audit
from response.quarantine import prepare_move, verified_move


def decide(action_id, approve):
    moved = None
    try:
        with Session(db.engine) as s, s.begin():
            status = "approved" if approve else "rejected"
            changed = s.execute(update(Action).where(Action.id == action_id,
                Action.requires_approval.is_(True), Action.status == "pending").values(
                status=status, decided_at=now(), decided_by="operator"))
            if changed.rowcount != 1:
                raise ValueError("Action missing or no longer pending")
            audit(s, status, action_id=action_id)
            if approve:
                action = s.get(Action, action_id)
                action.status = "executing"
                audit(s, "executing", action_id=action_id)
                s.flush()
                src, dst = prepare_move(s, action)
                s.flush()
                digest = action.target_sha256
                verified_move(src, dst, digest)
                moved = (dst, src, digest)
                action.status = status = "completed"
                action.executed_at = now()
                action.result_message = "SHA-256 проверен"
                audit(s, status, action_id=action_id, action_type=action.action_type)
        return {"id": action_id, "status": status}
    except Exception as exc:
        if moved:
            verified_move(*moved)
        with Session(db.engine) as s, s.begin():
            audit(s, "decision_failed", action_id=action_id, reason=type(exc).__name__)
        raise


def request_restore(item_id):
    with Session(db.engine) as s, s.begin():
        s.execute(text("BEGIN IMMEDIATE"))
        item = s.get(QuarantineItem, item_id)
        if not item or item.status != "quarantined":
            raise ValueError("Item unavailable")
        reason = f"Восстановление записи {item.id}"
        if s.scalar(select(Action.id).where(Action.reason == reason, Action.status == "pending")):
            raise ValueError("Restore already pending")
        src = s.get(Action, item.action_id)
        action = Action(incident_id=src.incident_id, investigation_id=src.investigation_id,
                        action_type="restore_lab_file", title="Вернуть учебный файл",
                        reason=reason, target_path=item.original_path, target_sha256=item.sha256,
                        status="pending", requires_approval=True)
        s.add(action)
        s.flush()
        audit(s, "restore_requested", action_id=action.id, quarantine_id=item_id)
        return {"id": action.id, "status": action.status}

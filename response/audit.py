from backend.app.models.tables import AuditLog


def audit(session, event, actor="operator", **details):
    session.add(AuditLog(actor=actor, category="response", event_type=event, details=details))

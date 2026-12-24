from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from sqlalchemy import JSON, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator


def now():
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator):
    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.utcoffset() is None:
            raise ValueError("Expected a timezone-aware timestamp")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=UTC) if value is not None else None


class Base(DeclarativeBase):
    type_annotation_map = {datetime: UTCDateTime(), dict: JSON, list: JSON}


PK = Annotated[int, mapped_column(primary_key=True)]
Created = Annotated[datetime, mapped_column(default=now)]
InvestigationId = Annotated[int, mapped_column(ForeignKey("investigations.id"))]
IncidentId = Annotated[int, mapped_column(ForeignKey("incidents.id"))]
Host = Annotated[str, mapped_column(ForeignKey("devices.host_id"))]


class Device(Base):
    __tablename__ = "devices"
    host_id: Mapped[str] = mapped_column(primary_key=True)
    hostname: Mapped[str]
    os: Mapped[str]
    ip: Mapped[str]
    last_seen: Mapped[Created]
    agent_status: Mapped[str]
    sysmon_status: Mapped[str]
    eventlog_status: Mapped[str]


class Event(Base):
    __tablename__ = "events"
    event_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    timestamp: Mapped[Created]
    host_id: Mapped[Host]
    source: Mapped[str]
    event_type: Mapped[str]
    process_id: Mapped[int | None]
    process_guid: Mapped[str | None]
    parent_process_id: Mapped[int | None]
    username: Mapped[str | None]
    file_path: Mapped[str | None]
    file_hash: Mapped[str | None]
    source_ip: Mapped[str | None]
    destination_ip: Mapped[str | None]
    destination_port: Mapped[int | None]
    metadata_json: Mapped[dict] = mapped_column("metadata", default=dict)
    collection_status: Mapped[str]


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[PK]
    created_at: Mapped[Created]
    host_id: Mapped[Host]
    title: Mapped[str]
    trigger_source: Mapped[str]
    event_type: Mapped[str]
    status: Mapped[str]
    risk_score: Mapped[int | None]
    severity: Mapped[str | None]
    verdict: Mapped[str | None]
    duration_ms: Mapped[int | None]
    analysis_mode: Mapped[str | None]


class Investigation(Base):
    __tablename__ = "investigations"
    id: Mapped[PK]
    incident_id: Mapped[IncidentId]
    started_at: Mapped[Created]
    finished_at: Mapped[datetime | None]
    total_ms: Mapped[int | None]
    collect_ms: Mapped[int | None]
    llm_ms: Mapped[int | None]
    analysis_mode: Mapped[str]
    model_name: Mapped[str | None]
    status: Mapped[str]


class InvestigationStep(Base):
    __tablename__ = "investigation_steps"
    __table_args__ = (UniqueConstraint("investigation_id", "step_index"),)
    id: Mapped[PK]
    investigation_id: Mapped[InvestigationId]
    step_index: Mapped[int]
    timestamp: Mapped[Created]
    actor: Mapped[str]
    tool_name: Mapped[str | None]
    sanitized_params: Mapped[dict] = mapped_column(default=dict)
    result_summary: Mapped[str | None]
    evidence_ids: Mapped[list] = mapped_column(default=list)
    duration_ms: Mapped[int | None]
    status: Mapped[str]
    error: Mapped[str | None]


class Evidence(Base):
    __tablename__ = "evidence"
    evidence_id: Mapped[str] = mapped_column(primary_key=True)
    investigation_id: Mapped[InvestigationId] = mapped_column(primary_key=True)
    category: Mapped[str]
    source: Mapped[str]
    summary: Mapped[str]
    raw_excerpt: Mapped[dict]
    sha256: Mapped[str]
    collected_at: Mapped[Created]


class Verdict(Base):
    __tablename__ = "verdicts"
    id: Mapped[PK]
    investigation_id: Mapped[InvestigationId]
    verdict: Mapped[str]
    severity: Mapped[str]
    risk_score: Mapped[int]
    summary: Mapped[str]
    explanation: Mapped[str]
    findings: Mapped[list]
    benign_indicators: Mapped[list]
    suspicious_indicators: Mapped[list]
    missing_information: Mapped[list]
    risk_breakdown: Mapped[dict]


class Action(Base):
    __tablename__ = "actions"
    id: Mapped[PK]
    investigation_id: Mapped[InvestigationId]
    incident_id: Mapped[IncidentId]
    action_type: Mapped[str]
    title: Mapped[str]
    reason: Mapped[str]
    target_path: Mapped[str | None]
    target_sha256: Mapped[str | None]
    status: Mapped[str]
    requires_approval: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[Created]
    decided_at: Mapped[datetime | None]
    decided_by: Mapped[str | None]
    executed_at: Mapped[datetime | None]
    result_message: Mapped[str | None]


class QuarantineItem(Base):
    __tablename__ = "quarantine_items"
    id: Mapped[PK]
    action_id: Mapped[int] = mapped_column(ForeignKey("actions.id"))
    original_path: Mapped[str]
    quarantine_path: Mapped[str]
    sha256: Mapped[str]
    quarantined_at: Mapped[Created]
    restored_at: Mapped[datetime | None]
    status: Mapped[str]


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[PK]
    timestamp: Mapped[Created]
    actor: Mapped[str]
    category: Mapped[str]
    event_type: Mapped[str]
    details: Mapped[dict]


class ApprovedDestination(Base):
    __tablename__ = "approved_destinations"
    __table_args__ = (UniqueConstraint("host", "port"),)
    id: Mapped[PK]
    name: Mapped[str]
    host: Mapped[str]
    port: Mapped[int]
    purpose: Mapped[str]
    active: Mapped[bool]


class ChangeRequest(Base):
    __tablename__ = "change_requests"
    id: Mapped[PK]
    ref_id: Mapped[str] = mapped_column(unique=True)
    action_type: Mapped[str]
    target_scope: Mapped[str]
    expected_manifest_id: Mapped[str | None]
    approved_by: Mapped[str]
    valid_from: Mapped[datetime]
    valid_to: Mapped[datetime]
    status: Mapped[str]
    description: Mapped[str]


class TransferReceipt(Base):
    __tablename__ = "transfer_receipts"
    id: Mapped[PK]
    timestamp: Mapped[Created]
    destination_host: Mapped[str]
    destination_port: Mapped[int]
    receiver_kind: Mapped[str]
    filename: Mapped[str]
    sha256: Mapped[str]
    size_bytes: Mapped[int]
    client_ip: Mapped[str]
    is_control_doc: Mapped[bool]
    control_sha256: Mapped[str | None]


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[PK]
    incident_id: Mapped[IncidentId] = mapped_column(unique=True)
    rule: Mapped[str]
    status: Mapped[str]
    event_ids: Mapped[list]
    created_at: Mapped[Created]

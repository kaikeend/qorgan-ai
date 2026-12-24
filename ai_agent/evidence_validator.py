from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import Evidence

Text = Annotated[str, Field(min_length=1, max_length=1200)]
Russian = Annotated[str, Field(pattern="[А-Яа-яЁё]", max_length=2000)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Finding(Strict):
    description: Text
    evidence_ids: list[str] = Field(max_length=32)


class Recommendation(Strict):
    action_type: Literal["quarantine_lab_file"]
    title: Text
    reason: Text
    target_path: Text
    target_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    requires_approval: Literal[True]

    @field_validator("requires_approval", mode="before")
    @classmethod
    def only_explicit_approval(cls, value):
        if value is not True:
            raise ValueError("Approval required")
        return value


class Decision(Strict):
    verdict: Literal["attack", "false_positive", "needs_review"]
    severity: Literal["informational", "low", "medium", "high", "critical"]
    risk_score: int = Field(ge=0, le=100)
    summary: Russian
    explanation: Russian
    findings: list[Finding] = Field(max_length=32)
    benign_indicators: list[Text]
    suspicious_indicators: list[Text]
    missing_information: list[Text]
    recommended_actions: list[Recommendation] = Field(max_length=10)


def validate_evidence(payload, investigation_id):
    decision = Decision.model_validate(payload)
    with Session(db.engine) as session:
        ids = set(session.scalars(select(Evidence.evidence_id).where(
            Evidence.investigation_id == investigation_id)))
    for finding in decision.findings:
        finding.evidence_ids = list(dict.fromkeys(k for k in finding.evidence_ids if k in ids))
    decision.findings = [f for f in decision.findings if f.evidence_ids]
    if not decision.findings:
        decision.verdict = "needs_review"
        decision.summary = "Нет подтверждённых фактов."
        decision.explanation = "Ссылки на доказательства не подтверждены."
        decision.missing_information.append("Подтверждённые доказательства")
        decision.recommended_actions = []
    return decision.model_dump()

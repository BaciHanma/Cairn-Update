from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class Settings(BaseModel):
    intent_timeout: int = Field(ge=5)
    reason_timeout: int = Field(ge=5)


class Fact(BaseModel):
    id: str
    description: str


class Intent(BaseModel):
    id: str
    from_: list[str] = Field(alias="from")
    to: str | None = None
    description: str
    creator: str
    worker: str | None = None
    last_heartbeat_at: str | None = None
    created_at: str
    concluded_at: str | None = None

    model_config = {"populate_by_name": True}


class Hint(BaseModel):
    id: str
    content: str
    creator: str
    created_at: str


class ProjectReason(BaseModel):
    worker: str
    trigger: str
    started_at: str
    last_heartbeat_at: str


class ProjectMeta(BaseModel):
    id: str
    title: str
    status: Literal["active", "stopped", "completed"]
    bootstrap_enabled: bool
    model: str | None = None
    created_at: str
    reason: ProjectReason | None = None


class ProjectSummary(ProjectMeta):
    fact_count: int
    intent_count: int
    working_intent_count: int
    unclaimed_intent_count: int
    hint_count: int


class ProjectDetail(BaseModel):
    project: ProjectMeta
    facts: list[Fact]
    intents: list[Intent]
    hints: list[Hint]


class CreateHintInline(BaseModel):
    content: str
    creator: str

    @field_validator("content", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class UpdateProjectModelRequest(BaseModel):
    model: str | None = None


class CreateProjectRequest(BaseModel):
    title: str
    origin: str
    goal: str
    bootstrap_enabled: bool = True
    model: str | None = None
    hints: list[CreateHintInline] | None = None

    @field_validator("title", "origin", "goal")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class CreateHintRequest(BaseModel):
    content: str
    creator: str

    @field_validator("content", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class CreateIntentRequest(BaseModel):
    from_: list[str] = Field(alias="from", min_length=1)
    description: str
    creator: str
    worker: str | None = None

    model_config = {"populate_by_name": True}

    @field_validator("description", "creator", "worker")
    @classmethod
    def validate_non_empty_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text

    @field_validator("from_")
    @classmethod
    def validate_fact_ids(cls, value: list[str]) -> list[str]:
        cleaned = []
        for item in value:
            text = item.strip()
            if not text:
                raise ValueError("fact ids must not be empty")
            cleaned.append(text)
        return cleaned


class HeartbeatRequest(BaseModel):
    worker: str

    @field_validator("worker")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class ReasonClaimRequest(BaseModel):
    worker: str
    trigger: str

    @field_validator("worker", "trigger")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class ConcludeRequest(BaseModel):
    worker: str
    description: str

    @field_validator("worker", "description")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class CompleteRequest(BaseModel):
    from_: list[str] = Field(alias="from", min_length=1)
    description: str
    worker: str

    model_config = {"populate_by_name": True}

    @field_validator("description", "worker")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text

    @field_validator("from_")
    @classmethod
    def validate_fact_ids(cls, value: list[str]) -> list[str]:
        cleaned = []
        for item in value:
            text = item.strip()
            if not text:
                raise ValueError("fact ids must not be empty")
            cleaned.append(text)
        return cleaned


class ConcludeResponse(BaseModel):
    fact: Fact
    intent: Intent


class UpdateProjectStatusRequest(BaseModel):
    status: Literal["active", "stopped"]


class UpdateProjectTitleRequest(BaseModel):
    title: str

    @field_validator("title")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class ReopenRequest(BaseModel):
    description: str
    creator: str

    @field_validator("description", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class ReopenResponse(BaseModel):
    project: ProjectMeta
    fact: Fact
    intent: Intent


# ---------------------------------------------------------------------------
# Strix scan models
# ---------------------------------------------------------------------------


class StrixScan(BaseModel):
    id: str
    project_id: str
    status: Literal["pending", "running", "completed", "failed", "stopped"] = "pending"
    scan_mode: str = "quick"
    target: str = ""
    max_budget_usd: float | None = None
    strix_model: str | None = None
    run_name: str | None = None
    findings_imported: int = 0
    facts_imported: int = 0
    error: str | None = None
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None


class CreateStrixScanRequest(BaseModel):
    target: str
    scan_mode: str = "quick"
    max_budget_usd: float | None = Field(default=None, ge=0.1, le=100.0)
    strix_model: str | None = None

    @field_validator("target")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


# ---------------------------------------------------------------------------
# Skill models
# ---------------------------------------------------------------------------


class Skill(BaseModel):
    id: str
    name: str
    content: str
    category: str = "general"
    scripts_dir: str | None = None
    created_at: str
    updated_at: str | None = None


class CreateSkillRequest(BaseModel):
    name: str
    content: str
    category: str = "general"

    @field_validator("name", "content")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class UpdateSkillRequest(BaseModel):
    name: str | None = None
    content: str | None = None
    category: str | None = None


class ProjectSkillsRequest(BaseModel):
    skill_ids: list[str]


# ---------------------------------------------------------------------------
# Vulnerability models
# ---------------------------------------------------------------------------

class Vulnerability(BaseModel):
    id: str
    project_id: str
    fact_id: str
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    cvss_score: float | None = None
    cwe_id: str | None = None
    owasp_category: str | None = None
    affected_component: str | None = None
    description: str = ""
    poc: str | None = None
    remediation: str | None = None
    status: Literal["confirmed", "potential", "false_positive"] = "confirmed"
    created_at: str
    updated_at: str | None = None


class CreateVulnerabilityRequest(BaseModel):
    fact_id: str
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cwe_id: str | None = None
    owasp_category: str | None = None
    affected_component: str | None = None
    description: str = ""
    poc: str | None = None
    remediation: str | None = None
    status: Literal["confirmed", "potential", "false_positive"] = "confirmed"

    @field_validator("title", "fact_id")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class UpdateVulnerabilityRequest(BaseModel):
    title: str | None = None
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cwe_id: str | None = None
    owasp_category: str | None = None
    affected_component: str | None = None
    description: str | None = None
    poc: str | None = None
    remediation: str | None = None
    status: Literal["confirmed", "potential", "false_positive"] | None = None

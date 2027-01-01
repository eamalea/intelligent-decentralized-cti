"""Contrats JSON de l'API REST (documentés automatiquement dans OpenAPI)."""
from __future__ import annotations

from datetime import date
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_TEXT = 2_000_000
Status = Literal["IMPORTED", "ANALYZED", "PENDING", "VALIDATED", "REJECTED", "DISPUTED", "INCOMPLETE"]


class ReportIn(BaseModel):
    """Rapport à importer. Le texte est une donnée : il n'est jamais interprété."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(min_length=3, max_length=300)
    text: str = Field(min_length=10, max_length=MAX_TEXT)
    source: Optional[str] = Field(None, max_length=300, description="Nom de la source (éditeur, CERT, analyste)")
    source_url: Optional[str] = Field(None, max_length=2000, pattern=r"^https?://\S+$")
    published_at: Optional[date] = None
    language: str = Field("en", pattern=r"^[a-z]{2}$")
    is_synthetic: bool = Field(False, description="Vrai pour un rapport fictif de test ou de démonstration")

    @field_validator("source", "source_url", mode="before")
    @classmethod
    def empty_is_none(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value


class AnalyzeIn(BaseModel):
    """Soit ``report_id`` (rapport déjà importé), soit un nouveau rapport complet."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    report_id: Optional[str] = None
    title: Optional[str] = Field(None, min_length=3, max_length=300)
    text: Optional[str] = Field(None, min_length=10, max_length=MAX_TEXT)
    source: Optional[str] = Field(None, max_length=300)
    source_url: Optional[str] = Field(None, max_length=2000, pattern=r"^https?://\S+$")
    published_at: Optional[date] = None
    language: str = Field("en", pattern=r"^[a-z]{2}$")
    is_synthetic: bool = False

    @model_validator(mode="after")
    def one_of(self) -> "AnalyzeIn":
        if bool(self.report_id) == bool(self.title and self.text):
            raise ValueError("fournir soit report_id, soit title et text")
        return self


class VoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    approve: bool
    comment: Optional[str] = Field(None, max_length=1000, description="Motif, conservé hors chaîne")


class VerifyIn(BaseModel):
    """``text`` permet de tester une version modifiée, sans rien enregistrer."""
    model_config = ConfigDict(extra="forbid")
    text: Optional[str] = Field(None, max_length=MAX_TEXT)


class IocOut(BaseModel):
    type: str
    value: str
    raw: str
    confidence: float
    count: int
    suspected_false_positive: bool
    reasons: list[str]
    flags: list[str]
    context: str
    known_in: list[str] = Field(description="Autres rapports ou événements MISP contenant déjà cet IOC")


class MitreOut(BaseModel):
    technique_id: str
    technique_name: str
    tactics: list[str]
    confidence: float
    status: str
    justification: str
    evidence: list[dict]
    url: str


class AnalysisOut(BaseModel):
    category: str
    predicted_label: str = Field(description="Classe la plus probable, même si category vaut « uncertain »")
    probabilities: dict[str, float]
    confidence: float
    uncertain: bool
    explanation: dict
    iocs: list[IocOut]
    mitre: list[MitreOut]
    inconsistencies: list[dict]
    alerts: list[dict]
    analyzed_at: str
    processing_time_ms: float
    versions: dict


class ScoreComponent(BaseModel):
    symbol: Literal["R", "Q", "V"]
    label: str
    value: float = Field(ge=0, le=100)
    weight: float
    contribution: float
    factors: list[dict]


class ScoreOut(BaseModel):
    score: float = Field(ge=0, le=100)
    formula: str
    provisional: bool
    components: list[ScoreComponent]
    note: str


class ReportSummary(BaseModel):
    report_id: str
    title: str
    owner: str
    status: Status
    category: Optional[str] = None
    created_at: str
    source: Optional[str] = None
    is_synthetic: bool
    ioc_count: int = 0
    technique_count: int = 0
    misp_event_id: Optional[str] = None
    score: Optional[float] = None


class ReportOut(ReportSummary):
    """Contient aussi les champs du contrat initial : iocs, mitre_techniques, status."""
    text: str
    source_url: Optional[str] = None
    published_at: Optional[str] = None
    language: str
    iocs: list[dict[str, str]] = []
    mitre_techniques: list[str] = []
    analysis: Optional[AnalysisOut] = None
    misp: Optional[dict] = None
    chain: Optional[dict] = None
    reliability: Optional[ScoreOut] = None


class StatusOut(BaseModel):
    report_id: str
    status: Status
    chain_available: bool
    chain: Optional[dict] = None
    votes: list[dict] = []
    reliability: Optional[ScoreOut] = None
    warnings: list[str] = []


class VerifyOut(BaseModel):
    report_id: str
    onchain_hash: str
    checks: list[dict]
    intact: bool


class CorrelationOut(BaseModel):
    report_id: str
    title: str
    owner: str
    category: Optional[str]
    score: float
    linked: bool
    shared_iocs: list[dict]
    shared_techniques: list[str]
    text_similarity: float
    days_apart: Optional[int]
    same_category: bool
    explanation: str


class OrganizationOut(BaseModel):
    id: str
    name: str
    address: Optional[str] = None
    reputation: Optional[int] = None
    reports: int = 0


class ReputationOut(BaseModel):
    organization: str
    address: str
    reputation: int
    initial: int
    bounds: list[int]
    history: list[dict]

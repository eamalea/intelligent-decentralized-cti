"""Data contracts of P1 (input & output), shared with P2/P3/P4.

The JSON Schema exported from these models is committed at
``cti_ai/schemas/analysis_result.schema.json`` (regenerate with
``python scripts/export_schema.py``). Changes must be agreed with P4.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0"
CategoryLiteral = Literal["phishing", "ransomware", "malware", "vulnerability_exploitation", "uncertain"]
IOCType = Literal["ipv4", "domain", "url", "md5", "sha256"]


class AnalyzeRequest(BaseModel):
    """Input contract (e.g. body of a future P4 FastAPI route)."""
    model_config = ConfigDict(extra="forbid")
    text: str = Field(..., min_length=1, description="Raw CTI report text (treated as data, never as instructions)")
    report_id: Optional[str] = Field(None, pattern=r"^[A-Za-z0-9._:\-]{0,256}$")
    source: Optional[str] = Field(None, max_length=512)
    include_explanations: bool = True
    include_suspected_false_positives: bool = True
    mitre_top_k: int = Field(10, ge=1, le=50)


class Occurrence(BaseModel):
    start: int
    end: int
    raw: str


class IOCEnrichment(BaseModel):
    sentence: str
    sentence_index: int
    inferred_roles: list[dict]
    related_techniques: list[str]
    relation_basis: Optional[str] = None


class IOCOut(BaseModel):
    type: IOCType
    value: str
    raw: str
    start: int
    end: int
    context: str
    confidence: float = Field(ge=0, le=1)
    defanged: bool
    flags: list[str]
    suspected_false_positive: bool
    false_positive_reasons: list[str]
    attributes: dict
    occurrences: list[Occurrence]
    count: int
    provenance: dict
    enrichment: Optional[IOCEnrichment] = None


class Evidence(BaseModel):
    source: Literal["explicit_id", "expert_rule", "technique_name", "ml_model", "description_similarity"]
    score: float
    text: str
    char_start: int
    char_end: int
    detail: str


class MitreSuggestion(BaseModel):
    technique_id: str
    technique_name: str
    tactics: list[str]
    description: str
    url: str
    confidence: float = Field(ge=0, le=1)
    status: Literal["confirmed", "suggested"]
    match_types: list[str]
    evidence: list[Evidence]
    justification: str
    parent_technique_id: Optional[str] = None
    mitre_source: dict


class ClassificationDetails(BaseModel):
    top_category: str
    margin: float
    normalized_entropy: float
    uncertain: bool
    uncertainty_reasons: list[str]
    members_disagree: bool
    member_predictions: dict
    member_std_of_top_class: float
    fusion_method: str


class AnalysisResult(BaseModel):
    """Output contract of ``analyze_report`` (P1 -> P4 / P2)."""
    schema_version: Literal["1.0"] = SCHEMA_VERSION
    report_id: str
    predicted_category: CategoryLiteral
    category_probabilities: dict[str, float]
    classification_confidence: float = Field(ge=0, le=1)
    classification: ClassificationDetails
    extracted_iocs: list[IOCOut]
    ioc_inconsistencies: list[dict]
    ioc_clusters: list[dict]
    mitre_suggestions: list[MitreSuggestion]
    explanations: dict
    model_metadata: dict
    analysis_metadata: dict

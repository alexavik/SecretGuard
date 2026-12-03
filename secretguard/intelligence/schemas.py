"""Validated Pydantic schemas for untrusted AI outputs."""

from __future__ import annotations

from typing import List
from pydantic import BaseModel, Field


class AIFindingAnalysis(BaseModel):
    """Structured AI explanation and remediation guidance for one sanitized finding."""

    explanation: str = Field(..., min_length=1, max_length=2500)
    security_implications: str = Field(..., min_length=1, max_length=2500)
    false_positive_likelihood: str = Field(
        default="medium", pattern="^(low|medium|high)$"
    )
    false_positive_reasoning: str = Field(..., min_length=1, max_length=2000)
    remediation_steps: List[str] = Field(default_factory=list)
    secure_coding_alternative: str = Field(default="", max_length=2500)
    sanitized_data_notice: str = (
        "Generated from strictly redacted metadata only; no raw credentials were transmitted."
    )
    verification_disclaimer: str = (
        "SecretGuard does not verify whether a credential is live or active."
    )


class AIScanSummary(BaseModel):
    """Structured AI repository scan summary and prioritization."""

    executive_summary: str = Field(..., min_length=1, max_length=3000)
    grouped_risks: List[str] = Field(default_factory=list)
    investigation_priority: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    sanitized_data_notice: str = (
        "Summary derived exclusively from masked finding metadata."
    )


class AIQuestionAnswer(BaseModel):
    """Structured AI answer to a user question over sanitized findings."""

    answer: str = Field(..., min_length=1, max_length=3000)
    referenced_finding_ids: List[str] = Field(default_factory=list)
    sanitized_data_notice: str = (
        "Answered from sanitized scan metadata without raw secret disclosure."
    )

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, field_validator
import ipaddress
import re


class CollectIntelligenceRequest(BaseModel):
    source_ids: list[str] = Field(
        default_factory=lambda: ["cisa_kev", "nvd", "thehackernews"],
        description="IDs of intelligence sources to query via TinyFish.",
    )
    topic_filter: Optional[str] = Field(
        default=None,
        max_length=120,
        description="Optional keyword focus (e.g., ransomware, VPN, Ivanti, Linux).",
    )


class CveInvestigateRequest(BaseModel):
    cve_id: str = Field(..., min_length=9, max_length=32)
    asset_exposure: Optional[Literal["internet_facing", "internal", "isolated", "unknown"]] = "unknown"

    @field_validator("cve_id")
    @classmethod
    def validate_cve(cls, v: str) -> str:
        cleaned = v.strip().upper()
        if not re.match(r"^CVE-\d{4}-\d{4,}$", cleaned):
            raise ValueError("Invalid CVE ID format. Expected CVE-YYYY-NNNN (e.g., CVE-2024-3400).")
        return cleaned


class DomainInvestigateRequest(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=2048)

    @field_validator("indicator")
    @classmethod
    def validate_domain_or_url(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Domain or URL cannot be empty.")
        if any(ch.isspace() for ch in cleaned):
            raise ValueError("Domain or URL must not contain whitespace.")
        # Allow domain name or http/https URL
        if cleaned.startswith(("http://", "https://")):
            if not re.match(r"^https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s]*)?$", cleaned):
                raise ValueError("Invalid URL format.")
            return cleaned
        domain = cleaned.lower().rstrip(".")
        if not re.match(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", domain):
            raise ValueError("Invalid domain format (e.g., example.com).")
        return domain


class IpInvestigateRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        cleaned = v.strip()
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError("Invalid IPv4 or IPv6 address.") from exc
        return cleaned


class TinyFishRunMeta(BaseModel):
    source: str
    url: str
    status: str
    run_id: Optional[str] = None
    num_of_steps: Optional[int] = None
    error: Optional[str] = None
    duration_ms: Optional[int] = None


class RiskReason(BaseModel):
    factor: str
    impact: str
    detail: str


class RiskAssessment(BaseModel):
    score: Optional[int] = None
    category: str
    incomplete: bool = False
    confidence_score: int = 0
    methodology: str
    reasons: list[RiskReason] = Field(default_factory=list)


class NormalizedFinding(BaseModel):
    id: Optional[int] = None
    title: str
    source_name: str
    source_url: str
    published_date: str = "Not available"
    cve_ids: list[str] = Field(default_factory=list)
    description: str = ""
    affected_technologies: list[str] = Field(default_factory=list)
    threat_category: str = "Uncategorized"
    severity: str = "Unknown"
    exploitation_status: str = "Not specified"
    mitre_techniques: list[str] = Field(default_factory=list)
    created_at: Optional[str] = None


class InvestigationResponse(BaseModel):
    id: str
    investigation_type: str
    target: str
    status: str
    risk_assessment: RiskAssessment
    classification: str
    summary: str
    findings: dict[str, Any]
    correlations: list[dict[str, Any]]
    recommendations: list[str]
    report: dict[str, Any]
    source_links: list[dict[str, str]]
    errors: list[str]
    tinyfish_runs: list[TinyFishRunMeta]
    created_at: str

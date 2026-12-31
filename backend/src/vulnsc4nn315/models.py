"""Pydantic v2 domain models for VulnSc4nn315 (aligned with ISO/IEC/IEEE 29148 & SARIF 2.1.0)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class TargetTier(str, Enum):
    TIER1_LOCAL = "TIER1_LOCAL"
    TIER2_PRIVATE_LAN = "TIER2_PRIVATE_LAN"
    TIER3_PUBLIC = "TIER3_PUBLIC"


class ScanProfile(str, Enum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"


class ScanStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    CANCELLED = "CANCELLED"
    HALTED_SAFELY = "HALTED_SAFELY"
    FAILED = "FAILED"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(str, Enum):
    CONFIRMED = "CONFIRMED"
    FIRM = "FIRM"
    TENTATIVE = "TENTATIVE"


class AuditDomain(str, Enum):
    TLS_CRYPTO = "TLS_CRYPTO"
    HTTP_SECURITY_HEADERS = "HTTP_SECURITY_HEADERS"
    COOKIE_SESSION = "COOKIE_SESSION"
    CORS_POLICY = "CORS_POLICY"
    DNS_EMAIL_SECURITY = "DNS_EMAIL_SECURITY"
    PASSIVE_HTML_SURFACE = "PASSIVE_HTML_SURFACE"
    TECH_CVE_ADVISORY = "TECH_CVE_ADVISORY"
    COMPLIANCE_METADATA = "COMPLIANCE_METADATA"
    SAFE_ACTIVE_HYGIENE = "SAFE_ACTIVE_HYGIENE"


class VerificationMethod(str, Enum):
    DNS_TXT = "DNS_TXT"
    WELL_KNOWN = "WELL_KNOWN"
    HTML_META = "HTML_META"
    LOCAL_LOOPBACK = "LOCAL_LOOPBACK"
    INTERNAL_LAN_ATTESTATION = "INTERNAL_LAN_ATTESTATION"
    SIGNED_OFFLINE_AUTH = "SIGNED_OFFLINE_AUTH"
    BUG_BOUNTY_VDP_PASSIVE = "BUG_BOUNTY_VDP_PASSIVE"


class ScanMode(str, Enum):
    OWNED_VERIFIED = "owned_verified"
    BUG_BOUNTY_VDP = "bug_bounty_vdp"


class CVSSInfo(BaseModel):
    version: str = "3.1"
    score: float = Field(ge=0.0, le=10.0)
    vector: str
    v4_vector: str | None = None


class StandardsMapping(BaseModel):
    owasp_top_10: list[str] = Field(default_factory=list)
    owasp_asvs: list[str] = Field(default_factory=list)
    owasp_wstg: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    iso_27001_2022: list[str] = Field(default_factory=list)
    nist_csf_2_0: list[str] = Field(default_factory=list)


class FindingEvidence(BaseModel):
    url: str
    http_status: int | None = None
    observed: str
    details: dict[str, Any] = Field(default_factory=dict)


class RawFinding(BaseModel):
    rule_id: str
    domain: AuditDomain
    title: str
    status: str = "FAIL"  # FAIL | PASS | WARN
    severity: Severity
    confidence: Confidence = Confidence.CONFIRMED
    cvss: CVSSInfo
    standards: StandardsMapping
    description: str
    business_impact: str
    evidence: FindingEvidence
    remediation_id: str
    affected_url: str


class EnrichedFinding(RawFinding):
    finding_id: str
    remediation: dict[str, Any] = Field(default_factory=dict)


class VerificationChallenge(BaseModel):
    verification_id: str
    target_id: str
    canonical_origin: str
    host: str
    tier: TargetTier
    token: str
    status: str
    instructions: dict[str, str]
    expires_at: str | None = None


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    profile: ScanProfile = ScanProfile.STANDARD
    scan_mode: ScanMode = ScanMode.OWNED_VERIFIED
    roe_accepted: bool = False
    operator_label: str = Field(default="local-operator", max_length=120)
    lan_attestation: bool = False
    # Bug Bounty / VDP Passive-Only fields
    vdp_program_url: str | None = Field(default=None, max_length=1024)
    vdp_in_scope_attested: bool = False


class VerifyInitRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)


class VerifyCheckRequest(BaseModel):
    verification_id: str
    method: VerificationMethod = VerificationMethod.WELL_KNOWN


class ScanSummary(BaseModel):
    scan_id: str
    target_id: str
    canonical_origin: str
    host: str
    tier: TargetTier
    profile: ScanProfile
    status: ScanStatus
    posture_score: int | None = None
    posture_grade: str | None = None
    requests_sent: int = 0
    pages_inspected: int = 0
    started_at: str
    finished_at: str | None = None
    halt_reason: str | None = None
    severity_counts: dict[str, int] = Field(default_factory=dict)
    passed_count: int = 0

"""ThreatLens — Pydantic v2 API Schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


class WhoisInfo(BaseModel):
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiry_date: Optional[str] = None
    age_days: Optional[int] = None
    registrant_country: Optional[str] = None
    registration_status: List[str] = Field(default_factory=list)
    name_servers: List[str] = Field(default_factory=list)
    source: Optional[str] = None
    status: str = "unavailable"
    error: Optional[str] = None


class DnsInfo(BaseModel):
    a_records: List[str] = Field(default_factory=list)
    aaaa_records: List[str] = Field(default_factory=list)
    mx_records: List[str] = Field(default_factory=list)
    ns_records: List[str] = Field(default_factory=list)
    txt_records: List[str] = Field(default_factory=list)
    has_spf: bool = False
    has_dmarc: bool = False
    dmarc_record: Optional[str] = None
    status: str = "unavailable"
    error: Optional[str] = None
    record_statuses: Dict[str, str] = Field(default_factory=dict)
    errors: Dict[str, str] = Field(default_factory=dict)


class CtiResult(BaseModel):
    virustotal: Dict[str, Any] = Field(default_factory=dict)
    urlhaus: Dict[str, Any] = Field(default_factory=dict)


class IndicatorItem(BaseModel):
    category: str
    signal: str
    value: str
    severity: str


class AnalysisResult(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    url: str
    submitted_url: str
    normalized_url: str
    decoded_url: str
    scheme_added: bool = False
    is_idn: bool = False
    is_private_or_reserved: bool = False
    label: str = "unknown"
    mode: str = "model_unavailable"
    prediction_available: bool = False
    prediction_status: str = ""
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    risk_score: float = Field(ge=0.0, le=1.0)
    is_obfuscated: bool = False
    obfuscation_techniques: List[str] = Field(default_factory=list)
    features: Dict[str, Any] = Field(default_factory=dict)
    lexical_features: Dict[str, Any] = Field(default_factory=dict)
    indicators: List[IndicatorItem] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list)
    cti: CtiResult = Field(default_factory=CtiResult)
    whois_info: WhoisInfo = Field(default_factory=WhoisInfo)
    dns_info: DnsInfo = Field(default_factory=DnsInfo)
    typosquat_matches: List[str] = Field(default_factory=list)
    domain_intelligence: Dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AnalyzeRequest(BaseModel):
    url: str


class StatsResponse(BaseModel):
    total: int
    phishing_count: int
    benign_count: int
    defacement_count: int
    malware_count: int
    unknown_count: int = 0
    risk_distribution: Dict[str, int]

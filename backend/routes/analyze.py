"""ThreatLens — URL Analysis Route."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request

from backend.schemas import AnalysisResult, AnalyzeRequest, CtiResult, DnsInfo, WhoisInfo
from backend.services.cti import get_cti
from backend.services.domain_intel import analyze_domain_risk, validate_domain_input
from backend.services.obfuscation import decode_url
from backend.services.risk import build_indicators_and_reasons, compute_risk_score
from backend.services.store import add_result
from backend.services.typosquat import detect_typosquatting
from backend.services.whois_dns import get_dns, get_whois
from backend.utils.url_utils import domain_part_only, extract_domain, registrable_domain, validate_and_normalize_url

try:
    from ml.features import extract_features, extract_lexical_analysis
    from ml.predict import predict_with_model
except ImportError:
    extract_features = None  # type: ignore[assignment]
    extract_lexical_analysis = None  # type: ignore[assignment]
    predict_with_model = None  # type: ignore[assignment]

router = APIRouter()


@router.post("/analyze", response_model=AnalysisResult)
async def analyze(req: AnalyzeRequest, request: Request):
    try:
        validated = validate_and_normalize_url(req.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    normalized_url = validated["normalized_url"]
    is_private = validated["is_private_or_reserved"]

    obf = decode_url(normalized_url)
    decoded_url = obf["decoded"]
    domain = extract_domain(decoded_url)
    domain_part = domain_part_only(domain)

    apex_domain = registrable_domain(decoded_url)

    # SSRF guard: never trigger outbound DNS/WHOIS/CTI lookups for private/reserved hosts
    if is_private:
        cti_raw = {
            "virustotal": {"status": "skipped_private_host"},
            "urlhaus": {"status": "skipped_private_host"},
        }
        whois_raw = {
            "status": "skipped_private_host",
            "error": "WHOIS/RDAP lookup blocked for private or reserved host.",
            "registration_status": [],
            "name_servers": [],
        }
        dns_raw = {
            "status": "skipped_private_host",
            "error": "DNS lookup blocked for private or reserved host.",
            "a_records": [],
            "aaaa_records": [],
            "mx_records": [],
            "ns_records": [],
            "txt_records": [],
            "has_spf": False,
            "has_dmarc": False,
            "record_statuses": {},
            "errors": {},
        }
    else:
        cti_raw, whois_raw, dns_raw = await asyncio.gather(
            get_cti(decoded_url),
            asyncio.to_thread(get_whois, apex_domain),
            asyncio.to_thread(get_dns, domain),
        )

    age_days = whois_raw.get("age_days")
    typosquat_matches = [] if validated["is_ip"] else detect_typosquatting(domain_part)

    features: dict = extract_features(decoded_url) if extract_features is not None else {}
    lexical_features: dict = (
        extract_lexical_analysis(decoded_url) if extract_lexical_analysis is not None else {}
    )

    label = "unknown"
    confidence: float | None = None
    prediction_available = False
    prediction_status = "No trained ML model artifact is loaded."
    mode = "model_unavailable"

    if getattr(request.app.state, "ml_ready", False) and predict_with_model is not None:
        pred = predict_with_model(
            request.app.state.model,
            request.app.state.label_encoder,
            decoded_url,
            age_days=age_days,
        )
        prediction_available = bool(pred["prediction_available"])
        prediction_status = pred["prediction_status"]
        label = pred["label"]
        confidence = pred["confidence"]
        mode = "ml" if prediction_available else "model_incompatible"

    risk_score = compute_risk_score(
        label=label,
        confidence=confidence,
        cti=cti_raw,
        age_days=age_days,
        typosquat_matches=typosquat_matches,
        prediction_available=prediction_available,
    )

    indicators, reasons = build_indicators_and_reasons(
        lexical=lexical_features,
        obf=obf,
        typosquat_matches=typosquat_matches,
        cti=cti_raw,
        age_days=age_days,
        is_private=is_private,
        is_idn=validated["is_idn"],
    )

    domain_meta = validate_domain_input(decoded_url)
    domain_intel_summary = analyze_domain_risk(
        domain_meta,
        dns_raw,
        whois_raw,
        ml_layer={
            "prediction_available": prediction_available,
            "label": label,
            "confidence": confidence,
            "status": prediction_status,
        },
    )

    result = AnalysisResult(
        url=validated["submitted_url"],
        submitted_url=validated["submitted_url"],
        normalized_url=normalized_url,
        decoded_url=decoded_url,
        scheme_added=validated["scheme_added"],
        is_idn=validated["is_idn"],
        is_private_or_reserved=is_private,
        label=label,
        mode=mode,
        prediction_available=prediction_available,
        prediction_status=prediction_status,
        confidence=confidence,
        risk_score=float(risk_score),
        is_obfuscated=obf["was_obfuscated"],
        obfuscation_techniques=obf["techniques"],
        features=features,
        lexical_features=lexical_features,
        indicators=indicators,
        reasons=reasons,
        cti=CtiResult(
            virustotal=cti_raw.get("virustotal", {}),
            urlhaus=cti_raw.get("urlhaus", {}),
        ),
        whois_info=WhoisInfo(
            registrar=whois_raw.get("registrar"),
            creation_date=whois_raw.get("creation_date"),
            expiry_date=whois_raw.get("expiry_date"),
            age_days=age_days,
            registrant_country=whois_raw.get("registrant_country"),
            registration_status=whois_raw.get("registration_status") or [],
            name_servers=whois_raw.get("name_servers") or [],
            source=whois_raw.get("source"),
            status=whois_raw.get("status", "unavailable"),
            error=whois_raw.get("error"),
        ),
        dns_info=DnsInfo(
            a_records=dns_raw.get("a_records", []),
            aaaa_records=dns_raw.get("aaaa_records", []),
            mx_records=dns_raw.get("mx_records", []),
            ns_records=dns_raw.get("ns_records", []),
            txt_records=dns_raw.get("txt_records", []),
            has_spf=dns_raw.get("has_spf", False),
            has_dmarc=dns_raw.get("has_dmarc", False),
            dmarc_record=dns_raw.get("dmarc_record"),
            status=dns_raw.get("status", "unavailable"),
            error=dns_raw.get("error"),
            record_statuses=dns_raw.get("record_statuses") or {},
            errors=dns_raw.get("errors") or {},
        ),
        typosquat_matches=typosquat_matches,
        domain_intelligence=domain_intel_summary,
        timestamp=datetime.now(timezone.utc),
    )

    add_result(result)
    return result

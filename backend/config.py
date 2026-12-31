"""ThreatLens — Environment configuration."""

from __future__ import annotations

import os

try:
    from dotenv import load_dotenv  # type: ignore[import-not-found]
    load_dotenv()
except ImportError:
    pass

VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
URLHAUS_AUTH_KEY: str = os.getenv("URLHAUS_AUTH_KEY", "")
MODEL_PATH: str = os.getenv("MODEL_PATH", "ml/artifacts/model.pkl")
LABEL_ENCODER_PATH: str = os.getenv("LABEL_ENCODER_PATH", "ml/artifacts/label_encoder.pkl")
CORS_ORIGINS: list[str] = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://localhost:5173").split(",")
    if origin.strip()
]
HISTORY_MAXLEN: int = 500
VT_TIMEOUT: float = 3.0
UH_TIMEOUT: float = 3.0
WHOIS_TIMEOUT: float = 5.0
DNS_TIMEOUT: float = 5.0
DATASET_UPLOAD_DIR: str = os.getenv("DATASET_UPLOAD_DIR", "data/uploads")
DATASET_MAX_FILE_SIZE_MB: int = int(os.getenv("DATASET_MAX_FILE_SIZE_MB", "50"))
CHARTS_OUTPUT_DIR: str = os.getenv("CHARTS_OUTPUT_DIR", "data/charts")
ANALYTICS_SAMPLE_LIMIT: int = int(os.getenv("ANALYTICS_SAMPLE_LIMIT", "10000"))

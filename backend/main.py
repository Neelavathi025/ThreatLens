"""ThreatLens — FastAPI Application Entry Point."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.config import CORS_ORIGINS, LABEL_ENCODER_PATH, MODEL_PATH
from backend.routes import analyze, analytics, datasets, domain, health, history

try:
    import joblib  # type: ignore[import-not-found]
except ImportError:
    joblib = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.model = None
    app.state.label_encoder = None
    app.state.ml_ready = False
    app.state.last_evaluation = None

    if joblib and os.path.exists(MODEL_PATH) and os.path.exists(LABEL_ENCODER_PATH):
        try:
            model = joblib.load(MODEL_PATH)
            le = joblib.load(LABEL_ENCODER_PATH)
            from ml.predict import is_model_compatible

            ok, reason = is_model_compatible(model)
            if ok:
                app.state.model = model
                app.state.label_encoder = le
                app.state.ml_ready = True
            else:
                print(f"[startup] Incompatible ML artifact: {reason}")
        except Exception as exc:
            print(f"[startup] Failed to load ML artifacts: {exc}")
    else:
        print("[startup] ML artifacts not found; /analyze will report prediction_available=false.")
    yield


app = FastAPI(
    title="ThreatLens API",
    description="Real-Time Phishing & Malicious URL Intelligence System.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

app.include_router(health.router)
app.include_router(analyze.router)
app.include_router(history.router)
app.include_router(datasets.router)
app.include_router(domain.router)
app.include_router(analytics.router)

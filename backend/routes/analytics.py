"""ThreatLens — FastAPI Statistical Feature Profiling & Visual Analytics Routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel

from backend.services.analytics import (
    NUMERIC_FEATURES,
    evaluate_model_on_dataset,
    get_runtime_capabilities,
    get_unavailable_evaluation_report,
    profile_dataset,
    profile_scan_history,
)
from backend.services.charts import ALLOWED_CHART_TYPES, get_chart_catalog, render_chart_png
from backend.services.dataset import list_datasets
from backend.services.store import get_history

router = APIRouter(prefix="/analytics", tags=["analytics"])

_ALLOWED_FEATURE_KEYS = frozenset(m["key"] for m in NUMERIC_FEATURES)


class EvaluateRequest(BaseModel):
    dataset_id: str


def _resolve_profile(dataset_id: str | None):
    if dataset_id:
        return profile_dataset(dataset_id)
    return profile_scan_history(get_history())


@router.get("/overview")
async def analytics_overview(request: Request):
    """Report analytics runtime capabilities, available datasets, and chart catalog."""
    model = getattr(request.app.state, "model", None)
    eval_report = getattr(request.app.state, "last_evaluation", None)
    has_eval = bool(eval_report and eval_report.get("available"))
    has_importance = bool(model is not None and (hasattr(model, "feature_importances_") or hasattr(model, "coef_")))
    return {
        "capabilities": get_runtime_capabilities(),
        "ml_ready": bool(getattr(request.app.state, "ml_ready", False)),
        "scan_history_count": len(get_history()),
        "datasets": [
            {
                "dataset_id": d["dataset_id"],
                "file_name": d["file_name"],
                "format": d["format"],
                "status": d["status"],
                "total_records": d["total_records"],
                "valid_urls": d["valid_urls"],
                "label_column": d["label_column"],
            }
            for d in list_datasets()
            if d["status"] == "completed"
        ],
        "chart_catalog": get_chart_catalog(evaluation_available=has_eval, has_importance=has_importance),
    }


@router.get("/profile")
async def analytics_profile(dataset_id: str | None = Query(default=None)):
    """Return full statistical feature profiling for a dataset or live scan history."""
    try:
        return _resolve_profile(dataset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Dataset not found.") from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/distributions")
async def analytics_distributions(dataset_id: str | None = Query(default=None)):
    """Return histograms, box plots, class comparisons, protocol & keyword distributions."""
    try:
        prof = _resolve_profile(dataset_id)
        return {
            "source": prof["source"],
            "source_name": prof["source_name"],
            "sample_size": prof["sample_size"],
            "has_labels": prof["has_labels"],
            "active_classes": prof["active_classes"],
            "distributions": prof["distributions"],
            "class_comparisons": prof["class_comparisons"],
            "protocol_distribution": prof["protocol_distribution"],
            "suspicious_keyword_frequency": prof["suspicious_keyword_frequency"],
            "threat_distribution": prof["threat_distribution"],
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Dataset not found.") from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/correlations")
async def analytics_correlations(dataset_id: str | None = Query(default=None)):
    """Return Pearson correlation matrix and strongest correlated feature pairs."""
    try:
        prof = _resolve_profile(dataset_id)
        return {
            "source": prof["source"],
            "source_name": prof["source_name"],
            "sample_size": prof["sample_size"],
            **prof["correlations"],
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Dataset not found.") from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/evaluation")
async def analytics_evaluation(request: Request):
    """Return real model evaluation report or honest unavailable status."""
    cached = getattr(request.app.state, "last_evaluation", None)
    if cached:
        return cached
    model = getattr(request.app.state, "model", None)
    return get_unavailable_evaluation_report(model=model)


@router.post("/evaluate")
async def run_model_evaluation(req: EvaluateRequest, request: Request):
    """Evaluate loaded ML artifacts against a real labeled dataset."""
    model = getattr(request.app.state, "model", None)
    le = getattr(request.app.state, "label_encoder", None)
    try:
        report = evaluate_model_on_dataset(model, le, req.dataset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Dataset not found.") from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if report.get("available"):
        request.app.state.last_evaluation = report
    return report


@router.get("/charts")
async def list_charts(request: Request):
    """List supported Matplotlib chart endpoints and availability status."""
    model = getattr(request.app.state, "model", None)
    eval_report = getattr(request.app.state, "last_evaluation", None)
    has_eval = bool(eval_report and eval_report.get("available"))
    has_importance = bool(model is not None and (hasattr(model, "feature_importances_") or hasattr(model, "coef_")))
    return get_chart_catalog(evaluation_available=has_eval, has_importance=has_importance)


@router.get("/charts/{chart_type}")
async def get_chart_image(
    chart_type: str,
    request: Request,
    dataset_id: str | None = Query(default=None),
    feature: str = Query(default="url_length"),
):
    """Render and return a real Matplotlib PNG chart."""
    if chart_type not in ALLOWED_CHART_TYPES:
        raise HTTPException(status_code=400, detail=f"Unsupported chart type '{chart_type}'.")
    if feature not in _ALLOWED_FEATURE_KEYS:
        raise HTTPException(status_code=400, detail=f"Unsupported feature '{feature}'.")

    try:
        profile = None
        if chart_type not in {"roc_curve", "confusion_matrix", "pr_curve", "feature_importance"}:
            profile = _resolve_profile(dataset_id)
        eval_report = getattr(request.app.state, "last_evaluation", None)
        if eval_report is None:
            eval_report = get_unavailable_evaluation_report(model=getattr(request.app.state, "model", None))
        png_bytes = render_chart_png(chart_type, profile=profile, evaluation=eval_report, feature=feature)
        return Response(content=png_bytes, media_type="image/png")
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Dataset not found.") from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

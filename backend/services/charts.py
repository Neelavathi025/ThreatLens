"""ThreatLens — Backend Matplotlib Chart Generator (SOC Dark Navy Theme).

Uses Matplotlib's non-interactive Agg backend to render real statistical and
model evaluation charts as PNG files confined to CHARTS_OUTPUT_DIR.
Never fabricates model metrics, ROC curves, confusion matrices, or feature importance.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from backend.config import CHARTS_OUTPUT_DIR

try:
    import matplotlib  # type: ignore[import-not-found]
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt  # type: ignore[import-not-found]
    import numpy as np  # type: ignore[import-not-found]
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    matplotlib = None
    plt = None
    np = None
    MATPLOTLIB_AVAILABLE = False

BG_PAGE = "#090e18"
BG_PANEL = "#0e1624"
BORDER = "#1c2a3f"
TEXT_PRIMARY = "#e2e8f0"
TEXT_MUTED = "#94a3b8"
ACCENT_CYAN = "#22d3ee"
ACCENT_TEAL = "#2dd4bf"
COLOR_SAFE = "#10b981"
COLOR_SUSPICIOUS = "#f59e0b"
COLOR_MALICIOUS = "#f43f5e"
COLOR_UNCLASSIFIED = "#64748b"

CHART_CATALOG: list[dict[str, str]] = [
    {"type": "feature_histogram", "title": "Feature Distribution Histogram", "category": "distribution"},
    {"type": "feature_boxplot", "title": "Feature Distribution Box Plot", "category": "distribution"},
    {"type": "feature_comparison", "title": "Class Feature Comparison", "category": "distribution"},
    {"type": "correlation_heatmap", "title": "Pearson Correlation Heatmap", "category": "correlation"},
    {"type": "protocol_distribution", "title": "HTTPS vs HTTP Distribution", "category": "distribution"},
    {"type": "keyword_frequency", "title": "Suspicious Keyword Frequency", "category": "distribution"},
    {"type": "threat_distribution", "title": "Threat Class Distribution", "category": "threat"},
    {"type": "roc_curve", "title": "ROC Curve", "category": "evaluation"},
    {"type": "confusion_matrix", "title": "Confusion Matrix", "category": "evaluation"},
    {"type": "pr_curve", "title": "Precision-Recall Curve", "category": "evaluation"},
    {"type": "feature_importance", "title": "Feature Importance", "category": "evaluation"},
]

ALLOWED_CHART_TYPES = frozenset(item["type"] for item in CHART_CATALOG)


def _charts_base_dir() -> Path:
    base = Path(CHARTS_OUTPUT_DIR).resolve()
    base.mkdir(parents=True, exist_ok=True)
    return base


def _resolve_chart_path(filename: str) -> Path:
    base = _charts_base_dir()
    resolved = (base / os.path.basename(filename)).resolve()
    if not str(resolved).startswith(str(base) + os.sep):
        raise ValueError("Resolved chart path escapes configured output directory.")
    return resolved


def get_chart_catalog(evaluation_available: bool = False, has_importance: bool = False) -> dict[str, Any]:
    """Return available chart types with honest runtime & artifact availability."""
    items = []
    for meta in CHART_CATALOG:
        ctype = meta["type"]
        available = MATPLOTLIB_AVAILABLE
        reason = None if MATPLOTLIB_AVAILABLE else "Matplotlib is not installed in the active backend runtime."
        if available and ctype in {"roc_curve", "confusion_matrix", "pr_curve"} and not evaluation_available:
            available = False
            reason = "Requires a real model evaluation run against a labeled dataset."
        elif available and ctype == "feature_importance" and not has_importance:
            available = False
            reason = "Requires a loaded Scikit-learn model with feature_importances_ or coef_."
        items.append({
            **meta,
            "available": available,
            "reason": reason,
            "endpoint": f"/api/analytics/charts/{ctype}",
        })
    return {"matplotlib_available": MATPLOTLIB_AVAILABLE, "charts": items}


def _apply_soc_style(fig, ax, title: str, xlabel: str = "", ylabel: str = "") -> None:
    fig.patch.set_facecolor(BG_PAGE)
    ax.set_facecolor(BG_PANEL)
    ax.set_title(title, color=TEXT_PRIMARY, fontsize=11, fontweight="bold", pad=12, loc="left")
    if xlabel:
        ax.set_xlabel(xlabel, color=TEXT_MUTED, fontsize=9, labelpad=8)
    if ylabel:
        ax.set_ylabel(ylabel, color=TEXT_MUTED, fontsize=9, labelpad=8)
    ax.tick_params(colors=TEXT_MUTED, labelsize=8)
    for spine in ax.spines.values():
        spine.set_color(BORDER)
    ax.grid(color=BORDER, linestyle="--", linewidth=0.6, alpha=0.8)


def _save_fig(fig, output_name: str) -> bytes:
    path = _resolve_chart_path(output_name)
    fig.tight_layout(pad=1.5)
    fig.savefig(path, format="png", dpi=130, facecolor=BG_PAGE)
    plt.close(fig)
    return path.read_bytes()


def render_chart_png(
    chart_type: str,
    profile: dict[str, Any] | None = None,
    evaluation: dict[str, Any] | None = None,
    feature: str = "url_length",
) -> bytes:
    """Render a real Matplotlib PNG chart for the requested type."""
    if chart_type not in ALLOWED_CHART_TYPES:
        raise ValueError(f"Unsupported chart type '{chart_type}'.")
    if not MATPLOTLIB_AVAILABLE:
        raise RuntimeError("Matplotlib is not installed in this Python environment.")

    fig, ax = plt.subplots(figsize=(7.2, 4.0))

    if chart_type == "feature_histogram":
        dist = (profile or {}).get("distributions", {}).get(feature)
        if not dist or not dist.get("histogram"):
            plt.close(fig)
            raise ValueError(f"No histogram data available for feature '{feature}'.")
        bins = dist["histogram"]
        labels = [b["label"] for b in bins]
        counts = [b["count"] for b in bins]
        ax.bar(range(len(counts)), counts, color=ACCENT_CYAN, edgecolor=BG_PAGE, width=0.82)
        ax.set_xticks(range(len(labels)))
        ax.set_xticklabels(labels, rotation=32, ha="right")
        _apply_soc_style(fig, ax, f"{dist['label']} Distribution", dist["label"], "URL count")
        return _save_fig(fig, f"hist_{feature}.png")

    if chart_type == "feature_boxplot":
        dist = (profile or {}).get("distributions", {}).get(feature)
        if not dist or dist["boxplot"]["count"] == 0:
            plt.close(fig)
            raise ValueError(f"No box plot data available for feature '{feature}'.")
        by_class = dist.get("by_class") or {}
        entries = list(by_class.items()) if by_class else [("all", dist["boxplot"])]
        bxp_stats = [
            {
                "label": name.capitalize(),
                "whislo": b["whisker_low"],
                "q1": b["q1"],
                "med": b["median"],
                "q3": b["q3"],
                "whishi": b["whisker_high"],
                "fliers": b.get("outlier_values", []),
            }
            for name, b in entries
        ]
        bp = ax.bxp(bxp_stats, patch_artist=True, showfliers=True)
        palette = {"Safe": COLOR_SAFE, "Suspicious": COLOR_SUSPICIOUS, "Malicious": COLOR_MALICIOUS, "All": ACCENT_TEAL}
        for patch, stat in zip(bp["boxes"], bxp_stats):
            patch.set_facecolor(palette.get(stat["label"], ACCENT_TEAL))
            patch.set_alpha(0.55)
            patch.set_edgecolor(TEXT_PRIMARY)
        for med in bp["medians"]:
            med.set_color(TEXT_PRIMARY)
            med.set_linewidth(1.8)
        for elem in ("whiskers", "caps"):
            for line in bp[elem]:
                line.set_color(TEXT_MUTED)
        _apply_soc_style(fig, ax, f"{dist['label']} Box Plot", "Class", dist["label"])
        return _save_fig(fig, f"box_{feature}.png")

    if chart_type == "feature_comparison":
        comps = (profile or {}).get("class_comparisons") or {}
        if not comps:
            plt.close(fig)
            raise ValueError("Class comparison requires a dataset with labeled classes.")
        feat_keys = list(comps.keys())
        classes = (profile or {}).get("active_classes") or []
        x = np.arange(len(feat_keys))
        width = 0.72 / max(1, len(classes))
        palette = {"safe": COLOR_SAFE, "suspicious": COLOR_SUSPICIOUS, "malicious": COLOR_MALICIOUS}
        for idx, cls in enumerate(classes):
            vals = [comps[k].get(cls, {}).get("mean") or 0.0 for k in feat_keys]
            ax.bar(x + (idx - (len(classes) - 1) / 2) * width, vals, width, label=cls.capitalize(), color=palette.get(cls, ACCENT_CYAN))
        ax.set_xticks(x)
        ax.set_xticklabels([k.replace("_", "\n") for k in feat_keys], fontsize=7)
        ax.legend(facecolor=BG_PAGE, edgecolor=BORDER, labelcolor=TEXT_PRIMARY, fontsize=8)
        _apply_soc_style(fig, ax, "Mean Feature Comparison by Class", "Feature", "Mean value")
        return _save_fig(fig, "feature_comparison.png")

    if chart_type == "correlation_heatmap":
        corr = (profile or {}).get("correlations") or {}
        matrix = corr.get("matrix") or []
        feats = corr.get("features") or []
        if not matrix or not feats:
            plt.close(fig)
            raise ValueError("Insufficient numeric records to compute correlation matrix.")
        arr = np.array([[0.0 if v is None else float(v) for v in row] for row in matrix])
        im = ax.imshow(arr, cmap="coolwarm", vmin=-1.0, vmax=1.0, aspect="auto")
        labels = [f["key"].replace("_", " ") for f in feats]
        ax.set_xticks(range(len(labels)))
        ax.set_yticks(range(len(labels)))
        ax.set_xticklabels(labels, rotation=40, ha="right", fontsize=7)
        ax.set_yticklabels(labels, fontsize=7)
        for i in range(len(labels)):
            for j in range(len(labels)):
                raw = matrix[i][j]
                txt = "—" if raw is None else f"{raw:.2f}"
                ax.text(j, i, txt, ha="center", va="center", color=TEXT_PRIMARY, fontsize=6.5)
        cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
        cbar.ax.tick_params(colors=TEXT_MUTED, labelsize=7)
        _apply_soc_style(fig, ax, "Pearson Correlation Matrix")
        ax.grid(False)
        return _save_fig(fig, "correlation_heatmap.png")

    if chart_type == "protocol_distribution":
        proto = (profile or {}).get("protocol_distribution") or []
        if not proto or sum(p["count"] for p in proto) == 0:
            plt.close(fig)
            raise ValueError("No protocol distribution data available.")
        labels = [p["protocol"] for p in proto]
        counts = [p["count"] for p in proto]
        colors = [COLOR_SAFE if p["protocol"] == "HTTPS" else COLOR_SUSPICIOUS for p in proto]
        ax.bar(labels, counts, color=colors, width=0.5)
        _apply_soc_style(fig, ax, "HTTPS vs HTTP Distribution", "Protocol", "URL count")
        return _save_fig(fig, "protocol_distribution.png")

    if chart_type == "keyword_frequency":
        kws = (profile or {}).get("suspicious_keyword_frequency") or []
        if not kws:
            plt.close(fig)
            raise ValueError("No suspicious keyword hits found in profiled URLs.")
        top = kws[:12][::-1]
        ax.barh([k["keyword"] for k in top], [k["count"] for k in top], color=ACCENT_TEAL)
        _apply_soc_style(fig, ax, "Suspicious Keyword Frequency", "Occurrences", "Keyword")
        return _save_fig(fig, "keyword_frequency.png")

    if chart_type == "threat_distribution":
        td = (profile or {}).get("threat_distribution") or []
        if not td or sum(d["count"] for d in td) == 0:
            plt.close(fig)
            raise ValueError("No threat distribution records available.")
        palette = {
            "safe": COLOR_SAFE,
            "suspicious": COLOR_SUSPICIOUS,
            "malicious": COLOR_MALICIOUS,
            "unclassified": COLOR_UNCLASSIFIED,
        }
        labels = [d["category"].capitalize() for d in td]
        counts = [d["count"] for d in td]
        colors = [palette.get(d["category"], COLOR_UNCLASSIFIED) for d in td]
        ax.bar(labels, counts, color=colors, width=0.55)
        _apply_soc_style(fig, ax, "Threat Class Distribution", "Class", "URL count")
        return _save_fig(fig, "threat_distribution.png")

    if chart_type == "roc_curve":
        roc = (evaluation or {}).get("roc_curve")
        if not roc:
            plt.close(fig)
            raise ValueError("ROC curve unavailable — requires real hold-out model evaluation.")
        ax.plot(roc["fpr"], roc["tpr"], color=ACCENT_CYAN, linewidth=2.0, label=f"AUC = {roc['auc']:.4f}")
        ax.plot([0, 1], [0, 1], color=TEXT_MUTED, linestyle="--", linewidth=1.0, label="Chance")
        ax.legend(facecolor=BG_PAGE, edgecolor=BORDER, labelcolor=TEXT_PRIMARY, fontsize=8, loc="lower right")
        _apply_soc_style(fig, ax, "ROC Curve", "False Positive Rate", "True Positive Rate")
        return _save_fig(fig, "roc_curve.png")

    if chart_type == "confusion_matrix":
        cm = (evaluation or {}).get("confusion_matrix")
        if not cm:
            plt.close(fig)
            raise ValueError("Confusion matrix unavailable — requires real model evaluation.")
        mat = np.array(cm["matrix"], dtype=np.int64)
        ax.imshow(mat, cmap="Blues", aspect="equal")
        labels = cm.get("labels", ["safe", "malicious"])
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels([l.capitalize() for l in labels])
        ax.set_yticklabels([l.capitalize() for l in labels])
        for i in range(2):
            for j in range(2):
                ax.text(j, i, str(int(mat[i, j])), ha="center", va="center", color=TEXT_PRIMARY, fontsize=12, fontweight="bold")
        _apply_soc_style(fig, ax, "Confusion Matrix", "Predicted", "Actual")
        ax.grid(False)
        return _save_fig(fig, "confusion_matrix.png")

    if chart_type == "pr_curve":
        pr = (evaluation or {}).get("pr_curve")
        if not pr:
            plt.close(fig)
            raise ValueError("Precision-Recall curve unavailable — requires real model evaluation.")
        ax.plot(pr["recall"], pr["precision"], color=ACCENT_TEAL, linewidth=2.0, label=f"AP = {pr['average_precision']:.4f}")
        ax.legend(facecolor=BG_PAGE, edgecolor=BORDER, labelcolor=TEXT_PRIMARY, fontsize=8, loc="lower left")
        _apply_soc_style(fig, ax, "Precision-Recall Curve", "Recall", "Precision")
        return _save_fig(fig, "pr_curve.png")

    if chart_type == "feature_importance":
        fi = (evaluation or {}).get("feature_importance")
        if not fi or not fi.get("features"):
            plt.close(fig)
            raise ValueError("Feature importance unavailable — requires a loaded ML model.")
        top = fi["features"][:15][::-1]
        ax.barh([f["feature"] for f in top], [f["importance"] for f in top], color=ACCENT_CYAN)
        _apply_soc_style(fig, ax, f"Feature Importance ({fi['method']})", "Normalized weight", "Feature")
        return _save_fig(fig, "feature_importance.png")

    plt.close(fig)
    raise ValueError(f"Unsupported chart type '{chart_type}'.")

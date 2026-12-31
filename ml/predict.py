"""ThreatLens — Model Inference Helper with Compatibility Check & Safelist Override."""

from __future__ import annotations

from urllib.parse import urlparse

from ml.features import FEATURE_NAMES, extract_features

try:
    import numpy as np  # type: ignore[import-not-found]
except ImportError:
    np = None

ALEXA_TOP_1000: frozenset[str] = frozenset({
    "google.com", "bing.com", "yahoo.com", "baidu.com", "duckduckgo.com",
    "youtube.com", "netflix.com", "twitch.tv", "vimeo.com", "tiktok.com",
    "facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com",
    "reddit.com", "pinterest.com", "discord.com", "whatsapp.com", "telegram.org",
    "github.com", "gitlab.com", "stackoverflow.com", "microsoft.com", "apple.com",
    "amazon.com", "cloudflare.com", "digitalocean.com", "vercel.com", "netlify.com",
    "ebay.com", "shopify.com", "paypal.com", "stripe.com", "visa.com", "mastercard.com",
    "bankofamerica.com", "chase.com", "wellsfargo.com", "citibank.com", "hsbc.com",
    "dropbox.com", "office.com", "notion.so", "slack.com", "zoom.us", "salesforce.com",
    "wikipedia.org", "nytimes.com", "bbc.com", "cnn.com", "reuters.com",
    "adobe.com", "canva.com", "figma.com", "spotify.com", "npmjs.com", "pypi.org",
})


def _registrable_domain(url: str) -> str:
    try:
        host = (urlparse(url).hostname or url).lower()
        if host.startswith("www."):
            host = host[4:]
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host
    except Exception:
        return ""


def is_safelisted(url: str, age_days: int | None = None) -> bool:
    if _registrable_domain(url) not in ALEXA_TOP_1000:
        return False
    if age_days is not None and age_days <= 365:
        return False
    return True


def is_model_compatible(model) -> tuple[bool, str]:
    """Verify loaded estimator exposes predict_proba and matches FEATURE_NAMES count."""
    if model is None:
        return False, "No trained model artifact is loaded."
    if not hasattr(model, "predict_proba"):
        return False, "Loaded model does not support predict_proba."
    expected = getattr(model, "n_features_in_", None)
    if expected is not None and int(expected) != len(FEATURE_NAMES):
        return (
            False,
            f"Model expects {expected} features, but extractor provides {len(FEATURE_NAMES)}.",
        )
    return True, "ok"


def predict_with_model(model, label_encoder, url: str, age_days: int | None = None) -> dict:
    """Run real model inference; never fabricates probabilities when unavailable or incompatible."""
    features = extract_features(url)
    compatible, reason = is_model_compatible(model)
    if not compatible or label_encoder is None:
        return {
            "prediction_available": False,
            "prediction_status": reason if not compatible else "Label encoder is not loaded.",
            "label": "unknown",
            "confidence": None,
            "features": features,
            "override": False,
        }

    row = [[features[k] for k in FEATURE_NAMES]]
    x_input = np.array(row, dtype=np.float32) if np is not None else row

    proba = model.predict_proba(x_input)[0]
    pred_idx = int(max(range(len(proba)), key=lambda i: proba[i]))
    label = str(label_encoder.inverse_transform([pred_idx])[0])
    confidence = float(proba[pred_idx])
    override = False

    if label != "benign" and is_safelisted(url, age_days):
        label = "benign"
        confidence = 1.0
        override = True

    return {
        "prediction_available": True,
        "prediction_status": "Prediction generated from loaded ML model.",
        "label": label,
        "confidence": round(confidence, 6),
        "features": features,
        "override": override,
    }

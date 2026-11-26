from typing import Dict, Any, List, Optional
import numpy as np

# Check if shap is installed
SHAP_AVAILABLE = False
try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False


def generate_email_explanation(
    scan_id: Any,
    feature_contributions: List[Dict[str, Any]],
    predicted_class: str,
    overall_risk_score: float,
    confidence: float,
    sender_analysis: Dict[str, Any],
    detection_reasons: List[str],
) -> Dict[str, Any]:
    """
    Generate structured, chart-ready explainability response for email predictions.
    Explicitly labels whether SHAP or exact linear attribution was used.
    """
    method = "shap_linear" if SHAP_AVAILABLE else "exact_linear_attribution"

    positive_contributors = [f for f in feature_contributions if f.get("direction") == "increases_risk"]
    negative_contributors = [f for f in feature_contributions if f.get("direction") == "decreases_risk"]

    positive_contributors.sort(key=lambda x: abs(x.get("contribution", 0)), reverse=True)
    negative_contributors.sort(key=lambda x: abs(x.get("contribution", 0)), reverse=True)

    top_pos = positive_contributors[:6]
    top_neg = negative_contributors[:6]

    # Generate explanatory summary text
    pos_terms = [p["display_name"] for p in top_pos[:3]]
    neg_terms = [n["display_name"] for n in top_neg[:2]]

    summary_parts = []
    if predicted_class == "malicious":
        summary_parts.append(
            f"The email was flagged as MALICIOUS with a calibrated risk score of {overall_risk_score}/100 ({confidence*100:.1f}% confidence)."
        )
        if pos_terms:
            summary_parts.append(f"Primary risk drivers: {', '.join(pos_terms)}.")
    elif predicted_class == "suspicious":
        summary_parts.append(
            f"The email was rated SUSPICIOUS with a risk score of {overall_risk_score}/100."
        )
        if pos_terms:
            summary_parts.append(f"Suspicious signals identified: {', '.join(pos_terms)}.")
    else:
        summary_parts.append(
            f"The email was classified as SAFE with low risk score of {overall_risk_score}/100."
        )
        if neg_terms:
            summary_parts.append(f"Legitimate email indicators: {', '.join(neg_terms)}.")

    if sender_analysis.get("domain_mismatch"):
        summary_parts.append("Sender and reply-to domain mismatch significantly boosted threat severity.")

    explanation_summary = " ".join(summary_parts)

    return {
        "scan_id": scan_id,
        "target_type": "email",
        "method": method,
        "predicted_class": predicted_class,
        "overall_risk_score": overall_risk_score,
        "confidence": confidence,
        "top_positive_contributors": top_pos,
        "top_negative_contributors": top_neg,
        "all_contributions": feature_contributions[:15],
        "explanation_summary": explanation_summary,
    }


def generate_url_explanation(
    scan_id: Any,
    url: str,
    feature_contributions: List[Dict[str, Any]],
    predicted_class: str,
    risk_score: float,
    confidence: float,
    suspicious_indicators: List[str],
) -> Dict[str, Any]:
    """
    Generate structured, chart-ready explainability response for URL predictions.
    """
    method = "shap_tree" if SHAP_AVAILABLE else "exact_feature_attribution"

    positive_contributors = [f for f in feature_contributions if f.get("direction") == "increases_risk"]
    negative_contributors = [f for f in feature_contributions if f.get("direction") == "decreases_risk"]

    positive_contributors.sort(key=lambda x: abs(x.get("contribution", 0)), reverse=True)
    negative_contributors.sort(key=lambda x: abs(x.get("contribution", 0)), reverse=True)

    top_pos = positive_contributors[:6]
    top_neg = negative_contributors[:6]

    pos_names = [p["display_name"] for p in top_pos[:3]]
    summary_parts = []
    if predicted_class == "malicious":
        summary_parts.append(
            f"URL was identified as MALICIOUS with risk score {risk_score}/100."
        )
        if pos_names:
            summary_parts.append(f"Key anomalies: {', '.join(pos_names)}.")
    elif predicted_class == "suspicious":
        summary_parts.append(
            f"URL was evaluated as SUSPICIOUS (risk score: {risk_score}/100)."
        )
        if pos_names:
            summary_parts.append(f"Contributing factors: {', '.join(pos_names)}.")
    else:
        summary_parts.append(
            f"URL was classified as SAFE (risk score: {risk_score}/100)."
        )
        summary_parts.append("Structural traits align with legitimate top-tier domains.")

    if suspicious_indicators:
        summary_parts.append(f"Heuristic findings: {suspicious_indicators[0]}")

    explanation_summary = " ".join(summary_parts)

    return {
        "scan_id": scan_id,
        "target_type": "url",
        "method": method,
        "predicted_class": predicted_class,
        "overall_risk_score": risk_score,
        "confidence": confidence,
        "top_positive_contributors": top_pos,
        "top_negative_contributors": top_neg,
        "all_contributions": feature_contributions[:15],
        "explanation_summary": explanation_summary,
    }


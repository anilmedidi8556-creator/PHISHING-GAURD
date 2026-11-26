from typing import Dict, Any, List, Optional


# Configurable weights (sum to 1.0)
DEFAULT_WEIGHTS = {
    "email_ml": 0.35,
    "sender_heuristics": 0.20,
    "url_threat": 0.25,
    "attachment_threat": 0.20,
}

# Configurable thresholds
THRESHOLD_SAFE = 35.0
THRESHOLD_MALICIOUS = 70.0


def compute_unified_risk_score(
    email_ml_prob: float,           # 0.0 - 1.0 from ML text model
    sender_heuristic_score: float,  # 0.0 - 100.0 from header checks
    url_scan_results: List[Dict[str, Any]],       # list of scanned URL results
    attachment_scan_results: List[Dict[str, Any]],# list of scanned attachment results
    weights: Optional[Dict[str, float]] = None,
    cti_results: Optional[List[Dict[str, Any]]] = None, # collaborative threat intelligence matches
) -> Dict[str, Any]:
    """
    Unified Risk Scoring Engine combining ML text inference, sender heuristic indicators,
    URL threat analysis, static attachment inspection, and Collaborative Threat Intelligence (CTI).

    Scoring logic:
    - Normalizes each component to a calibrated 0-100 scale.
    - Uses weighted linear combination as the baseline.
    - Applies critical threat escalation if any sub-vector (URL, attachment, or CTI indicator)
      is confirmed malicious.
    """
    w = weights or DEFAULT_WEIGHTS

    # 1. Email ML Component (0 - 100)
    email_ml_score = round(email_ml_prob * 100.0, 1)

    # 2. Sender Heuristic Component (0 - 100)
    sender_score = round(max(0.0, min(100.0, sender_heuristic_score)), 1)

    # 3. URL Threat Component (0 - 100)
    url_scores = [u.get("risk_score", 0.0) for u in url_scan_results]
    any_url_malicious = any(u.get("predicted_class") == "malicious" for u in url_scan_results)
    if url_scores:
        # Worst URL score weighted heavily (70% max + 30% average)
        max_url = max(url_scores)
        avg_url = sum(url_scores) / len(url_scores)
        url_threat_score = round((max_url * 0.70) + (avg_url * 0.30), 1)
    else:
        url_threat_score = 0.0

    # 4. Attachment Threat Component (0 - 100)
    att_scores = [a.get("risk_score", 0.0) for a in attachment_scan_results]
    any_att_malicious = any(a.get("classification") == "malicious" for a in attachment_scan_results)
    if att_scores:
        max_att = max(att_scores)
        avg_att = sum(att_scores) / len(att_scores)
        attachment_threat_score = round((max_att * 0.80) + (avg_att * 0.20), 1)
    else:
        attachment_threat_score = 0.0

    # 5. CTI Collaborative Intelligence Component (0 - 100)
    cti_matches = [c for c in (cti_results or []) if c.get("matched")]
    cti_threat_score = 0.0
    any_cti_malicious = False
    any_cti_suspicious = False
    if cti_matches:
        rep_scores = [c.get("reputation_score", 0.0) for c in cti_matches]
        cti_threat_score = round(max(rep_scores), 1)
        any_cti_malicious = any(
            c.get("classification") == "malicious" or c.get("reputation_score", 0.0) >= 70.0
            for c in cti_matches
        )
        any_cti_suspicious = any(
            c.get("classification") == "suspicious" or (35.0 <= c.get("reputation_score", 0.0) < 70.0)
            for c in cti_matches
        )

    # Baseline Weighted Combination
    weighted_score = (
        (email_ml_score * w["email_ml"]) +
        (sender_score * w["sender_heuristics"]) +
        (url_threat_score * w["url_threat"]) +
        (attachment_threat_score * w["attachment_threat"])
    )

    # If CTI matches are present, blend CTI threat into weighted score if higher
    if cti_threat_score > 0:
        weighted_score = max(weighted_score, weighted_score * 0.75 + cti_threat_score * 0.25)

    # Critical Threat Escalation Floor Rules
    # If a weaponized payload (malicious attachment or malicious link or confirmed CTI indicator)
    # is identified, the email cannot be evaluated as safe or merely suspicious.
    critical_triggers = []
    if any_att_malicious:
        weighted_score = max(weighted_score, 80.0)
        critical_triggers.append("Weaponized or high-risk attachment detected.")
    if any_url_malicious:
        weighted_score = max(weighted_score, 75.0)
        critical_triggers.append("Confirmed malicious URL identified in email body.")
    if any_cti_malicious:
        weighted_score = max(weighted_score, 85.0)
        critical_triggers.append("Confirmed malicious threat indicator identified in collaborative threat intelligence feed.")
    elif any_cti_suspicious:
        weighted_score = max(weighted_score, 50.0)
        critical_triggers.append("Suspicious threat indicator matched in collaborative intelligence feed.")
    if sender_score >= 50.0 and email_ml_score >= 60.0:
        weighted_score = max(weighted_score, 70.0)
        critical_triggers.append("High-confidence text phishing combined with spoofed sender headers.")

    final_score = round(max(0.0, min(100.0, weighted_score)), 1)

    # Classification
    if final_score < THRESHOLD_SAFE:
        classification = "safe"
    elif final_score < THRESHOLD_MALICIOUS:
        classification = "suspicious"
    else:
        classification = "malicious"

    return {
        "overall_risk_score": final_score,
        "classification": classification,
        "component_scores": {
            "email_ml_score": email_ml_score,
            "sender_heuristic_score": sender_score,
            "url_threat_score": url_threat_score,
            "attachment_threat_score": attachment_threat_score,
            "cti_threat_score": cti_threat_score,
        },
        "cti_matches": cti_matches,
        "weights_used": w,
        "critical_triggers": critical_triggers,
        "thresholds": {
            "safe_max": THRESHOLD_SAFE,
            "malicious_min": THRESHOLD_MALICIOUS,
        }
    }


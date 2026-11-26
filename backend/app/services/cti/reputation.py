"""
CTI Intelligence Scoring & Reputation Correlation Engine.
Calculates transparent reputation scores, confidence ratings, and threat classifications.
"""

from datetime import datetime, timezone
from typing import Dict, Any, List, Set, Optional

from app.models.cti import IndicatorClassification, VerificationStatus


def calculate_reputation_score(
    base_confidence: float,
    unique_reporting_orgs: int,
    verification_status: str,
    last_observed: datetime,
    expiration_timestamp: Optional[datetime] = None,
    conflicting_benign_reports: int = 0,
) -> Dict[str, Any]:
    """
    Transparent multi-factor reputation scoring algorithm.

    Formula:
      1. Source Diversity Scaling:
         S = min(1.0, 0.40 + (0.20 * unique_org_count))
         Prevents single-org report flood from inflating reputation.

      2. Temporal Recency Decay:
         Age = days since last observed
         D = max(0.50, 1.0 - 0.01 * max(0, Age - 7))

      3. Verification & Conflict Modifiers:
         +15 if verified by analyst
         -30 if disputed by another organisation
         -(20 * conflicting_benign_reports)

      4. Expiration Cap:
         If current_time > expiration_timestamp: score capped at 10.0.

    Returns dict containing:
      reputation_score (0-100), classification, confidence_level, evidence_breakdown
    """
    now = datetime.now(timezone.utc)

    # Check expiration
    is_expired = False
    if expiration_timestamp is not None:
        if expiration_timestamp.tzinfo is None:
            exp_utc = expiration_timestamp.replace(tzinfo=timezone.utc)
        else:
            exp_utc = expiration_timestamp
        if now > exp_utc:
            is_expired = True

    # 1. Base confidence bounded [0, 100]
    c_base = max(0.0, min(100.0, float(base_confidence)))

    # 2. Source diversity factor
    org_count = max(1, int(unique_reporting_orgs))
    diversity_factor = min(1.0, 0.40 + (0.20 * org_count))

    # 3. Recency decay
    if last_observed.tzinfo is None:
        last_obs_utc = last_observed.replace(tzinfo=timezone.utc)
    else:
        last_obs_utc = last_observed
    age_days = max(0.0, (now - last_obs_utc).total_seconds() / 86400.0)
    decay_factor = max(0.50, 1.0 - (0.01 * max(0.0, age_days - 7.0)))

    # Compute raw score
    score = c_base * diversity_factor * decay_factor

    # 4. Modifiers
    modifier = 0.0
    if verification_status in (VerificationStatus.verified.value, "analyst_verified", "verified"):
        modifier += 15.0
    elif verification_status in (VerificationStatus.disputed.value, "disputed"):
        modifier -= 30.0

    if conflicting_benign_reports > 0:
        modifier -= (20.0 * conflicting_benign_reports)

    final_score = max(0.0, min(100.0, score + modifier))

    # Apply expiration ceiling
    if is_expired:
        final_score = min(final_score, 10.0)

    final_score = round(final_score, 1)

    # Classify
    if is_expired:
        classification = IndicatorClassification.unknown.value
    elif final_score >= 70.0:
        classification = IndicatorClassification.malicious.value
    elif final_score >= 40.0:
        classification = IndicatorClassification.suspicious.value
    else:
        classification = IndicatorClassification.benign.value

    # Confidence rating
    if final_score >= 80.0:
        confidence_level = "very_high"
    elif final_score >= 60.0:
        confidence_level = "high"
    elif final_score >= 40.0:
        confidence_level = "moderate"
    else:
        confidence_level = "low"

    return {
        "reputation_score": final_score,
        "classification": classification,
        "confidence_level": confidence_level,
        "is_expired": is_expired,
        "evidence": {
            "base_confidence": c_base,
            "unique_organisations": org_count,
            "diversity_factor": round(diversity_factor, 2),
            "age_days": round(age_days, 1),
            "decay_factor": round(decay_factor, 2),
            "modifier": modifier,
            "is_expired": is_expired,
        },
    }

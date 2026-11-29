import os
import math
import time
import json
import logging
import joblib
import numpy as np
from typing import Dict, Any, List, Optional, Tuple
from app.services.url_detector.extractor import extract_url_features
from app.services.url_detector.domain_analyzer import analyze_domain

logger = logging.getLogger(__name__)

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "ml", "artifacts")
URL_MODEL_PATH = os.path.join(MODEL_DIR, "url_detection_model.joblib")
URL_WEIGHTS_PATH = os.path.join(MODEL_DIR, "url_detection_model_weights.json")


URL_FEATURE_KEYS = [
    "url_length", "hostname_length", "path_length", "query_length",
    "num_subdomains", "num_dots", "num_hyphens", "num_at", "num_question",
    "num_percentage", "num_equal", "num_digits", "digits_ratio",
    "is_https", "is_ip_address", "num_query_params", "is_shortened",
    "is_punycode", "has_suspicious_tld", "suspicious_keywords_count",
    "brand_impersonation", "hostname_entropy", "url_entropy"
]


class URLThreatClassifier:
    def __init__(self, model_path: str = URL_MODEL_PATH):
        self.model_path = model_path
        self.weights_path = os.path.join(os.path.dirname(model_path), "url_detection_model_weights.json")
        self.model = None
        self.scaler = None
        self.weights = None
        self.policy_safe_mode = False
        self.algorithm = "random_forest"
        self.version = "1.0.0"
        self.loaded = False
        self._load_or_init()

    def _load_or_init(self):
        # 1. First attempt standard compiled model load (scikit-learn)
        if os.path.exists(self.model_path):
            try:
                bundle = joblib.load(self.model_path)
                self.model = bundle["model"]
                self.scaler = bundle.get("scaler")
                self.version = bundle.get("version", "1.0.0")
                self.algorithm = bundle.get("algorithm", "random_forest")
                self.policy_safe_mode = False
                self.loaded = True
                logger.info(f"[URL ML] Loaded scikit-learn model artifact: {self.algorithm} (v{self.version})")
                return
            except Exception as e:
                err_msg = str(e)
                if "Application Control policy" in err_msg or "DLL load failed" in err_msg or isinstance(e, ImportError):
                    logger.info(
                        "[URL ML] Windows Application Control active on compiled DLLs. Activating Policy-Safe zero-DLL engine."
                    )
                else:
                    logger.warning(f"[URL ML] Scikit-learn model artifact load notice: {err_msg}")

        # 2. Resilient Policy-Safe Model Loader (zero C-extension / pure Python + NumPy)
        if os.path.exists(self.weights_path):
            try:
                with open(self.weights_path, "r", encoding="utf-8") as f:
                    self.weights = json.load(f)
                self.version = self.weights.get("version", "1.0.0-policy-safe")
                self.algorithm = self.weights.get("algorithm", "logistic_regression")
                self.policy_safe_mode = True
                self.loaded = True
                logger.info(
                    f"[URL ML] Policy-Safe URL Threat Engine active (v{self.version}, zero DLL dependencies)."
                )
                return
            except Exception as we:
                logger.warning(f"[URL ML] Could not load policy-safe weights: {we}")

        # 3. Fallback heuristic calibration if no weights or artifacts exist yet
        self.loaded = False

    def _predict_policy_safe(self, feature_vals: np.ndarray) -> Tuple[float, float, List[Dict[str, Any]]]:
        """
        Pure Python / NumPy inference engine for URL classification.
        Guaranteed zero-DLL dependencies, immune to Windows Application Control policy blocks.
        """
        mean = self.weights.get("scaler_mean", [])
        scale = self.weights.get("scaler_scale", [])
        coef = self.weights.get("coef", [])
        intercept = float(self.weights.get("intercept", 0.0))

        z = intercept
        contributions = []

        for i, key in enumerate(URL_FEATURE_KEYS):
            val = float(feature_vals[i]) if i < len(feature_vals) else 0.0
            m = mean[i] if i < len(mean) else 0.0
            s = scale[i] if i < len(scale) and scale[i] != 0 else 1.0
            x_scaled = (val - m) / s
            w = coef[i] if i < len(coef) else 0.0
            contrib = float(w * x_scaled)
            z += contrib

            contributions.append({
                "feature": key,
                "display_name": key.replace("_", " ").title(),
                "value": val,
                "contribution": round(contrib, 4),
                "direction": "increases_risk" if contrib > 0 else "decreases_risk",
            })

        clamped_z = max(-35.0, min(35.0, z))
        prob_malicious = 1.0 / (1.0 + math.exp(-clamped_z))
        confidence = float(max(prob_malicious, 1.0 - prob_malicious))

        contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        return float(prob_malicious), confidence, contributions[:15]

    def predict(self, raw_url: str) -> Dict[str, Any]:
        """Classify a single URL."""
        start_time = time.time()
        extracted = extract_url_features(raw_url)
        features = extracted["features"]
        indicators = list(extracted["indicators"])

        # Compute heuristic score (0 - 100)
        heuristic_score = 0.0
        if features.get("is_ip_address", 0) == 1:
            heuristic_score += 40.0
        if features.get("brand_impersonation", 0) == 1:
            heuristic_score += 45.0
        if features.get("has_suspicious_tld", 0) == 1:
            heuristic_score += 25.0
        if features.get("is_punycode", 0) == 1:
            heuristic_score += 30.0
        if features.get("is_shortened", 0) == 1:
            heuristic_score += 20.0
        if features.get("num_at", 0) > 0:
            heuristic_score += 30.0
        if features.get("suspicious_keywords_count", 0) > 0:
            heuristic_score += min(30.0, features["suspicious_keywords_count"] * 12.0)
        if features.get("num_subdomains", 0) > 3:
            heuristic_score += 15.0
        if features.get("is_https", 0) == 0:
            heuristic_score += 10.0
        heuristic_score = min(100.0, heuristic_score)

        # Vectorize features
        vec = np.array([float(features[k]) for k in URL_FEATURE_KEYS]).reshape(1, -1)

        ml_prob_malicious = 0.05
        confidence = 0.90
        feature_contributions = []

        if self.loaded:
            if self.policy_safe_mode and self.weights:
                ml_prob_malicious, confidence, feature_contributions = self._predict_policy_safe(vec[0])
            elif self.model is not None:
                try:
                    X_input = self.scaler.transform(vec) if self.scaler else vec
                    if hasattr(self.model, "predict_proba"):
                        probs = self.model.predict_proba(X_input)[0]
                        if len(probs) == 2:
                            ml_prob_malicious = float(probs[1])
                            confidence = float(max(probs[0], probs[1]))
                        else:
                            ml_prob_malicious = float(probs[0])
                            confidence = 0.85
                    else:
                        pred = self.model.predict(X_input)[0]
                        ml_prob_malicious = 0.9 if pred == 1 else 0.1
                        confidence = 0.85

                    feature_contributions = self._extract_feature_contributions(vec[0], ml_prob_malicious)
                except Exception as e:
                    logger.warning(f"Error in compiled URL model inference: {e}")
                    if self.weights:
                        ml_prob_malicious, confidence, feature_contributions = self._predict_policy_safe(vec[0])
                    else:
                        ml_prob_malicious = min(1.0, heuristic_score / 100.0)
        else:
            ml_prob_malicious = min(1.0, heuristic_score / 100.0)
            confidence = 0.80

        # Calibrated risk score (60% ML + 40% heuristic)
        ml_score = ml_prob_malicious * 100.0
        combined_score = (ml_score * 0.60) + (heuristic_score * 0.40)

        # High priority heuristic overrides
        if features.get("brand_impersonation", 0) == 1:
            combined_score = max(combined_score, 80.0)
        if features.get("is_ip_address", 0) == 1 and features.get("suspicious_keywords_count", 0) > 0:
            combined_score = max(combined_score, 85.0)

        risk_score = round(max(0.0, min(100.0, combined_score)), 1)

        # Classification
        if risk_score < 35.0:
            classification = "safe"
            explanation = "URL exhibits standard structural characteristics with no high-risk anomalies or deceptive indicators."
        elif risk_score < 70.0:
            classification = "suspicious"
            explanation = f"URL exhibits moderate risk factors: {', '.join(indicators[:2]) if indicators else 'unusual structural length or keywords'}."
        else:
            classification = "malicious"
            explanation = f"Critical threat indicators detected: {', '.join(indicators[:3]) if indicators else 'high probability malicious pattern'}."

        duration_ms = round((time.time() - start_time) * 1000.0, 2)

        return {
            "url": extracted["normalized_url"],
            "domain": extracted["domain"],
            "hostname": extracted["hostname"],
            "scheme": extracted["scheme"],
            "predicted_class": classification,
            "risk_score": risk_score,
            "confidence": round(confidence, 4),
            "calibrated_probability": round(ml_prob_malicious, 4),
            "heuristic_score": round(heuristic_score, 1),
            "features": features,
            "suspicious_indicators": indicators,
            "detection_explanation": explanation,
            "feature_contributions": feature_contributions,
            "model_version": self.version,
            "scan_duration_ms": duration_ms,
        }

    def _extract_feature_contributions(self, feature_vals: np.ndarray, prob_malicious: float) -> List[Dict[str, Any]]:
        contributions = []
        if hasattr(self.model, "coef_"):
            coefs = self.model.coef_[0]
            for i, key in enumerate(URL_FEATURE_KEYS):
                weight = float(coefs[i])
                val = float(feature_vals[i])
                contrib = float(weight * val)
                contributions.append({
                    "feature": key,
                    "display_name": key.replace("_", " ").title(),
                    "value": val,
                    "contribution": round(contrib, 4),
                    "direction": "increases_risk" if contrib > 0 else "decreases_risk",
                })
        elif hasattr(self.model, "feature_importances_"):
            importances = self.model.feature_importances_
            for i, key in enumerate(URL_FEATURE_KEYS):
                imp = float(importances[i])
                val = float(feature_vals[i])
                # Scale contribution based on feature significance and value
                direction = "increases_risk" if prob_malicious > 0.5 and val > 0 else "decreases_risk"
                contrib = round(imp * (1.0 if direction == "increases_risk" else -0.5), 4)
                contributions.append({
                    "feature": key,
                    "display_name": key.replace("_", " ").title(),
                    "value": val,
                    "contribution": contrib,
                    "direction": direction,
                })

        contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        return contributions[:15]

    def batch_scan(self, urls: List[str]) -> Dict[str, Any]:
        """Scan multiple URLs and compile batch statistics."""
        start_time = time.time()
        results = []
        safe_count = 0
        suspicious_count = 0
        malicious_count = 0
        total_risk = 0.0

        # Deduplicate while preserving order
        unique_urls = []
        seen = set()
        for u in urls:
            u_clean = u.strip()
            if u_clean and u_clean not in seen:
                seen.add(u_clean)
                unique_urls.append(u_clean)

        for u in unique_urls:
            pred = self.predict(u)
            results.append(pred)
            total_risk += pred["risk_score"]
            if pred["predicted_class"] == "safe":
                safe_count += 1
            elif pred["predicted_class"] == "suspicious":
                suspicious_count += 1
            else:
                malicious_count += 1

        total = len(results)
        avg_risk = round(total_risk / max(1, total), 1)

        return {
            "total_scanned": total,
            "malicious_count": malicious_count,
            "suspicious_count": suspicious_count,
            "safe_count": safe_count,
            "average_risk_score": avg_risk,
            "results": results,
            "batch_duration_ms": round((time.time() - start_time) * 1000.0, 2),
        }


url_classifier = URLThreatClassifier()


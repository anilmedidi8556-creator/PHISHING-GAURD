import os
import time
import joblib
import numpy as np
from typing import Dict, Any, List, Optional
from app.services.url_detector.extractor import extract_url_features
from app.services.url_detector.domain_analyzer import analyze_domain


MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "ml", "artifacts")
URL_MODEL_PATH = os.path.join(MODEL_DIR, "url_detection_model.joblib")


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
        self.model = None
        self.scaler = None
        self.algorithm = "random_forest"
        self.version = "1.0.0"
        self.loaded = False
        self._load_or_init()

    def _load_or_init(self):
        if os.path.exists(self.model_path):
            try:
                bundle = joblib.load(self.model_path)
                self.model = bundle["model"]
                self.scaler = bundle.get("scaler")
                self.version = bundle.get("version", "1.0.0")
                self.algorithm = bundle.get("algorithm", "random_forest")
                self.loaded = True
                return
            except Exception as e:
                print(f"Warning: Failed to load URL model from {self.model_path}: {e}")
        self.loaded = False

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

        if self.loaded and self.model is not None:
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
                print(f"Error in URL model inference: {e}")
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


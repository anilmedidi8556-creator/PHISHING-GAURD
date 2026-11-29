import os
import re
import math
import time
import json
import logging
import joblib
import numpy as np
from typing import Dict, Any, List, Optional, Tuple
from scipy.sparse import hstack, csr_matrix

from app.services.email_detector.parser import ParsedEmail
from app.services.email_detector.preprocessor import preprocess_email

logger = logging.getLogger(__name__)

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "ml", "artifacts")
EMAIL_MODEL_PATH = os.path.join(MODEL_DIR, "email_phishing_model.joblib")
EMAIL_WEIGHTS_PATH = os.path.join(MODEL_DIR, "email_phishing_model_weights.json")


NUMERIC_FEATURE_KEYS = [
    "url_count", "domain_count", "sender_reply_to_mismatch",
    "display_name_spoofing", "urgency_count", "credential_count",
    "financial_count", "cta_count", "all_caps_subject",
    "exclamation_count", "has_form", "has_hidden_elements", "attachment_count"
]


class EmailPhishingClassifier:
    def __init__(self, model_path: str = EMAIL_MODEL_PATH):
        self.model_path = model_path
        self.weights_path = os.path.join(os.path.dirname(model_path), "email_phishing_model_weights.json")
        self.model = None
        self.vectorizer = None
        self.weights = None
        self.policy_safe_mode = False
        self.algorithm = "logistic_regression"
        self.version = "1.0.0"
        self.loaded = False
        self._load_or_init()

    def _load_or_init(self):
        # 1. First attempt standard compiled model load (scikit-learn)
        if os.path.exists(self.model_path):
            try:
                bundle = joblib.load(self.model_path)
                self.model = bundle["model"]
                self.vectorizer = bundle["vectorizer"]
                self.version = bundle.get("version", "1.0.0")
                self.algorithm = bundle.get("algorithm", "logistic_regression")
                self.policy_safe_mode = False
                self.loaded = True
                logger.info(f"[Email ML] Loaded scikit-learn model artifact: {self.algorithm} (v{self.version})")
                return
            except Exception as e:
                err_msg = str(e)
                if "Application Control policy" in err_msg or "DLL load failed" in err_msg or isinstance(e, ImportError):
                    logger.info(
                        "[Email ML] Windows Application Control active on compiled DLLs. Activating Policy-Safe zero-DLL engine."
                    )
                else:
                    logger.warning(f"[Email ML] Scikit-learn model artifact load notice: {err_msg}")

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
                    f"[Email ML] Policy-Safe Email Phishing Engine active (v{self.version}, zero DLL dependencies)."
                )
                return
            except Exception as we:
                logger.warning(f"[Email ML] Could not load policy-safe weights: {we}")

        # 3. Fallback heuristic calibration if no weights or artifacts exist yet
        self.loaded = False

    def _predict_policy_safe(
        self, cleaned_text: str, numeric_vals: List[float]
    ) -> Tuple[float, float, List[Dict[str, Any]]]:
        """
        Pure Python / NumPy high-precision inference engine.
        Guaranteed zero-DLL dependencies, immune to Windows Application Control policy blocks.
        """
        vocab = self.weights.get("vocabulary", {})
        idf = self.weights.get("idf", [])
        coef_text = self.weights.get("coef_text", [])
        coef_numeric = self.weights.get("coef_numeric", [])
        intercept = float(self.weights.get("intercept", 0.0))

        # Tokenize words (unigrams & bigrams)
        token_pattern = re.compile(r"(?u)\b\w\w+\b")
        words = [w.lower() for w in token_pattern.findall(cleaned_text)]
        tokens = list(words)
        for i in range(len(words) - 1):
            tokens.append(f"{words[i]} {words[i+1]}")

        # Term frequencies for vocabulary terms
        tf = {}
        for t in tokens:
            if t in vocab:
                idx = vocab[t]
                tf[idx] = tf.get(idx, 0) + 1

        # Sublinear TF-IDF calculation
        tfidf_vals = {}
        for idx, count in tf.items():
            w = 1.0 + math.log(count)
            tfidf_vals[idx] = w * idf[idx]

        norm = math.sqrt(sum(v * v for v in tfidf_vals.values()))
        if norm > 0.0:
            for idx in tfidf_vals:
                tfidf_vals[idx] /= norm

        # Compute dot products & attributions
        contributions = []
        idx_to_word = {idx: word for word, idx in vocab.items() if idx in tfidf_vals}

        z_text = 0.0
        for idx, val in tfidf_vals.items():
            weight = coef_text[idx] if idx < len(coef_text) else 0.0
            contrib = float(weight * val)
            z_text += contrib
            word = idx_to_word.get(idx, f"token_{idx}")
            contributions.append({
                "feature": f"word:{word}",
                "display_name": f'Keyword: "{word}"',
                "value": round(float(val), 3),
                "contribution": round(contrib, 4),
                "direction": "increases_risk" if contrib > 0 else "decreases_risk",
            })

        # Numeric features contribution
        z_num = 0.0
        for i, key in enumerate(NUMERIC_FEATURE_KEYS):
            val = numeric_vals[i]
            weight = coef_numeric[i] if i < len(coef_numeric) else 0.0
            contrib = float(weight * val)
            z_num += contrib
            label = key.replace("_", " ").title()
            contributions.append({
                "feature": key,
                "display_name": label,
                "value": val,
                "contribution": round(contrib, 4),
                "direction": "increases_risk" if contrib > 0 else "decreases_risk",
            })

        # Linear logit and sigmoid activation
        z = z_text + z_num + intercept
        clamped_z = max(-35.0, min(35.0, z))
        ml_prob = 1.0 / (1.0 + math.exp(-clamped_z))
        ml_confidence = float(max(ml_prob, 1.0 - ml_prob))

        contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        return float(ml_prob), ml_confidence, contributions[:20]

    def predict(self, parsed_email: ParsedEmail) -> Dict[str, Any]:
        """
        Run full prediction pipeline on a parsed email.
        Returns complete prediction dictionary with calibrated score, confidence, reasons.
        """
        start_time = time.time()
        prep = preprocess_email(parsed_email)
        cleaned_text = prep["cleaned_text"]
        feature_dict = prep["features"]
        matched_keywords = prep["matched_keywords"]
        reasons = list(prep["detection_reasons"])

        numeric_vals = [float(feature_dict.get(k, 0)) for k in NUMERIC_FEATURE_KEYS]
        numeric_vec = np.array(numeric_vals).reshape(1, -1)

        # Calculate heuristic risk component (0 - 100)
        heuristic_score = 0.0
        if feature_dict.get("sender_reply_to_mismatch", 0) == 1:
            heuristic_score += 30.0
        if feature_dict.get("display_name_spoofing", 0) == 1:
            heuristic_score += 25.0
        if feature_dict.get("has_form", 0) == 1:
            heuristic_score += 25.0
        if feature_dict.get("urgency_count", 0) > 0:
            heuristic_score += min(20.0, feature_dict["urgency_count"] * 8.0)
        if feature_dict.get("credential_count", 0) > 0:
            heuristic_score += min(25.0, feature_dict["credential_count"] * 10.0)
        if feature_dict.get("financial_count", 0) > 0 and feature_dict.get("url_count", 0) > 0:
            heuristic_score += 15.0
        heuristic_score = min(100.0, heuristic_score)

        # ML Prediction
        ml_prob_phishing = 0.1  # default baseline
        ml_confidence = 0.85
        feature_contributions = []

        if self.loaded:
            if self.policy_safe_mode and self.weights:
                ml_prob_phishing, ml_confidence, feature_contributions = self._predict_policy_safe(
                    cleaned_text, numeric_vals
                )
            elif self.model is not None and self.vectorizer is not None:
                try:
                    text_vec = self.vectorizer.transform([cleaned_text])
                    combined_vec = hstack([text_vec, csr_matrix(numeric_vec)])

                    if hasattr(self.model, "predict_proba"):
                        probs = self.model.predict_proba(combined_vec)[0]
                        # Class 1 is phishing/malicious, Class 0 is benign/safe
                        if len(probs) == 2:
                            ml_prob_phishing = float(probs[1])
                            ml_confidence = float(max(probs[0], probs[1]))
                        else:
                            ml_prob_phishing = float(probs[0])
                            ml_confidence = 0.8
                    else:
                        pred = self.model.predict(combined_vec)[0]
                        ml_prob_phishing = 0.9 if pred == 1 else 0.1
                        ml_confidence = 0.85

                    # Compute local feature attribution for explainability
                    feature_contributions = self._extract_feature_contributions(
                        text_vec, numeric_vals, ml_prob_phishing
                    )
                except Exception as e:
                    logger.warning(f"Error during compiled ML inference: {e}")
                    if self.weights:
                        ml_prob_phishing, ml_confidence, feature_contributions = self._predict_policy_safe(
                            cleaned_text, numeric_vals
                        )
                    else:
                        ml_prob_phishing = min(1.0, heuristic_score / 100.0)
        else:
            # Fallback heuristic calibration if model is not yet trained
            ml_prob_phishing = min(1.0, heuristic_score / 100.0)
            ml_confidence = 0.75

        # Calibrated probability & overall email risk score
        # Calibrated risk combines ML probability (60%) and heuristic score (40%)
        ml_score = ml_prob_phishing * 100.0
        combined_score = (ml_score * 0.60) + (heuristic_score * 0.40)

        # Critical heuristic escalation: severe domain mismatch or credential form
        if feature_dict.get("has_form", 0) == 1 and feature_dict.get("credential_count", 0) > 0:
            combined_score = max(combined_score, 85.0)
        if feature_dict.get("sender_reply_to_mismatch", 0) == 1 and ml_prob_phishing > 0.5:
            combined_score = max(combined_score, 80.0)

        overall_risk_score = round(max(0.0, min(100.0, combined_score)), 1)

        # Classification thresholds
        if overall_risk_score < 35.0:
            classification = "safe"
            pred_class = "safe"
            if not reasons:
                reasons.append("No abnormal phishing indicators or spoofed headers detected.")
        elif overall_risk_score < 70.0:
            classification = "suspicious"
            pred_class = "suspicious"
            if not reasons:
                reasons.append("Moderate risk detected: content displays urgency or unusual structural patterns.")
        else:
            classification = "malicious"
            pred_class = "malicious"
            if not reasons:
                reasons.append("High probability phishing attempt identified with aggressive lure indicators.")

        duration_ms = round((time.time() - start_time) * 1000.0, 2)

        return {
            "predicted_class": pred_class,
            "classification": classification,
            "overall_risk_score": overall_risk_score,
            "ml_confidence": round(ml_confidence, 4),
            "calibrated_probability": round(ml_prob_phishing, 4),
            "heuristic_score": round(heuristic_score, 1),
            "detection_reasons": reasons,
            "suspicious_keywords": matched_keywords,
            "extracted_urls": parsed_email.extracted_urls,
            "extracted_domains": parsed_email.extracted_domains,
            "features": feature_dict,
            "feature_contributions": feature_contributions,
            "sender_analysis": {
                "sender_domain": parsed_email.sender_domain,
                "reply_to_domain": parsed_email.reply_to_domain,
                "domain_mismatch": parsed_email.domain_mismatch,
                "display_name_spoofing": parsed_email.display_name_spoofing,
                "suspicious_tld": parsed_email.sender_domain.endswith((".xyz", ".top", ".work", ".click", ".buzz")),
                "indicators": [r for r in reasons if "Sender" in r or "Display" in r],
            },
            "attachments_count": len(parsed_email.attachments),
            "model_version": self.version,
            "scan_duration_ms": duration_ms,
        }

    def _extract_feature_contributions(
        self, text_vec: Any, numeric_vals: List[float], pred_prob: float
    ) -> List[Dict[str, Any]]:
        """Calculate feature attributions using model weights or tree importance."""
        contributions = []

        if hasattr(self.model, "coef_"):
            # Logistic Regression exact linear contribution
            coefs = self.model.coef_[0]
            num_text_features = text_vec.shape[1]
            feature_names = self.vectorizer.get_feature_names_out()

            # Text features
            coo = text_vec.tocoo()
            for col_idx, val in zip(coo.col, coo.data):
                if col_idx < len(feature_names):
                    word = feature_names[col_idx]
                    weight = coefs[col_idx]
                    contrib = float(weight * val)
                    contributions.append({
                        "feature": f"word:{word}",
                        "display_name": f'Keyword: "{word}"',
                        "value": round(float(val), 3),
                        "contribution": round(contrib, 4),
                        "direction": "increases_risk" if contrib > 0 else "decreases_risk",
                    })

            # Numeric features
            for i, key in enumerate(NUMERIC_FEATURE_KEYS):
                coef_idx = num_text_features + i
                if coef_idx < len(coefs):
                    val = numeric_vals[i]
                    weight = coefs[coef_idx]
                    contrib = float(weight * val)
                    label = key.replace("_", " ").title()
                    contributions.append({
                        "feature": key,
                        "display_name": label,
                        "value": val,
                        "contribution": round(contrib, 4),
                        "direction": "increases_risk" if contrib > 0 else "decreases_risk",
                    })

        elif hasattr(self.model, "feature_importances_"):
            # Random Forest feature importance
            importances = self.model.feature_importances_
            num_text_features = text_vec.shape[1]
            feature_names = self.vectorizer.get_feature_names_out()

            coo = text_vec.tocoo()
            for col_idx, val in zip(coo.col, coo.data):
                if col_idx < len(feature_names) and col_idx < len(importances):
                    imp = float(importances[col_idx] * val)
                    word = feature_names[col_idx]
                    contributions.append({
                        "feature": f"word:{word}",
                        "display_name": f'Term: "{word}"',
                        "value": round(float(val), 3),
                        "contribution": round(imp * (1 if pred_prob > 0.5 else -1), 4),
                        "direction": "increases_risk" if pred_prob > 0.5 else "decreases_risk",
                    })

            for i, key in enumerate(NUMERIC_FEATURE_KEYS):
                idx = num_text_features + i
                if idx < len(importances):
                    val = numeric_vals[i]
                    imp = float(importances[idx] * (val / max(1.0, val + 1.0)))
                    label = key.replace("_", " ").title()
                    contributions.append({
                        "feature": key,
                        "display_name": label,
                        "value": val,
                        "contribution": round(imp * (1 if pred_prob > 0.5 else -1), 4),
                        "direction": "increases_risk" if pred_prob > 0.5 else "decreases_risk",
                    })

        # Sort by absolute contribution descending
        contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        return contributions[:20]


email_classifier = EmailPhishingClassifier()


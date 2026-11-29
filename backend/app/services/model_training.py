import os
import json
import logging
import time
import hashlib
import joblib
import pandas as pd
import numpy as np
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
from scipy.sparse import hstack, csr_matrix
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix
)

from app.services.email_detector.parser import parse_email_from_fields
from app.services.email_detector.preprocessor import preprocess_email
from app.services.email_detector.classifier import NUMERIC_FEATURE_KEYS, email_classifier
from app.services.url_detector.extractor import extract_url_features
from app.services.url_detector.classifier import URL_FEATURE_KEYS, url_classifier

logger = logging.getLogger(__name__)

ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "..", "ml", "artifacts")
DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "ml", "data")


def calculate_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, train_duration: float, latency_ms: float, split_info: Dict[str, int]
) -> Dict[str, Any]:
    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred, zero_division=0))
    rec = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))

    cm = confusion_matrix(y_true, y_pred)
    # Binary classification confusion matrix: tn, fp, fn, tp
    if cm.shape == (2, 2):
        tn, fp, fn, tp = cm.ravel()
    else:
        tn = int(cm[0, 0]) if cm.shape[0] > 0 else 0
        fp = 0
        fn = 0
        tp = int(cm[1, 1]) if cm.shape[0] > 1 else 0

    fpr = float(fp / max(1, (fp + tn)))
    fnr = float(fn / max(1, (fn + tp)))

    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "train_duration_seconds": round(train_duration, 3),
        "avg_prediction_latency_ms": round(latency_ms, 3),
        "dataset_split": split_info,
    }


def train_email_phishing_model(
    csv_path: Optional[str] = None,
    algorithm: str = "logistic_regression",
    hyperparameters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Train email phishing classification model with TF-IDF and engineered features."""
    start_time = time.time()
    path = csv_path or os.path.join(DATA_DIR, "email_phishing_dataset.csv")
    if not os.path.exists(path):
        raise FileNotFoundError(f"Email dataset not found at {path}")

    df = pd.read_csv(path)
    df = df.dropna(subset=["body", "label"])
    df = df.drop_duplicates(subset=["body"])

    # Compute dataset hash
    with open(path, "rb") as f:
        dataset_hash = hashlib.sha256(f.read()).hexdigest()

    # Preprocess each email
    texts = []
    numeric_rows = []
    labels = df["label"].astype(int).values

    for _, row in df.iterrows():
        sender = str(row.get("sender", ""))
        subject = str(row.get("subject", ""))
        body = str(row.get("body", ""))
        parsed = parse_email_from_fields(sender=sender, subject=subject, body=body)
        prep = preprocess_email(parsed)
        texts.append(prep["cleaned_text"])
        numeric_vals = [float(prep["features"].get(k, 0)) for k in NUMERIC_FEATURE_KEYS]
        numeric_rows.append(numeric_vals)

    numeric_matrix = np.array(numeric_rows)

    # Stratified Train/Val/Test Split (70% train, 15% val, 15% test)
    indices = np.arange(len(df))
    train_idx, temp_idx = train_test_split(indices, test_size=0.30, random_state=42, stratify=labels)
    val_idx, test_idx = train_test_split(temp_idx, test_size=0.50, random_state=42, stratify=labels[temp_idx])

    train_texts = [texts[i] for i in train_idx]
    test_texts = [texts[i] for i in test_idx]

    # Vectorize text on train split only (avoids data leakage)
    vectorizer = TfidfVectorizer(
        max_features=2500,
        ngram_range=(1, 2),
        stop_words="english",
        sublinear_tf=True
    )
    X_train_text = vectorizer.fit_transform(train_texts)
    X_test_text = vectorizer.transform(test_texts)

    X_train = hstack([X_train_text, csr_matrix(numeric_matrix[train_idx])])
    X_test = hstack([X_test_text, csr_matrix(numeric_matrix[test_idx])])
    y_train = labels[train_idx]
    y_test = labels[test_idx]

    params = hyperparameters or {}
    if algorithm == "random_forest":
        n_estimators = params.get("n_estimators", 100)
        max_depth = params.get("max_depth", 20)
        model = RandomForestClassifier(n_estimators=n_estimators, max_depth=max_depth, random_state=42)
    else:
        C_val = params.get("C", 1.0)
        model = LogisticRegression(C=C_val, max_iter=1000, random_state=42)

    model.fit(X_train, y_train)
    train_duration = time.time() - start_time

    # Latency test on test set
    t0 = time.time()
    y_pred = model.predict(X_test)
    latency_ms = ((time.time() - t0) / max(1, len(test_idx))) * 1000.0

    split_info = {
        "train_size": len(train_idx),
        "val_size": len(val_idx),
        "test_size": len(test_idx),
        "total_samples": len(df),
    }

    metrics = calculate_metrics(y_test, y_pred, train_duration, latency_ms, split_info)

    # Save model artifact
    version = f"1.0-{algorithm[:3]}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}"
    artifact_filename = "email_phishing_model.joblib"
    artifact_path = os.path.join(ARTIFACTS_DIR, artifact_filename)
    os.makedirs(ARTIFACTS_DIR, exist_ok=True)

    bundle = {
        "model": model,
        "vectorizer": vectorizer,
        "algorithm": algorithm,
        "version": version,
        "metrics": metrics,
        "dataset_hash": dataset_hash,
        "feature_keys": NUMERIC_FEATURE_KEYS,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, artifact_path)

    # Save zero-DLL policy-safe weights bundle in sync
    try:
        weights_filename = "email_phishing_model_weights.json"
        weights_path = os.path.join(ARTIFACTS_DIR, weights_filename)
        vocab_clean = {k: int(v) for k, v in vectorizer.vocabulary_.items()}
        n_text = X_train_text.shape[1]

        coef_text = []
        coef_num = []
        intercept_val = 0.0
        if hasattr(model, "coef_"):
            coef_text = [float(x) for x in model.coef_[0][:n_text]]
            coef_num = [float(x) for x in model.coef_[0][n_text:]]
            intercept_val = float(model.intercept_[0])
        elif hasattr(model, "feature_importances_"):
            coef_text = [float(x) for x in model.feature_importances_[:n_text]]
            coef_num = [float(x) for x in model.feature_importances_[n_text:]]
            intercept_val = 0.0

        weights_bundle = {
            "version": version,
            "algorithm": algorithm,
            "numeric_feature_keys": NUMERIC_FEATURE_KEYS,
            "vocabulary": vocab_clean,
            "idf": [float(x) for x in vectorizer.idf_],
            "coef_text": coef_text,
            "coef_numeric": coef_num,
            "intercept": intercept_val,
            "accuracy": float(metrics.get("accuracy", 1.0)),
            "created_at": bundle["created_at"],
        }
        with open(weights_path, "w", encoding="utf-8") as f:
            json.dump(weights_bundle, f)
        email_classifier.weights = weights_bundle
    except Exception as we:
        logger.warning(f"Could not export policy-safe email weights: {we}")

    # Update active singleton
    email_classifier.model = model
    email_classifier.vectorizer = vectorizer
    email_classifier.algorithm = algorithm
    email_classifier.version = version
    email_classifier.loaded = True

    return {
        "model_name": f"Email Phishing Classifier ({algorithm.replace('_', ' ').title()})",
        "model_type": "email_phishing",
        "algorithm": algorithm,
        "version": version,
        "file_path": artifact_path,
        "dataset_name": os.path.basename(path),
        "dataset_hash": dataset_hash,
        "hyperparameters": params,
        "metrics": metrics,
    }


def train_url_detection_model(
    csv_path: Optional[str] = None,
    algorithm: str = "random_forest",
    hyperparameters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Train malicious URL detection model on extracted lexical/domain features."""
    start_time = time.time()
    path = csv_path or os.path.join(DATA_DIR, "malicious_url_dataset.csv")
    if not os.path.exists(path):
        raise FileNotFoundError(f"URL dataset not found at {path}")

    df = pd.read_csv(path)
    df = df.dropna(subset=["url", "label"])
    df = df.drop_duplicates(subset=["url"])

    with open(path, "rb") as f:
        dataset_hash = hashlib.sha256(f.read()).hexdigest()

    # Extract features for all URLs
    features_list = []
    labels = df["label"].astype(int).values

    for _, row in df.iterrows():
        u = str(row["url"])
        extracted = extract_url_features(u)
        feat_dict = extracted["features"]
        vec = [float(feat_dict.get(k, 0)) for k in URL_FEATURE_KEYS]
        features_list.append(vec)

    X = np.array(features_list)

    # Stratified Split (70% train, 15% val, 15% test)
    indices = np.arange(len(df))
    train_idx, temp_idx = train_test_split(indices, test_size=0.30, random_state=42, stratify=labels)
    val_idx, test_idx = train_test_split(temp_idx, test_size=0.50, random_state=42, stratify=labels[temp_idx])

    X_train, y_train = X[train_idx], labels[train_idx]
    X_test, y_test = X[test_idx], labels[test_idx]

    params = hyperparameters or {}
    scaler = None

    if algorithm == "logistic_regression":
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        C_val = params.get("C", 1.0)
        model = LogisticRegression(C=C_val, max_iter=1000, random_state=42)
        model.fit(X_train_scaled, y_train)
    else:
        n_estimators = params.get("n_estimators", 100)
        max_depth = params.get("max_depth", 15)
        model = RandomForestClassifier(n_estimators=n_estimators, max_depth=max_depth, random_state=42)
        model.fit(X_train, y_train)

    train_duration = time.time() - start_time

    # Latency test on test set
    t0 = time.time()
    X_eval = scaler.transform(X_test) if scaler else X_test
    y_pred = model.predict(X_eval)
    latency_ms = ((time.time() - t0) / max(1, len(test_idx))) * 1000.0

    split_info = {
        "train_size": len(train_idx),
        "val_size": len(val_idx),
        "test_size": len(test_idx),
        "total_samples": len(df),
    }

    metrics = calculate_metrics(y_test, y_pred, train_duration, latency_ms, split_info)

    # Save model artifact
    version = f"1.0-{algorithm[:3]}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}"
    artifact_filename = "url_detection_model.joblib"
    artifact_path = os.path.join(ARTIFACTS_DIR, artifact_filename)
    os.makedirs(ARTIFACTS_DIR, exist_ok=True)

    bundle = {
        "model": model,
        "scaler": scaler,
        "algorithm": algorithm,
        "version": version,
        "metrics": metrics,
        "dataset_hash": dataset_hash,
        "feature_keys": URL_FEATURE_KEYS,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, artifact_path)

    # Save zero-DLL policy-safe weights bundle in sync
    try:
        weights_filename = "url_detection_model_weights.json"
        weights_path = os.path.join(ARTIFACTS_DIR, weights_filename)
        coef_vals = []
        intercept_val = 0.0
        if hasattr(model, "coef_"):
            coef_vals = [float(x) for x in model.coef_[0]]
            intercept_val = float(model.intercept_[0])
        elif hasattr(model, "feature_importances_"):
            coef_vals = [float(x) for x in model.feature_importances_]
            intercept_val = 0.0

        weights_bundle = {
            "version": version,
            "algorithm": algorithm,
            "url_feature_keys": URL_FEATURE_KEYS,
            "scaler_mean": [float(x) for x in scaler.mean_] if scaler and hasattr(scaler, "mean_") else [],
            "scaler_scale": [float(x) for x in scaler.scale_] if scaler and hasattr(scaler, "scale_") else [],
            "coef": coef_vals,
            "intercept": intercept_val,
            "accuracy": float(metrics.get("accuracy", 1.0)),
            "created_at": bundle["created_at"],
        }
        with open(weights_path, "w", encoding="utf-8") as f:
            json.dump(weights_bundle, f)
        url_classifier.weights = weights_bundle
    except Exception as we:
        logger.warning(f"Could not export policy-safe url weights: {we}")

    # Update active singleton
    url_classifier.model = model
    url_classifier.scaler = scaler
    url_classifier.algorithm = algorithm
    url_classifier.version = version
    url_classifier.loaded = True

    return {
        "model_name": f"Malicious URL Classifier ({algorithm.replace('_', ' ').title()})",
        "model_type": "url_detection",
        "algorithm": algorithm,
        "version": version,
        "file_path": artifact_path,
        "dataset_name": os.path.basename(path),
        "dataset_hash": dataset_hash,
        "hyperparameters": params,
        "metrics": metrics,
    }


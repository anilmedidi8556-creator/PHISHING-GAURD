"""
Federated Learning — Feature Extractor
Converts raw email/URL CSV rows into fixed-length numeric feature vectors
for the shared PyTorch model.  Uses a consistent schema across all organisations.
"""

import re
import logging
from typing import Optional
from urllib.parse import urlparse

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer

logger = logging.getLogger(__name__)

# ── Shared constants ──────────────────────────────────────────────────────────
TFIDF_MAX_FEATURES = 100  # Vocabulary size for TF-IDF
EMAIL_HAND_FEATURES = 12  # Number of hand-crafted email features
URL_HAND_FEATURES = 23    # Number of hand-crafted URL features
TOTAL_FEATURES = TFIDF_MAX_FEATURES + max(EMAIL_HAND_FEATURES, URL_HAND_FEATURES)

SUSPICIOUS_KEYWORDS = [
    "urgent", "verify", "suspend", "account", "password", "click",
    "confirm", "update", "security", "alert", "expire", "immediately",
    "login", "credential", "unauthori", "limited", "action required",
    "reset", "unusual", "compromise",
]


# ── Email feature extraction ─────────────────────────────────────────────────

def _clean_text(text: str) -> str:
    """Remove HTML tags, excess whitespace and lowercase."""
    text = re.sub(r"<[^>]+>", " ", str(text))
    text = re.sub(r"\s+", " ", text)
    return text.strip().lower()


def _count_urls(text: str) -> int:
    return len(re.findall(r"https?://[^\s\"'<>]+", str(text)))


def _count_suspicious_keywords(text: str) -> int:
    t = text.lower()
    return sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in t)


def _sender_domain_suspicious(sender: str) -> float:
    """Return 1.0 if sender domain looks suspicious (numbers in domain, not well-known)."""
    try:
        domain = sender.split("@")[1] if "@" in str(sender) else ""
        if re.search(r"\d", domain):
            return 1.0
        if any(c in domain for c in ["-", "_"]) and domain.count(".") > 2:
            return 0.7
        return 0.0
    except Exception:
        return 0.0


def extract_email_hand_features(row: pd.Series) -> np.ndarray:
    """Extract 12 hand-crafted features from an email row."""
    body = str(row.get("body", ""))
    subject = str(row.get("subject", ""))
    sender = str(row.get("sender", ""))
    combined = f"{subject} {body}"

    features = np.zeros(EMAIL_HAND_FEATURES, dtype=np.float32)
    features[0] = len(body)
    features[1] = len(subject)
    features[2] = _count_urls(body)
    features[3] = _count_suspicious_keywords(combined)
    features[4] = _sender_domain_suspicious(sender)
    features[5] = 1.0 if re.search(r"(urgent|immediately|action required)", combined, re.I) else 0.0
    features[6] = 1.0 if re.search(r"(password|credential|login|sign.?in)", combined, re.I) else 0.0
    features[7] = 1.0 if re.search(r"(click|verify|confirm|update)", combined, re.I) else 0.0
    features[8] = body.count("!")
    features[9] = body.count("$") + body.count("£") + body.count("€")
    features[10] = len(re.findall(r"[A-Z]{3,}", body))  # ALL-CAPS words
    features[11] = 1.0 if re.search(r"https?://", body) else 0.0
    return features


# ── URL feature extraction ───────────────────────────────────────────────────

def extract_url_features(url: str) -> np.ndarray:
    """Extract 23 numeric features from a raw URL string."""
    features = np.zeros(URL_HAND_FEATURES, dtype=np.float32)
    try:
        parsed = urlparse(url)
        domain = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""

        features[0] = len(url)
        features[1] = len(domain)
        features[2] = len(path)
        features[3] = url.count(".")
        features[4] = url.count("-")
        features[5] = url.count("@")
        features[6] = url.count("//")
        features[7] = url.count("?")
        features[8] = url.count("&")
        features[9] = url.count("=")
        features[10] = url.count("%")
        features[11] = 1.0 if parsed.scheme == "https" else 0.0
        features[12] = len(path.split("/")) - 1  # path depth
        features[13] = 1.0 if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url) else 0.0  # IP
        features[14] = len(re.findall(r"\d", domain))  # digits in domain
        features[15] = domain.count(".")  # subdomains
        features[16] = 1.0 if len(domain) > 30 else 0.0  # long domain
        features[17] = len(query)
        features[18] = 1.0 if re.search(r"(login|signin|verify|account|secure|update|confirm)", url, re.I) else 0.0
        features[19] = 1.0 if "-" in domain else 0.0
        features[20] = sum(1 for c in domain if not c.isalnum() and c != ".")
        features[21] = 1.0 if re.search(r"(\.tk|\.ml|\.ga|\.cf|\.gq|\.xyz|\.top|\.buzz)", domain, re.I) else 0.0
        features[22] = url.count("/")
    except Exception:
        pass
    return features


# ── TF-IDF + hand features pipeline ──────────────────────────────────────────

class FederatedFeatureExtractor:
    """
    Extracts a fixed-length feature vector from email or URL data.
    Fits TF-IDF on the local training text, then concatenates with hand features.
    """

    def __init__(self, max_features: int = TFIDF_MAX_FEATURES):
        self.max_features = max_features
        self.tfidf = TfidfVectorizer(
            max_features=max_features,
            stop_words="english",
            sublinear_tf=True,
        )
        self._fitted = False

    @property
    def feature_dim(self) -> int:
        return self.max_features + max(EMAIL_HAND_FEATURES, URL_HAND_FEATURES)

    def fit_transform_email(self, df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Fit TF-IDF on email text and return (features, labels)."""
        texts = df.apply(lambda r: _clean_text(f"{r.get('subject', '')} {r.get('body', '')}"), axis=1)
        tfidf_matrix = self.tfidf.fit_transform(texts).toarray().astype(np.float32)
        self._fitted = True

        # Hand features (padded to URL_HAND_FEATURES length)
        hand = np.array([extract_email_hand_features(row) for _, row in df.iterrows()], dtype=np.float32)
        pad_cols = URL_HAND_FEATURES - EMAIL_HAND_FEATURES
        hand = np.pad(hand, ((0, 0), (0, pad_cols)), mode="constant")

        features = np.concatenate([tfidf_matrix, hand], axis=1)
        labels = df["label"].values.astype(np.float32)
        return features, labels

    def transform_email(self, df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Transform email data using already-fitted TF-IDF."""
        texts = df.apply(lambda r: _clean_text(f"{r.get('subject', '')} {r.get('body', '')}"), axis=1)
        tfidf_matrix = self.tfidf.transform(texts).toarray().astype(np.float32)

        hand = np.array([extract_email_hand_features(row) for _, row in df.iterrows()], dtype=np.float32)
        pad_cols = URL_HAND_FEATURES - EMAIL_HAND_FEATURES
        hand = np.pad(hand, ((0, 0), (0, pad_cols)), mode="constant")

        features = np.concatenate([tfidf_matrix, hand], axis=1)
        labels = df["label"].values.astype(np.float32)
        return features, labels

    def fit_transform_url(self, df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Fit TF-IDF on URL strings and return (features, labels)."""
        texts = df["url"].apply(lambda u: re.sub(r"[/:?&=.#]", " ", str(u)).lower())
        tfidf_matrix = self.tfidf.fit_transform(texts).toarray().astype(np.float32)
        self._fitted = True

        hand = np.array([extract_url_features(u) for u in df["url"]], dtype=np.float32)
        features = np.concatenate([tfidf_matrix, hand], axis=1)
        labels = df["label"].values.astype(np.float32)
        return features, labels

    def transform_url(self, df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Transform URL data using already-fitted TF-IDF."""
        texts = df["url"].apply(lambda u: re.sub(r"[/:?&=.#]", " ", str(u)).lower())
        tfidf_matrix = self.tfidf.transform(texts).toarray().astype(np.float32)

        hand = np.array([extract_url_features(u) for u in df["url"]], dtype=np.float32)
        features = np.concatenate([tfidf_matrix, hand], axis=1)
        labels = df["label"].values.astype(np.float32)
        return features, labels

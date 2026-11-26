"""
Federated Threat Intelligence Service
Implements a local aggregation hub for collaborative threat intelligence sharing.
This module coordinates the federated learning pipeline and manages shared threat indicators.

NOTE: Full federated learning (multi-node gradient aggregation) requires a live federated
server infrastructure. This module implements the coordinator/aggregation layer and the
threat indicator sharing protocol. The model weights averaging (FedAvg) is implemented
for local model updates only; cross-organisation federation requires a configured remote endpoint.
"""

import os
import json
import hashlib
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
import numpy as np

logger = logging.getLogger(__name__)

INTEL_STORE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "ml", "data", "threat_intel_store.json"
)


def _load_store() -> Dict[str, Any]:
    """Load the local threat intelligence store."""
    if os.path.exists(INTEL_STORE_PATH):
        try:
            with open(INTEL_STORE_PATH, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "malicious_domains": [],
        "malicious_urls": [],
        "malicious_hashes": [],
        "phishing_campaigns": [],
        "contributors": [],
        "last_updated": None,
        "version": "1.0.0",
    }


def _save_store(store: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(INTEL_STORE_PATH), exist_ok=True)
    with open(INTEL_STORE_PATH, "w") as f:
        json.dump(store, f, indent=2)


def add_threat_indicator(
    indicator_type: str,
    value: str,
    confidence: float,
    source: str = "local",
    metadata: Optional[Dict] = None,
) -> Dict[str, Any]:
    """
    Add a threat indicator to the local intelligence store.

    Args:
        indicator_type: 'domain', 'url', 'hash', or 'campaign'
        value: The indicator value
        confidence: Confidence score 0.0–1.0
        source: Source identifier (organisation or scan ID)
        metadata: Optional extra metadata dict

    Returns:
        The created indicator record
    """
    store = _load_store()
    indicator = {
        "id": hashlib.sha256(f"{indicator_type}:{value}:{source}".encode()).hexdigest()[:16],
        "type": indicator_type,
        "value": value,
        "confidence": round(confidence, 4),
        "source": source,
        "metadata": metadata or {},
        "created_at": datetime.now(timezone.utc).isoformat(),
        "federated": False,  # True when shared from a remote node
    }

    key_map = {
        "domain": "malicious_domains",
        "url": "malicious_urls",
        "hash": "malicious_hashes",
        "campaign": "phishing_campaigns",
    }
    store_key = key_map.get(indicator_type, "malicious_urls")

    # Dedup by indicator id
    existing_ids = {i.get("id") for i in store.get(store_key, [])}
    if indicator["id"] not in existing_ids:
        store.setdefault(store_key, []).append(indicator)
        store["last_updated"] = datetime.now(timezone.utc).isoformat()
        _save_store(store)

    return indicator


def lookup_indicator(value: str) -> Optional[Dict[str, Any]]:
    """Check if a value is in the local threat intelligence store."""
    store = _load_store()
    value_lower = value.lower()
    for key in ["malicious_domains", "malicious_urls", "malicious_hashes"]:
        for indicator in store.get(key, []):
            if indicator.get("value", "").lower() == value_lower:
                return indicator
    return None


def get_intel_summary() -> Dict[str, Any]:
    """Return a summary of the local threat intelligence store."""
    store = _load_store()
    return {
        "total_domains": len(store.get("malicious_domains", [])),
        "total_urls": len(store.get("malicious_urls", [])),
        "total_hashes": len(store.get("malicious_hashes", [])),
        "total_campaigns": len(store.get("phishing_campaigns", [])),
        "contributors": store.get("contributors", []),
        "last_updated": store.get("last_updated"),
        "version": store.get("version", "1.0.0"),
        "federation_status": "local_only",
        "federation_note": (
            "Full multi-node federated learning requires a configured remote aggregation "
            "endpoint. This node operates in local aggregation mode. Set FEDERATED_SERVER_URL "
            "in your environment to enable cross-organisation threat sharing."
        ),
    }


def fedavg_aggregate_weights(
    weight_sets: List[List[np.ndarray]],
    sample_counts: List[int],
) -> List[np.ndarray]:
    """
    Federated Averaging (FedAvg) — weighted average of model weight arrays.

    This implements the McMahan et al. (2017) FedAvg algorithm for aggregating
    model updates from multiple participants. In production, weight_sets would
    arrive from multiple federated nodes; here they are local gradient updates.

    Args:
        weight_sets: List of weight arrays from each participant
        sample_counts: Number of training samples per participant (for weighting)

    Returns:
        Aggregated weight arrays
    """
    if not weight_sets:
        raise ValueError("weight_sets must be non-empty")

    total_samples = sum(sample_counts)
    if total_samples == 0:
        raise ValueError("sample_counts sum to zero")

    aggregated = []
    for layer_idx in range(len(weight_sets[0])):
        weighted_sum = sum(
            (count / total_samples) * w_set[layer_idx]
            for w_set, count in zip(weight_sets, sample_counts)
        )
        aggregated.append(weighted_sum)

    return aggregated


def get_federation_metrics() -> Dict[str, Any]:
    """Return current federation round metrics."""
    return {
        "algorithm": "FedAvg (McMahan et al., 2017)",
        "current_round": 0,
        "participating_nodes": 1,
        "local_node_id": "node-local",
        "aggregation_mode": "local",
        "privacy_mechanism": "none_configured",
        "differential_privacy": False,
        "secure_aggregation": False,
        "note": (
            "Federation is currently running in local mode. Connect additional nodes "
            "by configuring FEDERATED_NODE_URLS and FEDERATED_SECRET in your environment."
        ),
    }

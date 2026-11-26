"""Tests for federated threat intelligence service."""
import pytest
import numpy as np
from app.services.federated_intel import (
    add_threat_indicator,
    lookup_indicator,
    get_intel_summary,
    get_federation_metrics,
    fedavg_aggregate_weights,
)


def test_get_intel_summary_returns_dict():
    summary = get_intel_summary()
    assert isinstance(summary, dict)
    assert "total_domains" in summary
    assert "total_urls" in summary
    assert "total_hashes" in summary
    assert "federation_status" in summary
    assert summary["federation_status"] == "local_only"


def test_get_federation_metrics():
    metrics = get_federation_metrics()
    assert metrics["algorithm"].startswith("FedAvg")
    assert metrics["aggregation_mode"] == "local"
    assert isinstance(metrics["participating_nodes"], int)


def test_add_threat_indicator_domain():
    result = add_threat_indicator(
        "domain", "malicious-test-example-999.com", 0.95, "test-source"
    )
    assert result["type"] == "domain"
    assert result["confidence"] == 0.95
    assert "id" in result


def test_lookup_indicator_found():
    add_threat_indicator("domain", "lookup-test-domain-999.com", 0.9, "test")
    found = lookup_indicator("lookup-test-domain-999.com")
    assert found is not None
    assert found["value"] == "lookup-test-domain-999.com"


def test_lookup_indicator_not_found():
    result = lookup_indicator("definitely-not-in-store-zzz999.com")
    assert result is None


def test_fedavg_single_node():
    """FedAvg with a single node should return the same weights."""
    weights = [np.array([1.0, 2.0, 3.0]), np.array([4.0, 5.0])]
    agg = fedavg_aggregate_weights([weights], [100])
    assert len(agg) == 2
    np.testing.assert_allclose(agg[0], weights[0])
    np.testing.assert_allclose(agg[1], weights[1])


def test_fedavg_two_nodes_equal_weight():
    """FedAvg of two equal-sample nodes should average the weights."""
    w1 = [np.array([2.0, 4.0]), np.array([6.0])]
    w2 = [np.array([4.0, 8.0]), np.array([10.0])]
    agg = fedavg_aggregate_weights([w1, w2], [50, 50])
    np.testing.assert_allclose(agg[0], np.array([3.0, 6.0]))
    np.testing.assert_allclose(agg[1], np.array([8.0]))


def test_fedavg_two_nodes_unequal_weight():
    """FedAvg should weight by sample count."""
    w1 = [np.array([0.0])]
    w2 = [np.array([10.0])]
    # 25% from w1, 75% from w2 → expected 7.5
    agg = fedavg_aggregate_weights([w1, w2], [25, 75])
    np.testing.assert_allclose(agg[0], np.array([7.5]))

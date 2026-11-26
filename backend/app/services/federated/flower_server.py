"""
Federated Learning — Flower Server & Strategy Configuration
Implements FedAvg and FedProx strategies with metrics collection.
"""

import logging
import time
from typing import Optional, Callable

import numpy as np

try:
    import flwr as fl
    from flwr.common import (
        Metrics,
        NDArrays,
        Scalar,
        FitRes,
        EvaluateRes,
        Parameters,
        ndarrays_to_parameters,
        parameters_to_ndarrays,
    )
    from flwr.server.strategy import FedAvg, FedProx
    from flwr.server.client_proxy import ClientProxy
    FLWR_AVAILABLE = True
except ImportError:
    FLWR_AVAILABLE = False

logger = logging.getLogger(__name__)


# ── Metric aggregation callbacks ──────────────────────────────────────────────

def weighted_average_fit(metrics: list[tuple[int, dict]]) -> dict:
    """Aggregate fit metrics weighted by number of samples."""
    total = sum(n for n, _ in metrics)
    if total == 0:
        return {}
    agg = {}
    agg["train_loss"] = sum(n * m.get("train_loss", 0) for n, m in metrics) / total
    agg["train_accuracy"] = sum(n * m.get("train_accuracy", 0) for n, m in metrics) / total
    agg["total_bytes_communicated"] = sum(m.get("bytes_communicated", 0) for _, m in metrics)
    agg["participating_clients"] = len(metrics)
    return agg


def weighted_average_evaluate(metrics: list[tuple[int, dict]]) -> dict:
    """Aggregate evaluation metrics weighted by number of samples."""
    total = sum(n for n, _ in metrics)
    if total == 0:
        return {}
    agg = {}
    agg["val_accuracy"] = sum(n * m.get("val_accuracy", 0) for n, m in metrics) / total
    agg["precision"] = sum(n * m.get("precision", 0) for n, m in metrics) / total
    agg["recall"] = sum(n * m.get("recall", 0) for n, m in metrics) / total
    agg["f1_score"] = sum(n * m.get("f1_score", 0) for n, m in metrics) / total
    return agg


# ── Security: parameter update validation ────────────────────────────────────

def validate_parameters(parameters: list[np.ndarray], reference_shapes: list[tuple]) -> dict:
    """
    Validate model parameter updates for security.
    Returns a dict with validation status and any issues found.
    """
    issues = []

    if len(parameters) != len(reference_shapes):
        issues.append(f"Shape count mismatch: got {len(parameters)}, expected {len(reference_shapes)}")
        return {"valid": False, "issues": issues}

    for i, (param, expected_shape) in enumerate(zip(parameters, reference_shapes)):
        # Shape check
        if param.shape != expected_shape:
            issues.append(f"Layer {i}: shape {param.shape} != expected {expected_shape}")

        # NaN / Inf check
        if np.isnan(param).any():
            issues.append(f"Layer {i}: contains NaN values")
        if np.isinf(param).any():
            issues.append(f"Layer {i}: contains Inf values")

    return {"valid": len(issues) == 0, "issues": issues}


def clip_parameter_norms(
    parameters: list[np.ndarray], max_norm: float = 10.0
) -> tuple[list[np.ndarray], bool]:
    """
    Clip parameter update norms to prevent Byzantine updates.
    Returns (clipped_parameters, was_clipped).
    """
    clipped = False
    result = []
    for param in parameters:
        norm = np.linalg.norm(param)
        if norm > max_norm:
            param = param * (max_norm / norm)
            clipped = True
        result.append(param)
    return result, clipped


# ── Server configuration builders ────────────────────────────────────────────

def create_fedavg_strategy(
    initial_parameters: Optional[list[np.ndarray]] = None,
    min_fit_clients: int = 3,
    min_evaluate_clients: int = 3,
    min_available_clients: int = 3,
    fraction_fit: float = 1.0,
    fraction_evaluate: float = 1.0,
) -> "FedAvg":
    """Create a FedAvg strategy with metric aggregation."""
    if not FLWR_AVAILABLE:
        raise ImportError("Flower (flwr) is not installed")

    kwargs = {
        "fraction_fit": fraction_fit,
        "fraction_evaluate": fraction_evaluate,
        "min_fit_clients": min_fit_clients,
        "min_evaluate_clients": min_evaluate_clients,
        "min_available_clients": min_available_clients,
        "fit_metrics_aggregation_fn": weighted_average_fit,
        "evaluate_metrics_aggregation_fn": weighted_average_evaluate,
    }

    if initial_parameters is not None:
        kwargs["initial_parameters"] = ndarrays_to_parameters(initial_parameters)

    return FedAvg(**kwargs)


def create_fedprox_strategy(
    initial_parameters: Optional[list[np.ndarray]] = None,
    proximal_mu: float = 0.1,
    min_fit_clients: int = 3,
    min_evaluate_clients: int = 3,
    min_available_clients: int = 3,
    fraction_fit: float = 1.0,
    fraction_evaluate: float = 1.0,
) -> "FedProx":
    """Create a FedProx strategy with proximal term and metric aggregation."""
    if not FLWR_AVAILABLE:
        raise ImportError("Flower (flwr) is not installed")

    kwargs = {
        "proximal_mu": proximal_mu,
        "fraction_fit": fraction_fit,
        "fraction_evaluate": fraction_evaluate,
        "min_fit_clients": min_fit_clients,
        "min_evaluate_clients": min_evaluate_clients,
        "min_available_clients": min_available_clients,
        "fit_metrics_aggregation_fn": weighted_average_fit,
        "evaluate_metrics_aggregation_fn": weighted_average_evaluate,
    }

    if initial_parameters is not None:
        kwargs["initial_parameters"] = ndarrays_to_parameters(initial_parameters)

    return FedProx(**kwargs)

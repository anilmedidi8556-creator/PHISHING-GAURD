"""
Federated Learning — Flower Client
Implements a Flower NumPyClient for local training on each organisation's data.
Supports both FedAvg and FedProx via a proximal term in the loss function.
"""

import logging
import time
from typing import Optional

import numpy as np
import pandas as pd

try:
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset
    TORCH_AVAILABLE = True
except (ImportError, OSError, Exception):
    torch = None
    nn = None
    DataLoader = None
    TensorDataset = None
    TORCH_AVAILABLE = False

try:
    import flwr as fl
    from flwr.common import NDArrays, Scalar
except ImportError:
    fl = None  # type: ignore

from app.services.federated.model import (
    PhishingNet,
    create_model,
    get_model_parameters,
    set_model_parameters,
)
from app.services.federated.feature_extractor import FederatedFeatureExtractor
from app.services.federated.data_partitioner import FEDERATED_DATA_DIR

logger = logging.getLogger(__name__)

DEVICE = torch.device("cpu") if torch is not None else "cpu"


class LocalTrainer:
    """Handles local training logic, reusable by both Flower client and standalone training."""

    def __init__(
        self,
        model: PhishingNet,
        train_features: np.ndarray,
        train_labels: np.ndarray,
        val_features: np.ndarray,
        val_labels: np.ndarray,
        learning_rate: float = 0.001,
        batch_size: int = 32,
        proximal_mu: float = 0.0,
    ):
        self.model = model.to(DEVICE)
        self.criterion = nn.BCELoss()
        self.optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate)
        self.batch_size = batch_size
        self.proximal_mu = proximal_mu

        # Prepare data loaders
        self.train_loader = self._make_loader(train_features, train_labels, shuffle=True)
        self.val_loader = self._make_loader(val_features, val_labels, shuffle=False)

        # Store global parameters for FedProx proximal term
        self._global_params: Optional[list[torch.Tensor]] = None

    def _make_loader(self, features: np.ndarray, labels: np.ndarray, shuffle: bool) -> DataLoader:
        X = torch.tensor(features, dtype=torch.float32)
        y = torch.tensor(labels, dtype=torch.float32)
        ds = TensorDataset(X, y)
        return DataLoader(ds, batch_size=self.batch_size, shuffle=shuffle, drop_last=False)

    def set_global_params(self, global_params: list[np.ndarray]):
        """Store the global model parameters for FedProx."""
        self._global_params = [torch.tensor(p, dtype=torch.float32).to(DEVICE) for p in global_params]

    def train_one_epoch(self) -> dict:
        """Train for one epoch. Returns loss and accuracy."""
        self.model.train()
        total_loss = 0.0
        correct = 0
        total = 0
        bytes_communicated = 0

        for X_batch, y_batch in self.train_loader:
            X_batch, y_batch = X_batch.to(DEVICE), y_batch.to(DEVICE)
            self.optimizer.zero_grad()
            outputs = self.model(X_batch)
            loss = self.criterion(outputs, y_batch)

            # FedProx proximal term: (mu/2) * ||w - w_global||^2
            if self.proximal_mu > 0.0 and self._global_params is not None:
                proximal_term = 0.0
                for local_p, global_p in zip(self.model.parameters(), self._global_params):
                    proximal_term += ((local_p - global_p) ** 2).sum()
                loss += (self.proximal_mu / 2.0) * proximal_term

            loss.backward()
            self.optimizer.step()

            total_loss += loss.item() * X_batch.size(0)
            predicted = (outputs > 0.5).float()
            correct += (predicted == y_batch).sum().item()
            total += X_batch.size(0)

        # Estimate communication overhead (parameter bytes)
        param_bytes = sum(p.nelement() * p.element_size() for p in self.model.parameters())
        bytes_communicated = param_bytes * 2  # send + receive

        return {
            "train_loss": total_loss / max(total, 1),
            "train_accuracy": correct / max(total, 1),
            "train_samples": total,
            "bytes_communicated": bytes_communicated,
        }

    def evaluate(self) -> dict:
        """Evaluate the model on validation data."""
        self.model.eval()
        total_loss = 0.0
        correct = 0
        total = 0
        tp = fp = fn = tn = 0

        with torch.no_grad():
            for X_batch, y_batch in self.val_loader:
                X_batch, y_batch = X_batch.to(DEVICE), y_batch.to(DEVICE)
                outputs = self.model(X_batch)
                loss = self.criterion(outputs, y_batch)
                total_loss += loss.item() * X_batch.size(0)
                predicted = (outputs > 0.5).float()
                correct += (predicted == y_batch).sum().item()
                total += X_batch.size(0)

                tp += ((predicted == 1) & (y_batch == 1)).sum().item()
                fp += ((predicted == 1) & (y_batch == 0)).sum().item()
                fn += ((predicted == 0) & (y_batch == 1)).sum().item()
                tn += ((predicted == 0) & (y_batch == 0)).sum().item()

        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)
        f1 = 2 * precision * recall / max(precision + recall, 1e-8)

        return {
            "val_loss": total_loss / max(total, 1),
            "val_accuracy": correct / max(total, 1),
            "val_samples": total,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
        }


def load_client_data(
    org_name: str, data_type: str = "email"
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Load train/val/test CSVs for a given organisation."""
    org_dir = FEDERATED_DATA_DIR / org_name
    train_df = pd.read_csv(org_dir / f"{data_type}_train.csv")
    val_path = org_dir / f"{data_type}_val.csv"
    test_path = org_dir / f"{data_type}_test.csv"
    val_df = pd.read_csv(val_path) if val_path.exists() and val_path.stat().st_size > 10 else pd.DataFrame()
    test_df = pd.read_csv(test_path) if test_path.exists() and test_path.stat().st_size > 10 else pd.DataFrame()
    return train_df, val_df, test_df


def create_flower_client(
    org_name: str,
    model: PhishingNet,
    train_features: np.ndarray,
    train_labels: np.ndarray,
    val_features: np.ndarray,
    val_labels: np.ndarray,
    epochs_per_round: int = 3,
    learning_rate: float = 0.001,
    batch_size: int = 32,
    proximal_mu: float = 0.0,
):
    """Create a Flower NumPyClient for a given organisation."""
    if fl is None:
        raise ImportError("Flower (flwr) is not installed")

    trainer = LocalTrainer(
        model=model,
        train_features=train_features,
        train_labels=train_labels,
        val_features=val_features,
        val_labels=val_labels,
        learning_rate=learning_rate,
        batch_size=batch_size,
        proximal_mu=proximal_mu,
    )

    class PhishGuardFlowerClient(fl.client.NumPyClient):
        """Flower client implementation for one organisation."""

        def get_parameters(self, config: dict) -> NDArrays:
            return get_model_parameters(model)

        def fit(self, parameters: NDArrays, config: dict) -> tuple[NDArrays, int, dict]:
            set_model_parameters(model, parameters)
            if proximal_mu > 0.0:
                trainer.set_global_params(parameters)

            metrics = {}
            for epoch in range(epochs_per_round):
                epoch_metrics = trainer.train_one_epoch()
                metrics = epoch_metrics

            return (
                get_model_parameters(model),
                len(train_features),
                {
                    "org_name": org_name,
                    "train_loss": float(metrics.get("train_loss", 0)),
                    "train_accuracy": float(metrics.get("train_accuracy", 0)),
                    "bytes_communicated": int(metrics.get("bytes_communicated", 0)),
                },
            )

        def evaluate(self, parameters: NDArrays, config: dict) -> tuple[float, int, dict]:
            set_model_parameters(model, parameters)
            eval_metrics = trainer.evaluate()
            return (
                float(eval_metrics["val_loss"]),
                len(val_features),
                {
                    "org_name": org_name,
                    "val_accuracy": float(eval_metrics["val_accuracy"]),
                    "precision": float(eval_metrics["precision"]),
                    "recall": float(eval_metrics["recall"]),
                    "f1_score": float(eval_metrics["f1_score"]),
                },
            )

    return PhishGuardFlowerClient()

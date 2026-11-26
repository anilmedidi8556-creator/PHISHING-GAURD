"""
Federated Learning — PyTorch Model Definition
A shared neural network classifier for phishing/URL detection.
"""

import logging
from collections import OrderedDict
from typing import Optional

import numpy as np
import torch
import torch.nn as nn

logger = logging.getLogger(__name__)

# Default architecture constants
DEFAULT_INPUT_DIM = 123  # 100 TF-IDF + 23 hand-crafted features
DEFAULT_HIDDEN_DIMS = [256, 128, 64]
DEFAULT_DROPOUT = 0.3


class PhishingNet(nn.Module):
    """
    Multi-layer feedforward classifier for federated phishing detection.

    Architecture:
        Input → FC(256) → BatchNorm → ReLU → Dropout(0.3)
              → FC(128) → BatchNorm → ReLU → Dropout(0.3)
              → FC(64)  → BatchNorm → ReLU → Dropout(0.3)
              → FC(1)   → Sigmoid
    """

    def __init__(
        self,
        input_dim: int = DEFAULT_INPUT_DIM,
        hidden_dims: Optional[list[int]] = None,
        dropout: float = DEFAULT_DROPOUT,
    ):
        super().__init__()
        self.input_dim = input_dim
        hidden_dims = hidden_dims or DEFAULT_HIDDEN_DIMS

        layers = []
        prev_dim = input_dim
        for i, h_dim in enumerate(hidden_dims):
            layers.append((f"fc{i}", nn.Linear(prev_dim, h_dim)))
            layers.append((f"ln{i}", nn.LayerNorm(h_dim)))
            layers.append((f"relu{i}", nn.ReLU()))
            layers.append((f"drop{i}", nn.Dropout(dropout)))
            prev_dim = h_dim

        layers.append(("output", nn.Linear(prev_dim, 1)))
        layers.append(("sigmoid", nn.Sigmoid()))

        self.network = nn.Sequential(OrderedDict(layers))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.network(x).squeeze(-1)


def get_model_parameters(model: PhishingNet) -> list[np.ndarray]:
    """Extract model parameters as a list of NumPy arrays (for Flower)."""
    return [p.detach().cpu().numpy() for p in model.parameters()]


def set_model_parameters(model: PhishingNet, parameters: list[np.ndarray]) -> None:
    """Set model parameters from a list of NumPy arrays (from Flower)."""
    with torch.no_grad():
        for p, new_val in zip(model.parameters(), parameters):
            p.copy_(torch.tensor(new_val, dtype=p.dtype, device=p.device))


def create_model(input_dim: int = DEFAULT_INPUT_DIM) -> PhishingNet:
    """Create a new PhishingNet model."""
    model = PhishingNet(input_dim=input_dim)
    logger.info(
        "Created PhishingNet: input=%d, params=%d",
        input_dim,
        sum(p.numel() for p in model.parameters()),
    )
    return model

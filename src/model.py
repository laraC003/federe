"""PyTorch MLP model, loss, optimizer, and Flower parameter utilities for IDS."""

from __future__ import annotations

from collections import OrderedDict
from typing import List, Optional, Sequence, Union

import numpy as np
import torch
import torch.nn as nn


class IDSMLP(nn.Module):
    """Binary classification MLP for Intrusion Detection Systems.

    Default architecture:
        Input -> 64 (ReLU) -> 32 (ReLU) -> 1 (raw logit)
    """

    def __init__(
        self,
        input_dim: int,
        hidden_dims: Sequence[int] = (64, 32),
    ) -> None:
        super().__init__()
        if input_dim <= 0:
            raise ValueError(f"input_dim must be positive, got {input_dim}")
        if not hidden_dims:
            raise ValueError("hidden_dims must contain at least one layer size")

        layers: List[nn.Module] = []
        in_features = input_dim
        for hidden_dim in hidden_dims:
            if hidden_dim <= 0:
                raise ValueError(f"hidden_dim must be positive, got {hidden_dim}")
            layers.append(nn.Linear(in_features, hidden_dim))
            layers.append(nn.ReLU())
            in_features = hidden_dim

        # Output layer produces a single raw logit for BCEWithLogitsLoss
        layers.append(nn.Linear(in_features, 1))
        self.network = nn.Sequential(*layers)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """Compute raw binary classification logits of shape (batch_size, 1)."""
        return self.network(x)


# Convenience alias
MLP = IDSMLP


def build_model(
    input_dim: int,
    hidden_dims: Sequence[int] = (64, 32),
    device: Optional[Union[torch.device, str]] = None,
) -> IDSMLP:
    """Instantiate the IDSMLP model and optionally move it to a target device."""
    model = IDSMLP(input_dim=input_dim, hidden_dims=hidden_dims)
    if device is not None:
        model = model.to(device)
    return model


def get_criterion(
    pos_weight: Optional[torch.Tensor] = None,
) -> nn.BCEWithLogitsLoss:
    """Return the binary cross-entropy with logits loss function."""
    return nn.BCEWithLogitsLoss(pos_weight=pos_weight)


def get_optimizer(
    model: nn.Module,
    lr: float = 0.001,
) -> torch.optim.Adam:
    """Return the Adam optimizer configured for the given model."""
    return torch.optim.Adam(model.parameters(), lr=lr)


def get_model_parameters(model: nn.Module) -> List[np.ndarray]:
    """Extract model weights as a list of NumPy arrays for Flower FL."""
    return [val.detach().cpu().numpy() for _, val in model.state_dict().items()]


def set_model_parameters(
    model: nn.Module,
    parameters: Sequence[np.ndarray],
) -> None:
    """Load a sequence of NumPy weight arrays into the PyTorch model."""
    state_keys = list(model.state_dict().keys())
    if len(state_keys) != len(parameters):
        raise ValueError(
            f"Parameter count mismatch: expected {len(state_keys)}, got {len(parameters)}"
        )
    params_dict = zip(state_keys, parameters)
    state_dict = OrderedDict(
        {key: torch.as_tensor(value, dtype=model.state_dict()[key].dtype) for key, value in params_dict}
    )
    model.load_state_dict(state_dict, strict=True)

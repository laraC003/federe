"""Byzantine-robust aggregation defenses for Flower Federated Learning (Phase 4 / E6).

Implements:
- ``CoordinateWiseMedian``: Replaces sample-weighted mean (FedAvg) with the
  coordinate-wise median across all participating client weight tensors.
  With 4 clients (1 malicious, 3 honest), each parameter's median averages only
  the two middle order statistics, discarding extreme poisoned deviations.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple, Union

import numpy as np
from flwr.common import (
    FitRes,
    NDArrays,
    Parameters,
    Scalar,
    ndarrays_to_parameters,
    parameters_to_ndarrays,
)
from flwr.server.client_proxy import ClientProxy
from flwr.server.strategy import FedAvg


def aggregate_coordinate_wise_median(weights_list: List[NDArrays]) -> NDArrays:
    """Compute element-wise median across client weight lists layer by layer."""
    if not weights_list:
        raise ValueError("weights_list must not be empty")

    num_layers = len(weights_list[0])
    aggregated: NDArrays = []
    for layer_idx in range(num_layers):
        layer_stack = np.stack(
            [client_weights[layer_idx] for client_weights in weights_list],
            axis=0,
        )
        median_layer = np.median(layer_stack, axis=0).astype(
            weights_list[0][layer_idx].dtype,
            copy=False,
        )
        aggregated.append(median_layer)
    return aggregated


class CoordinateWiseMedian(FedAvg):
    """Flower Strategy using Coordinate-wise Median aggregation for poisoning resilience."""

    def aggregate_fit(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, FitRes]],
        failures: List[Union[Tuple[ClientProxy, FitRes], BaseException]],
    ) -> Tuple[Optional[Parameters], Dict[str, Scalar]]:
        """Aggregate model parameters using element-wise median across clients."""
        if not results:
            return None, {}
        if not self.accept_failures and failures:
            return None, {}

        weights_list: List[NDArrays] = [
            parameters_to_ndarrays(fit_res.parameters) for _, fit_res in results
        ]
        aggregated_ndarrays = aggregate_coordinate_wise_median(weights_list)
        parameters_aggregated = ndarrays_to_parameters(aggregated_ndarrays)

        # Compute L2 distances of each client model from the aggregated median (for audit logging)
        flat_median = np.concatenate([arr.reshape(-1) for arr in aggregated_ndarrays])
        dist_parts: List[str] = []
        for (_, fit_res), client_weights in zip(results, weights_list):
            flat_client = np.concatenate([arr.reshape(-1) for arr in client_weights])
            l2_dist = float(np.linalg.norm(flat_client - flat_median))
            cid = fit_res.metrics.get("client_id", "?")
            dist_parts.append(f"c{cid}:{l2_dist:.4f}")
        print(
            f"[Defense:Median] Round {server_round:02d} | aggregated {len(results)} clients | "
            f"L2_dist_to_median=({', '.join(dist_parts)})",
            flush=True,
        )

        metrics_aggregated: Dict[str, Scalar] = {}
        if self.fit_metrics_aggregation_fn:
            fit_metrics = [(res.num_examples, res.metrics) for _, res in results]
            metrics_aggregated = self.fit_metrics_aggregation_fn(fit_metrics)

        return parameters_aggregated, metrics_aggregated

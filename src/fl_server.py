"""Flower 1.44.0 Federated Learning Coordinator Server (real gRPC sockets).

Responsibilities:
- Runs an independent gRPC coordinator server via ``flwr.server.start_server``.
- Loads server-only ``val`` and ``test`` sets from ``data/processed/`` (never distributed).
- Initializes deterministic global MLP weights from ``--seed``.
- Executes ``--rounds`` rounds of Federated Learning (FedAvg by default) across 4 clients.
- Evaluates the global model on server-side ``val`` and ``test`` sets after every round,
  recording Accuracy, Precision, Attack Recall, F1, FPR, and Confusion Matrix counts.
- Persists per-round CSV, summary JSON/CSV, final model weights, and test Confusion Matrix
  under ``results/`` using ``--output-prefix``.
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

import flwr as fl
import numpy as np
import torch
import yaml
from flwr.common import Metrics, ndarrays_to_parameters
from flwr.server import ServerConfig
from flwr.server.strategy import FedAvg, Strategy
from torch.utils.data import DataLoader, TensorDataset

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.defenses import CoordinateWiseMedian
from src.fl_auth import start_authenticated_tls_server
from src.metrics import (
    compute_metrics_from_logits,
    logits_to_predictions,
    save_confusion_matrix,
    save_metrics,
)
from src.model import (
    build_model,
    get_criterion,
    get_model_parameters,
    set_model_parameters,
)


def load_experiment_config(config_path: Union[str, Path]) -> dict:
    """Load YAML experiment configuration without importing pandas/sklearn."""
    with Path(config_path).open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_processed_split(
    split_name: str,
    processed_dir: Union[str, Path],
) -> Tuple[np.ndarray, np.ndarray]:
    """Load preprocessed (X float32, y float32) arrays directly from .npz."""
    npz_path = Path(processed_dir) / f"{split_name}.npz"
    if not npz_path.exists():
        raise FileNotFoundError(
            f"Processed split not found: {npz_path}. Run `python src/data_prep.py` first."
        )
    data = np.load(npz_path, allow_pickle=True)
    return data["X"].astype(np.float32), data["y"].astype(np.float32)


def set_seed(seed: int) -> None:
    """Fix RNG seeds for reproducible global model initialization."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


@torch.no_grad()
def evaluate_global_model(
    model: torch.nn.Module,
    loader: DataLoader,
    criterion: torch.nn.Module,
    device: torch.device,
) -> Tuple[float, np.ndarray, np.ndarray]:
    """Compute sample-weighted loss and collect ground-truth labels & raw logits."""
    model.eval()
    total_loss = 0.0
    total_samples = 0
    all_targets: List[np.ndarray] = []
    all_logits: List[np.ndarray] = []

    for X_batch, y_batch in loader:
        X_batch = X_batch.to(device)
        y_batch = y_batch.to(device)
        logits = model(X_batch)
        loss = criterion(logits, y_batch)

        bs = X_batch.size(0)
        total_loss += float(loss.item()) * bs
        total_samples += bs

        all_targets.append(y_batch.detach().cpu().numpy().reshape(-1))
        all_logits.append(logits.detach().cpu().numpy().reshape(-1))

    avg_loss = total_loss / total_samples if total_samples > 0 else 0.0
    return avg_loss, np.concatenate(all_targets), np.concatenate(all_logits)


def weighted_fit_metrics(metrics: List[Tuple[int, Metrics]]) -> Metrics:
    """Sample-weighted aggregation of client training metrics reported after fit()."""
    total_examples = sum(num_examples for num_examples, _ in metrics)
    if total_examples == 0:
        return {}
    weighted_loss = (
        sum(num_examples * float(m.get("train_loss", 0.0)) for num_examples, m in metrics)
        / total_examples
    )
    return {"train_loss": float(weighted_loss)}


def load_server_tls_certificates(
    certs_dir: Path,
    ca_cert_path: Optional[Path] = None,
    server_cert_path: Optional[Path] = None,
    server_key_path: Optional[Path] = None,
) -> Tuple[bytes, bytes, bytes]:
    """Load (ca_cert, server_cert, server_key) bytes for strict TLS 1.2/1.3."""
    ca_path = ca_cert_path or (certs_dir / "ca.crt")
    cert_path = server_cert_path or (certs_dir / "server.crt")
    key_path = server_key_path or (certs_dir / "server.key")

    missing = [str(p) for p in (ca_path, cert_path, key_path) if not p.exists()]
    if missing:
        raise FileNotFoundError(
            "TLS enabled (--tls), but required certificate files are missing: "
            + ", ".join(missing)
        )
    return ca_path.read_bytes(), cert_path.read_bytes(), key_path.read_bytes()


def save_rounds_csv(rows: List[Dict[str, Union[int, float]]], save_path: Path) -> Path:
    """Write per-round server evaluation history to CSV."""
    save_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "round",
        "elapsed_sec",
        "train_loss",
        "val_loss",
        "val_accuracy",
        "val_precision",
        "val_attack_recall",
        "val_f1",
        "val_fpr",
        "test_loss",
        "test_accuracy",
        "test_precision",
        "test_attack_recall",
        "test_f1",
        "test_fpr",
        "tn",
        "fp",
        "fn",
        "tp",
    ]
    with save_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
    return save_path


def save_summary_csv(summary: Dict[str, Union[int, float, str, bool]], save_path: Path) -> Path:
    """Write final experiment summary as a single-row CSV."""
    save_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(summary.keys())
    with save_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerow(summary)
    return save_path


def build_strategy(
    strategy_name: str,
    num_clients: int,
    initial_parameters: fl.common.Parameters,
    evaluate_fn,
    on_fit_config_fn,
) -> Strategy:
    """Instantiate the requested Flower aggregation strategy ('fedavg' or 'median')."""
    name = strategy_name.strip().lower()
    common_kwargs = dict(
        fraction_fit=1.0,
        fraction_evaluate=0.0,
        min_fit_clients=num_clients,
        min_evaluate_clients=0,
        min_available_clients=num_clients,
        initial_parameters=initial_parameters,
        evaluate_fn=evaluate_fn,
        on_fit_config_fn=on_fit_config_fn,
        fit_metrics_aggregation_fn=weighted_fit_metrics,
    )
    if name == "fedavg":
        return FedAvg(**common_kwargs)
    if name in {"median", "coordinate_wise_median", "cw_median"}:
        return CoordinateWiseMedian(**common_kwargs)
    raise ValueError(
        f"Unsupported strategy '{strategy_name}'. Supported: ['fedavg', 'median']"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Flower 1.44.0 FL-IDS Coordinator Server (real gRPC sockets)"
    )
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Bind host address")
    parser.add_argument("--port", type=int, default=8080, help="Bind port")
    parser.add_argument("--rounds", type=int, default=10, help="Number of FL rounds")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument("--strategy", type=str, default="fedavg", help="Aggregation strategy")
    parser.add_argument(
        "--output-prefix",
        type=str,
        default="e2_iid_unencrypted",
        help="Prefix for output artifacts saved under results/",
    )
    parser.add_argument("--tls", action="store_true", help="Enable TLS on server gRPC socket")
    parser.add_argument(
        "--num-clients", type=int, default=4, help="Expected number of participating clients"
    )
    parser.add_argument(
        "--certs-dir",
        type=str,
        default=None,
        help="Directory containing ca.crt, server.crt, server.key, authorized_keys.txt when --tls is set",
    )
    parser.add_argument("--ca-cert", type=str, default=None, help="Override path to CA certificate")
    parser.add_argument(
        "--server-cert", type=str, default=None, help="Override path to server TLS certificate"
    )
    parser.add_argument(
        "--server-key", type=str, default=None, help="Override path to server TLS private key"
    )
    parser.add_argument(
        "--authorized-keys",
        type=str,
        default=None,
        help="Path to authorized_keys.txt for ECDSA client authentication",
    )
    parser.add_argument(
        "--auth-log",
        type=str,
        default=None,
        help="Optional file path to append [ServerAuth] ALLOW/DENY audit entries",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=str(PROJECT_ROOT / "config" / "experiment_config.yaml"),
        help="Path to experiment_config.yaml",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    cfg = load_experiment_config(args.config)

    batch_size = int(cfg["training"]["batch_size"])
    hidden_dims = tuple(int(h) for h in cfg["model"]["hidden_dims"])
    processed_dir = PROJECT_ROOT / cfg["paths"]["processed_data_dir"]
    results_dir = PROJECT_ROOT / cfg["paths"]["results_dir"]
    certs_dir = Path(args.certs_dir) if args.certs_dir else (PROJECT_ROOT / cfg["paths"]["certs_dir"])
    results_dir.mkdir(parents=True, exist_ok=True)

    # Server-only datasets: val and test are NEVER distributed to clients
    X_val, y_val = load_processed_split("val", processed_dir)
    X_test, y_test = load_processed_split("test", processed_dir)
    input_dim = int(X_val.shape[1])

    val_loader = DataLoader(
        TensorDataset(torch.from_numpy(X_val), torch.from_numpy(y_val).unsqueeze(1)),
        batch_size=batch_size,
        shuffle=False,
    )
    test_loader = DataLoader(
        TensorDataset(torch.from_numpy(X_test), torch.from_numpy(y_test).unsqueeze(1)),
        batch_size=batch_size,
        shuffle=False,
    )

    set_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    eval_model = build_model(input_dim=input_dim, hidden_dims=hidden_dims, device=device)
    criterion = get_criterion()
    initial_ndarrays = get_model_parameters(eval_model)
    initial_parameters = ndarrays_to_parameters(initial_ndarrays)

    round_records: List[Dict[str, Union[int, float]]] = []
    final_state: Dict[str, object] = {}
    start_time = time.perf_counter()

    def on_fit_config_fn(server_round: int) -> Dict[str, Union[int, float, str]]:
        return {
            "server_round": server_round,
            "seed": args.seed,
            "lr": float(cfg["training"]["lr"]),
            "batch_size": batch_size,
        }

    def evaluate_fn(
        server_round: int,
        parameters: fl.common.NDArrays,
        config: Dict[str, fl.common.Scalar],
    ) -> Optional[Tuple[float, Dict[str, fl.common.Scalar]]]:
        del config
        set_model_parameters(eval_model, parameters)

        val_loss, val_y_true, val_logits = evaluate_global_model(
            eval_model, val_loader, criterion, device
        )
        val_m = compute_metrics_from_logits(val_y_true, val_logits)

        test_loss, test_y_true, test_logits = evaluate_global_model(
            eval_model, test_loader, criterion, device
        )
        test_m = compute_metrics_from_logits(test_y_true, test_logits)
        elapsed = time.perf_counter() - start_time

        record: Dict[str, Union[int, float]] = {
            "round": int(server_round),
            "elapsed_sec": round(elapsed, 4),
            "val_loss": float(val_loss),
            "val_accuracy": float(val_m["accuracy"]),
            "val_precision": float(val_m["precision"]),
            "val_attack_recall": float(val_m["attack_recall"]),
            "val_f1": float(val_m["f1"]),
            "val_fpr": float(val_m["fpr"]),
            "test_loss": float(test_loss),
            "test_accuracy": float(test_m["accuracy"]),
            "test_precision": float(test_m["precision"]),
            "test_attack_recall": float(test_m["attack_recall"]),
            "test_f1": float(test_m["f1"]),
            "test_fpr": float(test_m["fpr"]),
            "tn": int(test_m["tn"]),
            "fp": int(test_m["fp"]),
            "fn": int(test_m["fn"]),
            "tp": int(test_m["tp"]),
        }
        round_records.append(record)

        final_state["parameters"] = [np.array(p, copy=True) for p in parameters]
        final_state["test_y_true"] = test_y_true
        final_state["test_preds"] = logits_to_predictions(test_logits)

        print(
            f"[Server] Round {server_round:02d}/{args.rounds:02d} | "
            f"val_loss={val_loss:.6f} val_f1={val_m['f1']:.4f} | "
            f"test_loss={test_loss:.6f} acc={test_m['accuracy']:.4f} "
            f"prec={test_m['precision']:.4f} recall={test_m['attack_recall']:.4f} "
            f"f1={test_m['f1']:.4f} fpr={test_m['fpr']:.4f} | t={elapsed:.2f}s",
            flush=True,
        )

        return float(test_loss), {
            "accuracy": float(test_m["accuracy"]),
            "precision": float(test_m["precision"]),
            "attack_recall": float(test_m["attack_recall"]),
            "f1": float(test_m["f1"]),
            "fpr": float(test_m["fpr"]),
            "val_loss": float(val_loss),
            "val_f1": float(val_m["f1"]),
        }

    strategy = build_strategy(
        strategy_name=args.strategy,
        num_clients=args.num_clients,
        initial_parameters=initial_parameters,
        evaluate_fn=evaluate_fn,
        on_fit_config_fn=on_fit_config_fn,
    )

    server_address = f"{args.host}:{args.port}"

    print(
        f"[Server] Starting Flower {fl.__version__} gRPC server at {server_address} | "
        f"rounds={args.rounds}, clients={args.num_clients}, seed={args.seed}, "
        f"strategy={args.strategy}, tls={args.tls}, output_prefix={args.output_prefix}",
        flush=True,
    )

    if args.tls:
        certificates = load_server_tls_certificates(
            certs_dir=certs_dir,
            ca_cert_path=Path(args.ca_cert) if args.ca_cert else None,
            server_cert_path=Path(args.server_cert) if args.server_cert else None,
            server_key_path=Path(args.server_key) if args.server_key else None,
        )
        authorized_keys_path = (
            Path(args.authorized_keys)
            if args.authorized_keys
            else (certs_dir / "authorized_keys.txt")
        )
        history = start_authenticated_tls_server(
            server_address=server_address,
            config=ServerConfig(num_rounds=args.rounds),
            strategy=strategy,
            certificates=certificates,
            authorized_keys_path=authorized_keys_path,
            auth_log_path=Path(args.auth_log) if args.auth_log else None,
        )
    else:
        history = fl.server.start_server(
            server_address=server_address,
            config=ServerConfig(num_rounds=args.rounds),
            strategy=strategy,
            certificates=None,
        )
    total_time = time.perf_counter() - start_time

    if not round_records:
        raise RuntimeError("No evaluation rounds were recorded by the server.")

    # Extract per-round aggregated client training loss if reported
    fit_train_losses = {
        int(rnd): float(val)
        for rnd, val in history.metrics_distributed_fit.get("train_loss", [])
    }
    for row in round_records:
        rnd = int(row["round"])
        if rnd in fit_train_losses:
            row["train_loss"] = fit_train_losses[rnd]

    # Persist final global model weights
    if "parameters" in final_state:
        set_model_parameters(eval_model, final_state["parameters"])  # type: ignore[arg-type]
    model_path = results_dir / f"{args.output_prefix}_model.pt"
    torch.save(
        {
            "output_prefix": args.output_prefix,
            "strategy": args.strategy,
            "seed": args.seed,
            "rounds": args.rounds,
            "num_clients": args.num_clients,
            "tls": args.tls,
            "input_dim": input_dim,
            "hidden_dims": list(hidden_dims),
            "total_time_sec": total_time,
            "model_state_dict": eval_model.state_dict(),
        },
        model_path,
    )

    final_row = round_records[-1]
    summary: Dict[str, Union[int, float, str, bool]] = {
        "experiment": args.output_prefix,
        "strategy": args.strategy,
        "seed": args.seed,
        "rounds": args.rounds,
        "num_clients": args.num_clients,
        "tls": args.tls,
        "total_time_sec": round(total_time, 4),
        "final_val_loss": round(float(final_row["val_loss"]), 6),
        "final_test_loss": round(float(final_row["test_loss"]), 6),
        "accuracy": float(final_row["test_accuracy"]),
        "precision": float(final_row["test_precision"]),
        "attack_recall": float(final_row["test_attack_recall"]),
        "f1": float(final_row["test_f1"]),
        "fpr": float(final_row["test_fpr"]),
        "tn": int(final_row["tn"]),
        "fp": int(final_row["fp"]),
        "fn": int(final_row["fn"]),
        "tp": int(final_row["tp"]),
    }

    rounds_csv_path = save_rounds_csv(round_records, results_dir / f"{args.output_prefix}_rounds.csv")
    metrics_json_path = save_metrics(
        {"summary": summary, "rounds": round_records},
        results_dir / f"{args.output_prefix}_metrics.json",
    )
    metrics_csv_path = save_summary_csv(summary, results_dir / f"{args.output_prefix}_metrics.csv")
    cm_png_path = save_confusion_matrix(
        y_true=final_state["test_y_true"],  # type: ignore[arg-type]
        y_pred=final_state["test_preds"],  # type: ignore[arg-type]
        save_path=results_dir / f"{args.output_prefix}_confusion_matrix.png",
        title=f"{args.output_prefix} - Test Confusion Matrix (seed={args.seed})",
        save_csv=True,
    )

    print("\n=== Federated Server Final Test Summary ===", flush=True)
    print(f"Experiment          : {args.output_prefix}", flush=True)
    print(f"Total FL Time       : {total_time:.2f} s", flush=True)
    print(f"Test Loss           : {summary['final_test_loss']:.6f}", flush=True)
    print(f"Accuracy            : {summary['accuracy']:.6f}", flush=True)
    print(f"Precision           : {summary['precision']:.6f}", flush=True)
    print(f"Attack Recall (TPR) : {summary['attack_recall']:.6f}", flush=True)
    print(f"F1-score            : {summary['f1']:.6f}", flush=True)
    print(f"FPR                 : {summary['fpr']:.6f}", flush=True)
    print(
        f"Confusion Matrix    : TN={summary['tn']}, FP={summary['fp']}, "
        f"FN={summary['fn']}, TP={summary['tp']}",
        flush=True,
    )
    print(f"Saved model weights : {model_path}", flush=True)
    print(f"Saved rounds CSV    : {rounds_csv_path}", flush=True)
    print(f"Saved metrics JSON  : {metrics_json_path}", flush=True)
    print(f"Saved metrics CSV   : {metrics_csv_path}", flush=True)
    print(f"Saved CM image      : {cm_png_path}", flush=True)


if __name__ == "__main__":
    main()

"""Experiment E1: Centralized MLP training & evaluation on CICIoT2023.

Uses:
- ``config/experiment_config.yaml``
- ``src/model.py`` (IDSMLP: Input -> 64 ReLU -> 32 ReLU -> 1 logit, BCEWithLogitsLoss, Adam)
- ``src/metrics.py`` (Accuracy, Precision, Attack Recall, F1, FPR, Confusion Matrix)
- Preprocessed train/val/test splits from ``data/processed/``
"""

from __future__ import annotations

import csv
import random
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple, Union

import numpy as np
import torch
from torch.utils.data import DataLoader, TensorDataset

# Allow running both via `python src/centralized_train.py` and `python -m src.centralized_train`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.data_prep import load_experiment_config, load_processed_split, prepare_datasets
from src.metrics import compute_metrics_from_logits, save_confusion_matrix, save_metrics
from src.model import build_model, get_criterion, get_optimizer


def set_seed(seed: int) -> None:
    """Fix all RNG seeds for reproducibility."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


@torch.no_grad()
def evaluate_model(
    model: torch.nn.Module,
    loader: DataLoader,
    criterion: torch.nn.Module,
    device: torch.device,
) -> Tuple[float, np.ndarray, np.ndarray]:
    """Evaluate model loss and collect all ground-truth labels and raw logits."""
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

        batch_size = X_batch.size(0)
        total_loss += float(loss.item()) * batch_size
        total_samples += batch_size

        all_targets.append(y_batch.detach().cpu().numpy().reshape(-1))
        all_logits.append(logits.detach().cpu().numpy().reshape(-1))

    avg_loss = total_loss / total_samples if total_samples > 0 else 0.0
    y_true = np.concatenate(all_targets)
    y_logits = np.concatenate(all_logits)
    return avg_loss, y_true, y_logits


def train_one_epoch(
    model: torch.nn.Module,
    loader: DataLoader,
    criterion: torch.nn.Module,
    optimizer: torch.optim.Optimizer,
    device: torch.device,
) -> float:
    """Run one full training epoch and return sample-weighted average loss."""
    model.train()
    total_loss = 0.0
    total_samples = 0

    for X_batch, y_batch in loader:
        X_batch = X_batch.to(device)
        y_batch = y_batch.to(device)

        optimizer.zero_grad()
        logits = model(X_batch)
        loss = criterion(logits, y_batch)
        loss.backward()
        optimizer.step()

        batch_size = X_batch.size(0)
        total_loss += float(loss.item()) * batch_size
        total_samples += batch_size

    return total_loss / total_samples if total_samples > 0 else 0.0


def save_history_csv(history: List[Dict[str, Union[int, float]]], save_path: Path) -> Path:
    """Save per-epoch training & validation history to CSV."""
    save_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "epoch",
        "train_loss",
        "val_loss",
        "val_accuracy",
        "val_precision",
        "val_attack_recall",
        "val_f1",
        "val_fpr",
        "epoch_time_sec",
    ]
    with save_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in history:
            writer.writerow({k: row[k] for k in fieldnames})
    return save_path


def save_metrics_csv(metrics: Dict[str, Union[int, float, str]], save_path: Path) -> Path:
    """Save flat test metrics dictionary as a single-row CSV."""
    save_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(metrics.keys())
    with save_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerow(metrics)
    return save_path


def save_loss_curve(history: List[Dict[str, Union[int, float]]], save_path: Path) -> Path:
    """Save train vs. validation loss curve plot."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    epochs = [row["epoch"] for row in history]
    train_losses = [row["train_loss"] for row in history]
    val_losses = [row["val_loss"] for row in history]

    save_path.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.plot(epochs, train_losses, marker="o", label="Train Loss")
    ax.plot(epochs, val_losses, marker="s", label="Validation Loss")
    ax.set_xlabel("Epoch")
    ax.set_ylabel("BCEWithLogitsLoss")
    ax.set_title("E1 Centralized Training & Validation Loss")
    ax.set_xticks(epochs)
    ax.grid(True, linestyle="--", alpha=0.5)
    ax.legend()
    fig.tight_layout()
    fig.savefig(save_path, dpi=200)
    plt.close(fig)
    return save_path


def run_centralized_experiment(
    config_path: Union[str, Path] = PROJECT_ROOT / "config" / "experiment_config.yaml",
    seed: int = 42,
) -> Dict[str, Union[int, float, str]]:
    """Run Experiment E1 (centralized baseline) and persist weights, history, metrics, and CM."""
    cfg = load_experiment_config(config_path)
    lr = float(cfg["training"]["lr"])
    batch_size = int(cfg["training"]["batch_size"])
    epochs = int(cfg["training"]["centralized_epochs"])
    hidden_dims = tuple(int(h) for h in cfg["model"]["hidden_dims"])

    processed_dir = PROJECT_ROOT / cfg["paths"]["processed_data_dir"]
    results_dir = PROJECT_ROOT / cfg["paths"]["results_dir"]
    results_dir.mkdir(parents=True, exist_ok=True)

    # Ensure processed datasets exist
    if not (processed_dir / "train.npz").exists():
        prepare_datasets(
            raw_dir=PROJECT_ROOT / cfg["paths"]["raw_data_dir"],
            processed_dir=processed_dir,
            scaler_path=PROJECT_ROOT / cfg["paths"].get("scaler_params_path", "config/scaler_params.json"),
            seed=seed,
        )

    X_train, y_train = load_processed_split("train", processed_dir)
    X_val, y_val = load_processed_split("val", processed_dir)
    X_test, y_test = load_processed_split("test", processed_dir)

    set_seed(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    train_gen = torch.Generator()
    train_gen.manual_seed(seed)

    train_loader = DataLoader(
        TensorDataset(torch.from_numpy(X_train), torch.from_numpy(y_train).unsqueeze(1)),
        batch_size=batch_size,
        shuffle=True,
        generator=train_gen,
    )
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

    input_dim = int(X_train.shape[1])
    model = build_model(input_dim=input_dim, hidden_dims=hidden_dims, device=device)
    criterion = get_criterion()
    optimizer = get_optimizer(model, lr=lr)

    print(
        f"[E1 Centralized] Starting training on {device} | "
        f"seed={seed}, epochs={epochs}, lr={lr}, batch_size={batch_size}, input_dim={input_dim}"
    )

    history: List[Dict[str, Union[int, float]]] = []
    train_start = time.perf_counter()

    for epoch in range(1, epochs + 1):
        ep_start = time.perf_counter()
        train_loss = train_one_epoch(model, train_loader, criterion, optimizer, device)
        val_loss, val_y_true, val_logits = evaluate_model(model, val_loader, criterion, device)
        val_metrics = compute_metrics_from_logits(val_y_true, val_logits)
        ep_elapsed = time.perf_counter() - ep_start

        row: Dict[str, Union[int, float]] = {
            "epoch": epoch,
            "train_loss": train_loss,
            "val_loss": val_loss,
            "val_accuracy": float(val_metrics["accuracy"]),
            "val_precision": float(val_metrics["precision"]),
            "val_attack_recall": float(val_metrics["attack_recall"]),
            "val_f1": float(val_metrics["f1"]),
            "val_fpr": float(val_metrics["fpr"]),
            "epoch_time_sec": ep_elapsed,
        }
        history.append(row)
        print(
            f"Epoch {epoch:02d}/{epochs:02d} | "
            f"train_loss={train_loss:.6f} | val_loss={val_loss:.6f} | "
            f"val_acc={row['val_accuracy']:.4f} | val_f1={row['val_f1']:.4f} | "
            f"val_fpr={row['val_fpr']:.4f} | time={ep_elapsed:.2f}s"
        )

    total_train_time = time.perf_counter() - train_start

    # Save trained model weights
    model_path = results_dir / "e1_centralized_model.pt"
    torch.save(
        {
            "experiment": "E1",
            "seed": seed,
            "input_dim": input_dim,
            "hidden_dims": list(hidden_dims),
            "epochs": epochs,
            "lr": lr,
            "batch_size": batch_size,
            "total_training_time_sec": total_train_time,
            "model_state_dict": model.state_dict(),
        },
        model_path,
    )

    # Final evaluation on held-out test set (used ONLY once after training)
    test_loss, test_y_true, test_logits = evaluate_model(model, test_loader, criterion, device)
    test_metrics = compute_metrics_from_logits(test_y_true, test_logits)
    test_preds = (1.0 / (1.0 + np.exp(-np.clip(test_logits, -500.0, 500.0))) >= 0.5).astype(np.int64)

    summary_metrics: Dict[str, Union[int, float, str]] = {
        "experiment": "E1_centralized",
        "seed": seed,
        "epochs": epochs,
        "lr": lr,
        "batch_size": batch_size,
        "device": str(device),
        "total_training_time_sec": round(total_train_time, 4),
        "final_train_loss": round(float(history[-1]["train_loss"]), 6),
        "final_val_loss": round(float(history[-1]["val_loss"]), 6),
        "test_loss": round(float(test_loss), 6),
        "accuracy": float(test_metrics["accuracy"]),
        "precision": float(test_metrics["precision"]),
        "attack_recall": float(test_metrics["attack_recall"]),
        "f1": float(test_metrics["f1"]),
        "fpr": float(test_metrics["fpr"]),
        "tn": int(test_metrics["tn"]),
        "fp": int(test_metrics["fp"]),
        "fn": int(test_metrics["fn"]),
        "tp": int(test_metrics["tp"]),
    }

    # Save outputs
    history_csv_path = save_history_csv(history, results_dir / "e1_training_history.csv")
    metrics_json_path = save_metrics(
        {"summary": summary_metrics, "history": history},
        results_dir / "e1_metrics.json",
    )
    metrics_csv_path = save_metrics_csv(summary_metrics, results_dir / "e1_metrics.csv")
    cm_png_path = save_confusion_matrix(
        y_true=test_y_true,
        y_pred=test_preds,
        save_path=results_dir / "e1_confusion_matrix.png",
        title=f"E1 Centralized MLP - Test Confusion Matrix (seed={seed})",
        save_csv=True,
    )
    loss_curve_path = save_loss_curve(history, results_dir / "e1_loss_curve.png")

    print("\n=== E1 Centralized Test Results ===")
    print(f"Total Training Time : {total_train_time:.2f} s")
    print(f"Test Loss           : {test_loss:.6f}")
    print(f"Accuracy            : {summary_metrics['accuracy']:.6f}")
    print(f"Precision           : {summary_metrics['precision']:.6f}")
    print(f"Attack Recall (TPR) : {summary_metrics['attack_recall']:.6f}")
    print(f"F1-score            : {summary_metrics['f1']:.6f}")
    print(f"FPR                 : {summary_metrics['fpr']:.6f}")
    print(
        f"Confusion Matrix    : TN={summary_metrics['tn']}, FP={summary_metrics['fp']}, "
        f"FN={summary_metrics['fn']}, TP={summary_metrics['tp']}"
    )
    print(f"\nSaved model weights : {model_path}")
    print(f"Saved history CSV   : {history_csv_path}")
    print(f"Saved metrics JSON  : {metrics_json_path}")
    print(f"Saved metrics CSV   : {metrics_csv_path}")
    print(f"Saved CM image      : {cm_png_path}")
    print(f"Saved loss curve    : {loss_curve_path}")

    return summary_metrics


if __name__ == "__main__":
    run_centralized_experiment()

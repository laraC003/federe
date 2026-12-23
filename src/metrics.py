"""Evaluation metrics and Confusion Matrix persistence utilities for IDS."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, Sequence, Tuple, Union

import numpy as np

ArrayLike = Union[Sequence[float], Sequence[int], np.ndarray]


def _to_1d_binary_array(values: ArrayLike, name: str) -> np.ndarray:
    """Convert labels or predictions to a flat 1D integer NumPy array of {0, 1}."""
    arr = np.asarray(values).reshape(-1)
    if arr.size == 0:
        raise ValueError(f"{name} must not be empty")
    arr_int = arr.astype(np.int64)
    unique_vals = set(np.unique(arr_int).tolist())
    if not unique_vals.issubset({0, 1}):
        raise ValueError(f"{name} must contain only binary values {{0, 1}}, got {sorted(unique_vals)}")
    return arr_int


def logits_to_predictions(
    logits: ArrayLike,
    threshold: float = 0.5,
) -> np.ndarray:
    """Convert raw model logits to binary {0, 1} predictions via sigmoid."""
    arr = np.asarray(logits, dtype=np.float64).reshape(-1)
    clipped = np.clip(arr, -500.0, 500.0)
    probs = 1.0 / (1.0 + np.exp(-clipped))
    return (probs >= threshold).astype(np.int64)


def compute_confusion_matrix(
    y_true: ArrayLike,
    y_pred: ArrayLike,
) -> np.ndarray:
    """Compute binary 2x2 confusion matrix with labels [0 (Benign), 1 (Attack)].

    Returns:
        np.ndarray of shape (2, 2):
            [[TN, FP],
             [FN, TP]]
    """
    yt = _to_1d_binary_array(y_true, "y_true")
    yp = _to_1d_binary_array(y_pred, "y_pred")
    if yt.shape != yp.shape:
        raise ValueError(f"Shape mismatch: y_true {yt.shape} vs y_pred {yp.shape}")

    tn = int(np.sum((yt == 0) & (yp == 0)))
    fp = int(np.sum((yt == 0) & (yp == 1)))
    fn = int(np.sum((yt == 1) & (yp == 0)))
    tp = int(np.sum((yt == 1) & (yp == 1)))
    return np.array([[tn, fp], [fn, tp]], dtype=np.int64)


def compute_metrics(
    y_true: ArrayLike,
    y_pred: ArrayLike,
) -> Dict[str, Union[float, int]]:
    """Compute binary IDS classification metrics.

    Label convention:
        0 = Benign
        1 = Attack

    Returns a dictionary with:
        - accuracy: (TP + TN) / Total
        - precision: TP / (TP + FP)
        - attack_recall: TP / (TP + FN) (Attack detection rate / TPR)
        - f1: Harmonic mean of precision and attack_recall
        - fpr: FP / (FP + TN) (False Positive Rate)
        - tn, fp, fn, tp: Confusion matrix counts
    """
    cm = compute_confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    total = tn + fp + fn + tp
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    attack_recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        2.0 * precision * attack_recall / (precision + attack_recall)
        if (precision + attack_recall) > 0.0
        else 0.0
    )
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "accuracy": float(accuracy),
        "precision": float(precision),
        "attack_recall": float(attack_recall),
        "f1": float(f1),
        "fpr": float(fpr),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
    }


def compute_metrics_from_logits(
    y_true: ArrayLike,
    y_logits: ArrayLike,
    threshold: float = 0.5,
) -> Dict[str, Union[float, int]]:
    """Compute binary IDS metrics directly from raw logits."""
    y_pred = logits_to_predictions(y_logits, threshold=threshold)
    return compute_metrics(y_true, y_pred)


def save_confusion_matrix_csv(
    cm: np.ndarray,
    csv_path: Union[str, Path],
    class_names: Tuple[str, str] = ("Benign", "Attack"),
) -> Path:
    """Save a 2x2 confusion matrix to CSV."""
    output_path = Path(csv_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Actual \\ Predicted", f"Pred {class_names[0]} (0)", f"Pred {class_names[1]} (1)"])
        writer.writerow([f"Actual {class_names[0]} (0)", int(cm[0, 0]), int(cm[0, 1])])
        writer.writerow([f"Actual {class_names[1]} (1)", int(cm[1, 0]), int(cm[1, 1])])

    return output_path


def save_confusion_matrix(
    y_true: ArrayLike,
    y_pred: ArrayLike,
    save_path: Union[str, Path],
    title: str = "Confusion Matrix",
    class_names: Tuple[str, str] = ("Benign (0)", "Attack (1)"),
    save_csv: bool = True,
) -> Path:
    """Compute and save the binary confusion matrix as a PNG heatmap (and optional CSV).

    Args:
        y_true: Ground-truth binary labels (0=Benign, 1=Attack).
        y_pred: Predicted binary labels (0=Benign, 1=Attack).
        save_path: Destination image path (e.g., results/cm_seed42.png).
        title: Title rendered at the top of the plot.
        class_names: Display labels for classes (0, 1).
        save_csv: If True, also writes raw counts to a sibling .csv file.

    Returns:
        Path to the saved PNG image.
    """
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    cm = compute_confusion_matrix(y_true, y_pred)
    output_path = Path(save_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    row_sums = cm.sum(axis=1, keepdims=True)
    cm_percent = np.divide(
        cm.astype(np.float64),
        row_sums,
        out=np.zeros_like(cm, dtype=np.float64),
        where=row_sums != 0,
    ) * 100.0

    fig, ax = plt.subplots(figsize=(6.8, 5.2))
    im = ax.imshow(cm, interpolation="nearest", cmap=plt.cm.Blues)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)

    ax.set(
        xticks=[0, 1],
        yticks=[0, 1],
        xticklabels=list(class_names),
        yticklabels=list(class_names),
        ylabel="Actual Label",
        xlabel="Predicted Label",
    )
    ax.set_title(title, pad=12, fontsize=11)

    thresh = cm.max() / 2.0 if cm.max() > 0 else 0.5
    for i in range(2):
        for j in range(2):
            cell_text = f"{cm[i, j]:,}\n({cm_percent[i, j]:.2f}%)"
            ax.text(
                j,
                i,
                cell_text,
                ha="center",
                va="center",
                color="white" if cm[i, j] > thresh else "black",
                fontsize=11,
                fontweight="bold",
            )

    fig.tight_layout()
    fig.savefig(output_path, dpi=200)
    plt.close(fig)

    if save_csv:
        csv_path = output_path.with_suffix(".csv")
        save_confusion_matrix_csv(cm, csv_path, class_names=("Benign", "Attack"))

    return output_path


def save_metrics(
    metrics: Dict[str, Union[float, int]],
    save_path: Union[str, Path],
) -> Path:
    """Persist computed metrics dictionary to a formatted JSON file."""
    output_path = Path(save_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)
    return output_path

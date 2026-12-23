"""Automated Phase 4 Experiment Runner & Report Aggregator (E3–E6, seeds 42/43/44, TLS+Auth).

Executes all 24 real multi-process Flower FL experiments over TLS 1.3 + ECDSA Client Auth:
  - E3: IID, clean (0%), FedAvg                                      (3 seeds)
  - E4: Non-IID, clean (0%), FedAvg                                  (3 seeds)
  - E5: IID, 30% / 60% / 100% label flipping on client 1, FedAvg     (9 runs)
  - E6: IID, 30% / 60% / 100% label flipping on client 1, Median     (9 runs)

Outputs:
  - ``results/all_runs_metrics.csv``              (every single seed run + E1/E2 baselines)
  - ``results/summary_metrics.csv``               (mean ± std per experiment group)
  - ``results/learning_curves_e3_e4.png``         (round-by-round E3 vs E4 curves)
  - ``results/learning_curves_e5_e6.png``         (round-by-round E5 vs E6 attack/defense curves)
  - ``results/attack_defense_comparison.png``     (bar chart E3 vs E5 vs E6 across poison rates)
  - ``results/overall_experiments_comparison.png`` (E1–E6 overall comparison)
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PYTHON_EXE = Path(sys.executable)
CONFIG_PATH = PROJECT_ROOT / "config" / "experiment_config.yaml"
RESULTS_DIR = PROJECT_ROOT / "results"
LOGS_DIR = PROJECT_ROOT / "evidence" / "logs"
CERTS_DIR = PROJECT_ROOT / "certs_and_keys"


@dataclass(frozen=True)
class ExperimentSpec:
    group_id: str
    display_name: str
    experiment_code: str
    data_mode: str
    poison_rate: float
    strategy: str
    tls: bool = True

    def run_prefix(self, seed: int) -> str:
        return f"{self.group_id}_seed{seed}"


def build_experiment_matrix() -> List[ExperimentSpec]:
    """Return ordered Phase 4 (E3–E6) experiment specifications."""
    return [
        ExperimentSpec(
            group_id="e3_iid_tls_fedavg",
            display_name="E3: IID Clean (FedAvg)",
            experiment_code="E3",
            data_mode="iid",
            poison_rate=0.0,
            strategy="fedavg",
        ),
        ExperimentSpec(
            group_id="e4_non_iid_tls_fedavg",
            display_name="E4: Non-IID Clean (FedAvg)",
            experiment_code="E4",
            data_mode="non-iid",
            poison_rate=0.0,
            strategy="fedavg",
        ),
        ExperimentSpec(
            group_id="e5_iid_poison30_fedavg",
            display_name="E5: IID Poison 30% (FedAvg)",
            experiment_code="E5-30%",
            data_mode="iid",
            poison_rate=0.3,
            strategy="fedavg",
        ),
        ExperimentSpec(
            group_id="e5_iid_poison60_fedavg",
            display_name="E5: IID Poison 60% (FedAvg)",
            experiment_code="E5-60%",
            data_mode="iid",
            poison_rate=0.6,
            strategy="fedavg",
        ),
        ExperimentSpec(
            group_id="e5_iid_poison100_fedavg",
            display_name="E5: IID Poison 100% (FedAvg)",
            experiment_code="E5-100%",
            data_mode="iid",
            poison_rate=1.0,
            strategy="fedavg",
        ),
        ExperimentSpec(
            group_id="e6_iid_clean_median",
            display_name="E6: IID Clean 0% (Median)",
            experiment_code="E6-0%",
            data_mode="iid",
            poison_rate=0.0,
            strategy="median",
        ),
        ExperimentSpec(
            group_id="e6_iid_poison30_median",
            display_name="E6: IID Poison 30% (Median)",
            experiment_code="E6-30%",
            data_mode="iid",
            poison_rate=0.3,
            strategy="median",
        ),
        ExperimentSpec(
            group_id="e6_iid_poison60_median",
            display_name="E6: IID Poison 60% (Median)",
            experiment_code="E6-60%",
            data_mode="iid",
            poison_rate=0.6,
            strategy="median",
        ),
        ExperimentSpec(
            group_id="e6_iid_poison100_median",
            display_name="E6: IID Poison 100% (Median)",
            experiment_code="E6-100%",
            data_mode="iid",
            poison_rate=1.0,
            strategy="median",
        ),
    ]


def _make_clean_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["OPENBLAS_NUM_THREADS"] = "1"
    env["OMP_NUM_THREADS"] = "1"
    env["MKL_NUM_THREADS"] = "1"
    env["NUMEXPR_NUM_THREADS"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    return env


def _wait_for_port(host: str, port: int, srv: subprocess.Popen, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if srv.poll() is not None:
            raise RuntimeError(f"Server exited prematurely with code {srv.returncode}")
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.25)
    raise TimeoutError(f"Timed out waiting for server at {host}:{port}")


def _terminate_procs(procs: Sequence[subprocess.Popen]) -> None:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        if p.poll() is None:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


def run_single_fl_experiment(
    spec: ExperimentSpec,
    seed: int,
    port: int,
    rounds: int = 10,
    local_epochs: int = 1,
    num_clients: int = 4,
    host: str = "127.0.0.1",
) -> Path:
    """Launch 1 coordinator server + 4 independent TLS+Auth clients and wait for completion."""
    prefix = spec.run_prefix(seed)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    env = _make_clean_env()
    server_out_path = RESULTS_DIR / f"{prefix}_server.log"
    server_err_path = LOGS_DIR / f"{prefix}_server.err.log"

    server_cmd = [
        str(PYTHON_EXE),
        "-u",
        str(PROJECT_ROOT / "src" / "fl_server.py"),
        "--host",
        host,
        "--port",
        str(port),
        "--rounds",
        str(rounds),
        "--seed",
        str(seed),
        "--strategy",
        spec.strategy,
        "--output-prefix",
        prefix,
        "--num-clients",
        str(num_clients),
    ]
    if spec.tls:
        server_cmd.extend(["--tls", "--certs-dir", str(CERTS_DIR)])

    all_procs: List[subprocess.Popen] = []
    open_files = []

    try:
        srv_out_f = server_out_path.open("w", encoding="utf-8")
        srv_err_f = server_err_path.open("w", encoding="utf-8")
        open_files.extend([srv_out_f, srv_err_f])

        srv = subprocess.Popen(
            server_cmd,
            cwd=PROJECT_ROOT,
            env=env,
            stdout=srv_out_f,
            stderr=srv_err_f,
        )
        all_procs.append(srv)
        _wait_for_port(host, port, srv, timeout=30.0)

        clients: List[Tuple[int, subprocess.Popen, Path]] = []
        for cid in range(1, num_clients + 1):
            client_poison = spec.poison_rate if cid == 1 else 0.0
            c_out_path = LOGS_DIR / f"{prefix}_client{cid}.log"
            c_err_path = LOGS_DIR / f"{prefix}_client{cid}.err.log"
            c_out_f = c_out_path.open("w", encoding="utf-8")
            c_err_f = c_err_path.open("w", encoding="utf-8")
            open_files.extend([c_out_f, c_err_f])

            client_cmd = [
                str(PYTHON_EXE),
                "-u",
                str(PROJECT_ROOT / "src" / "fl_client.py"),
                "--client-id",
                str(cid),
                "--data-mode",
                spec.data_mode,
                "--seed",
                str(seed),
                "--server-address",
                f"{host}:{port}",
                "--local-epochs",
                str(local_epochs),
                "--poison-rate",
                str(client_poison),
                "--max-retries",
                "10",
            ]
            if spec.tls:
                client_cmd.extend(["--tls", "--certs-dir", str(CERTS_DIR)])

            c_proc = subprocess.Popen(
                client_cmd,
                cwd=PROJECT_ROOT,
                env=env,
                stdout=c_out_f,
                stderr=c_err_f,
            )
            all_procs.append(c_proc)
            clients.append((cid, c_proc, c_err_path))
            time.sleep(0.2)

        # Monitor until server finishes; fail fast if any client crashes
        while srv.poll() is None:
            for cid, c_proc, c_err_path in clients:
                if c_proc.poll() is not None and c_proc.returncode != 0:
                    raise RuntimeError(
                        f"[{prefix}] Client {cid} crashed with code {c_proc.returncode}. "
                        f"See {c_err_path}"
                    )
            time.sleep(0.25)

        for cid, c_proc, c_err_path in clients:
            c_proc.wait(timeout=30)
            if c_proc.returncode != 0:
                raise RuntimeError(
                    f"[{prefix}] Client {cid} exited with code {c_proc.returncode}. "
                    f"See {c_err_path}"
                )

        if srv.returncode != 0:
            raise RuntimeError(
                f"[{prefix}] Server exited with code {srv.returncode}. See {server_err_path}"
            )
    finally:
        _terminate_procs(all_procs)
        for f in open_files:
            try:
                f.close()
            except Exception:
                pass

    # Mirror server log into evidence/logs/
    evidence_srv_log = LOGS_DIR / f"{prefix}_server.log"
    if server_out_path.exists():
        evidence_srv_log.write_text(server_out_path.read_text(encoding="utf-8"), encoding="utf-8")

    metrics_json = RESULTS_DIR / f"{prefix}_metrics.json"
    if not metrics_json.exists():
        raise FileNotFoundError(f"Expected metrics JSON not produced: {metrics_json}")
    return metrics_json


def _load_single_metrics(json_path: Path) -> dict:
    with json_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def aggregate_results(
    specs: Sequence[ExperimentSpec],
    seeds: Sequence[int],
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Collect per-seed metrics (including E1/E2 if available) and build summary mean ± std."""
    run_rows: List[Dict[str, object]] = []

    # Optional E1 & E2 baselines
    e1_path = RESULTS_DIR / "e1_metrics.json"
    if e1_path.exists():
        s = _load_single_metrics(e1_path)["summary"]
        run_rows.append(
            {
                "group_id": "e1_centralized",
                "experiment_code": "E1",
                "display_name": "E1: Centralized Baseline",
                "data_mode": "centralized",
                "poison_rate": 0.0,
                "strategy": "centralized",
                "tls": False,
                "seed": int(s["seed"]),
                "accuracy": float(s["accuracy"]),
                "precision": float(s["precision"]),
                "attack_recall": float(s["attack_recall"]),
                "f1": float(s["f1"]),
                "fpr": float(s["fpr"]),
                "total_time_sec": float(s["total_training_time_sec"]),
                "tn": int(s["tn"]),
                "fp": int(s["fp"]),
                "fn": int(s["fn"]),
                "tp": int(s["tp"]),
            }
        )

    e2_path = RESULTS_DIR / "e2_iid_unencrypted_metrics.json"
    if e2_path.exists():
        s = _load_single_metrics(e2_path)["summary"]
        run_rows.append(
            {
                "group_id": "e2_iid_unencrypted",
                "experiment_code": "E2",
                "display_name": "E2: IID Unencrypted (FedAvg)",
                "data_mode": "iid",
                "poison_rate": 0.0,
                "strategy": "fedavg",
                "tls": False,
                "seed": int(s["seed"]),
                "accuracy": float(s["accuracy"]),
                "precision": float(s["precision"]),
                "attack_recall": float(s["attack_recall"]),
                "f1": float(s["f1"]),
                "fpr": float(s["fpr"]),
                "total_time_sec": float(s["total_time_sec"]),
                "tn": int(s["tn"]),
                "fp": int(s["fp"]),
                "fn": int(s["fn"]),
                "tp": int(s["tp"]),
            }
        )

    for spec in specs:
        for seed in seeds:
            m_path = RESULTS_DIR / f"{spec.run_prefix(seed)}_metrics.json"
            if not m_path.exists():
                raise FileNotFoundError(f"Missing result file: {m_path}")
            s = _load_single_metrics(m_path)["summary"]
            run_rows.append(
                {
                    "group_id": spec.group_id,
                    "experiment_code": spec.experiment_code,
                    "display_name": spec.display_name,
                    "data_mode": spec.data_mode,
                    "poison_rate": spec.poison_rate,
                    "strategy": spec.strategy,
                    "tls": spec.tls,
                    "seed": int(seed),
                    "accuracy": float(s["accuracy"]),
                    "precision": float(s["precision"]),
                    "attack_recall": float(s["attack_recall"]),
                    "f1": float(s["f1"]),
                    "fpr": float(s["fpr"]),
                    "total_time_sec": float(s["total_time_sec"]),
                    "tn": int(s["tn"]),
                    "fp": int(s["fp"]),
                    "fn": int(s["fn"]),
                    "tp": int(s["tp"]),
                }
            )

    all_df = pd.DataFrame(run_rows)
    all_df.to_csv(RESULTS_DIR / "all_runs_metrics.csv", index=False)

    metric_cols = ["accuracy", "precision", "attack_recall", "f1", "fpr", "total_time_sec"]
    group_order = list(dict.fromkeys(all_df["group_id"].tolist()))
    summary_rows: List[Dict[str, object]] = []

    for gid in group_order:
        sub = all_df[all_df["group_id"] == gid]
        first = sub.iloc[0]
        n = len(sub)
        row: Dict[str, object] = {
            "group_id": gid,
            "experiment_code": first["experiment_code"],
            "display_name": first["display_name"],
            "data_mode": first["data_mode"],
            "poison_rate": float(first["poison_rate"]),
            "strategy": first["strategy"],
            "tls": bool(first["tls"]),
            "n_seeds": int(n),
        }
        for col in metric_cols:
            vals = sub[col].to_numpy(dtype=np.float64)
            mean_v = float(np.mean(vals))
            std_v = float(np.std(vals, ddof=1)) if n > 1 else 0.0
            row[f"{col}_mean"] = round(mean_v, 6)
            row[f"{col}_std"] = round(std_v, 6)
            if col == "total_time_sec":
                row[f"{col}_fmt"] = f"{mean_v:.2f} ± {std_v:.2f}"
            else:
                row[f"{col}_fmt"] = f"{mean_v:.4f} ± {std_v:.4f}"
        summary_rows.append(row)

    summary_df = pd.DataFrame(summary_rows)
    summary_df.to_csv(RESULTS_DIR / "summary_metrics.csv", index=False)
    return all_df, summary_df


def _load_rounds_for_group(group_id: str, seeds: Sequence[int]) -> pd.DataFrame:
    frames = []
    for seed in seeds:
        path = RESULTS_DIR / f"{group_id}_seed{seed}_rounds.csv"
        df = pd.read_csv(path)
        df["seed"] = seed
        frames.append(df)
    combined = pd.concat(frames, ignore_index=True)
    # Exclude round 0 (untrained init) for cleaner learning curves on rounds 1..10
    return combined[combined["round"] >= 1].copy()


def generate_report_plots(
    summary_df: pd.DataFrame,
    seeds: Sequence[int],
) -> List[Path]:
    """Generate clean, publication-grade Phase 4 plots under results/."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns

    sns.set_theme(style="whitegrid", context="notebook")
    generated: List[Path] = []

    e1_row = summary_df[summary_df["group_id"] == "e1_centralized"]
    e1_vals = e1_row.iloc[0] if len(e1_row) > 0 else None

    # ------------------------------------------------------------------
    # Plot 1: E3 (IID) vs E4 (Non-IID) Learning Curves (Rounds 1..10)
    # ------------------------------------------------------------------
    df_e3 = _load_rounds_for_group("e3_iid_tls_fedavg", seeds)
    df_e4 = _load_rounds_for_group("e4_non_iid_tls_fedavg", seeds)

    fig, axes = plt.subplots(2, 2, figsize=(12, 8.5), sharex=True)
    metrics_cfg = [
        ("test_accuracy", "Test Accuracy", "accuracy_mean"),
        ("test_attack_recall", "Test Attack Recall (TPR)", "attack_recall_mean"),
        ("test_f1", "Test F1-score", "f1_mean"),
        ("test_fpr", "Test False Positive Rate (FPR)", "fpr_mean"),
    ]
    for ax, (col, ylabel, e1_col) in zip(axes.flat, metrics_cfg):
        for label, df_grp, color, marker in (
            ("E3: IID (TLS+Auth, FedAvg)", df_e3, "#1f77b4", "o"),
            ("E4: Non-IID (TLS+Auth, FedAvg)", df_e4, "#d62728", "s"),
        ):
            grp = df_grp.groupby("round")[col]
            rounds = grp.mean().index.to_numpy()
            mean = grp.mean().to_numpy()
            std = grp.std(ddof=1).fillna(0.0).to_numpy()
            ax.plot(rounds, mean, marker=marker, linewidth=2, color=color, label=label)
            ax.fill_between(rounds, mean - std, mean + std, color=color, alpha=0.16)
        if e1_vals is not None:
            ax.axhline(
                float(e1_vals[e1_col]),
                color="#2ca02c",
                linestyle="--",
                linewidth=1.5,
                label=f"E1 Centralized ({float(e1_vals[e1_col]):.4f})",
            )
        ax.set_ylabel(ylabel)
        ax.set_xticks(range(1, 11))
        ax.legend(fontsize=8.5, loc="best")
        ax.grid(True, linestyle="--", alpha=0.5)

    axes[1, 0].set_xlabel("Communication Round")
    axes[1, 1].set_xlabel("Communication Round")
    fig.suptitle(
        "E3 (IID) vs. E4 (Non-IID) Per-Round Learning Curves (Mean ± Std, Seeds 42/43/44)",
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    p1 = RESULTS_DIR / "learning_curves_e3_e4.png"
    fig.savefig(p1, dpi=200)
    plt.close(fig)
    generated.append(p1)

    # ------------------------------------------------------------------
    # Plot 2: E5 (FedAvg) vs E6 (Median) Round-by-Round Curves (30/60/100%)
    # ------------------------------------------------------------------
    fig, axes = plt.subplots(2, 3, figsize=(15, 8.2), sharex=True)
    poison_levels = [(30, "30%"), (60, "60%"), (100, "100%")]
    for col_idx, (pct, pct_label) in enumerate(poison_levels):
        df_e5 = _load_rounds_for_group(f"e5_iid_poison{pct}_fedavg", seeds)
        df_e6 = _load_rounds_for_group(f"e6_iid_poison{pct}_median", seeds)

        for row_idx, (metric_col, ylabel, ylim, leg_loc) in enumerate(
            [
                ("test_attack_recall", "Test Attack Recall (TPR)", (0.960, 0.985), "lower right"),
                ("test_loss", "Test BCE Loss", (0.035, 0.175), "upper right"),
            ]
        ):
            ax = axes[row_idx, col_idx]
            for label, df_grp, color, ls, marker in (
                ("E3: Clean (0%, FedAvg)", df_e3, "#2ca02c", "--", None),
                (f"E5: Poison {pct_label} (FedAvg)", df_e5, "#d62728", "-", "o"),
                (f"E6: Poison {pct_label} (Median)", df_e6, "#1f77b4", "-", "s"),
            ):
                grp = df_grp.groupby("round")[metric_col]
                rounds = grp.mean().index.to_numpy()
                mean = grp.mean().to_numpy()
                std = grp.std(ddof=1).fillna(0.0).to_numpy()
                ax.plot(
                    rounds,
                    mean,
                    linestyle=ls,
                    marker=marker,
                    linewidth=2,
                    color=color,
                    label=label,
                )
                ax.fill_between(rounds, mean - std, mean + std, color=color, alpha=0.15)
            if row_idx == 0:
                ax.set_title(f"Client 1 Label Flipping: {pct_label}", fontsize=11, fontweight="bold")
            if col_idx == 0:
                ax.set_ylabel(ylabel)
            if row_idx == 1:
                ax.set_xlabel("Communication Round")
            ax.set_xticks(range(1, 11))
            ax.set_ylim(ylim)
            ax.legend(fontsize=8.5, loc=leg_loc)
            ax.grid(True, linestyle="--", alpha=0.5)

    fig.suptitle(
        "Label Flipping Attack (E5: FedAvg) vs. Coordinate-wise Median Defense (E6) Over Rounds (Mean ± Std)",
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    p2 = RESULTS_DIR / "learning_curves_e5_e6.png"
    fig.savefig(p2, dpi=200)
    plt.close(fig)
    generated.append(p2)

    # ------------------------------------------------------------------
    # Plot 3: Attack vs Defense Grouped Bar Comparison (0%, 30%, 60%, 100%)
    # ------------------------------------------------------------------
    from matplotlib.patches import Patch

    e3_s = summary_df[summary_df["group_id"] == "e3_iid_tls_fedavg"].iloc[0]
    e6_clean_s = summary_df[summary_df["group_id"] == "e6_iid_clean_median"].iloc[0]
    e5_map = {
        pct: summary_df[summary_df["group_id"] == f"e5_iid_poison{pct}_fedavg"].iloc[0]
        for pct in (30, 60, 100)
    }
    e6_map = {
        pct: summary_df[summary_df["group_id"] == f"e6_iid_poison{pct}_median"].iloc[0]
        for pct in (30, 60, 100)
    }

    # Also compute final test_loss mean ± std from rounds CSVs for the 4th panel
    def _final_loss_stats(group_id: str) -> Tuple[float, float]:
        df_r = _load_rounds_for_group(group_id, seeds)
        r10 = df_r[df_r["round"] == 10]["test_loss"].to_numpy(dtype=np.float64)
        return float(np.mean(r10)), (float(np.std(r10, ddof=1)) if len(r10) > 1 else 0.0)

    e3_loss = _final_loss_stats("e3_iid_tls_fedavg")
    e6_clean_loss = _final_loss_stats("e6_iid_clean_median")
    e5_loss = {pct: _final_loss_stats(f"e5_iid_poison{pct}_fedavg") for pct in (30, 60, 100)}
    e6_loss = {pct: _final_loss_stats(f"e6_iid_poison{pct}_median") for pct in (30, 60, 100)}

    labels = ["0%\n(Clean)", "30%\nFlip", "60%\nFlip", "100%\nFlip"]
    x_pos = np.array([0.0, 1.0, 2.0, 3.0])
    width = 0.34

    fig, axes = plt.subplots(2, 2, figsize=(12.8, 8.8))
    bar_panels = [
        ("attack_recall", "Test Attack Recall (TPR)", (0.978, 0.9835), False),
        ("test_loss", "Final Test BCE Loss (Lower is Better)", (0.038, 0.056), True),
        ("f1", "Test F1-score", (0.988, 0.992), False),
        ("fpr", "Test False Positive Rate (FPR)", (0.0, 0.0024), False),
    ]

    legend_handles = [
        Patch(facecolor="#d62728", alpha=0.88, label="FedAvg (E3 Clean / E5 Poisoned)"),
        Patch(facecolor="#1f77b4", alpha=0.88, label="Coordinate-wise Median (E6: Clean & Poisoned)"),
    ]

    for ax, (m_key, title, ylim, is_loss) in zip(axes.flat, bar_panels):
        if is_loss:
            fed_m = [e3_loss[0]] + [e5_loss[p][0] for p in (30, 60, 100)]
            fed_s = [e3_loss[1]] + [e5_loss[p][1] for p in (30, 60, 100)]
            med_m = [e6_clean_loss[0]] + [e6_loss[p][0] for p in (30, 60, 100)]
            med_s = [e6_clean_loss[1]] + [e6_loss[p][1] for p in (30, 60, 100)]
        else:
            fed_m = [float(e3_s[f"{m_key}_mean"])] + [float(e5_map[p][f"{m_key}_mean"]) for p in (30, 60, 100)]
            fed_s = [float(e3_s[f"{m_key}_std"])] + [float(e5_map[p][f"{m_key}_std"]) for p in (30, 60, 100)]
            med_m = [float(e6_clean_s[f"{m_key}_mean"])] + [float(e6_map[p][f"{m_key}_mean"]) for p in (30, 60, 100)]
            med_s = [float(e6_clean_s[f"{m_key}_std"])] + [float(e6_map[p][f"{m_key}_std"]) for p in (30, 60, 100)]

        b_fed = ax.bar(
            x_pos - width / 2, fed_m, width, yerr=fed_s, capsize=4, color="#d62728", alpha=0.88
        )
        b_med = ax.bar(
            x_pos + width / 2, med_m, width, yerr=med_s, capsize=4, color="#1f77b4", alpha=0.88
        )

        y_span = ylim[1] - ylim[0]
        pad = y_span * 0.03

        for idx, bar in enumerate(b_fed):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                fed_m[idx] + fed_s[idx] + pad,
                f"{fed_m[idx]:.4f}",
                ha="center",
                va="bottom",
                fontsize=8.2,
                fontweight="bold",
            )
        for idx, bar in enumerate(b_med):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                med_m[idx] + med_s[idx] + pad,
                f"{med_m[idx]:.4f}",
                ha="center",
                va="bottom",
                fontsize=8.2,
                fontweight="bold",
            )

        ax.set_title(title, fontsize=11, fontweight="bold")
        ax.set_xticks([0, 1, 2, 3])
        ax.set_xticklabels(labels)
        ax.set_ylim(ylim)
        ax.legend(handles=legend_handles, fontsize=8, loc="best")
        ax.grid(True, axis="y", linestyle="--", alpha=0.5)

    fig.suptitle(
        "Poisoning Attack (E5: FedAvg) vs. Coordinate-wise Median Defense (E6) — Mean ± Std (Seeds 42/43/44)",
        fontsize=12.5,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    p3 = RESULTS_DIR / "attack_defense_comparison.png"
    fig.savefig(p3, dpi=200)
    plt.close(fig)
    generated.append(p3)

    # ------------------------------------------------------------------
    # Plot 4: Full E1–E6 Summary Comparison Chart (zoomed 0.975–0.994)
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(13, 6.0))
    codes = summary_df["experiment_code"].tolist()
    x_all = np.arange(len(codes))
    w = 0.25

    for offset, (col, label, color) in enumerate(
        [
            ("accuracy", "Accuracy", "#1f77b4"),
            ("attack_recall", "Attack Recall (TPR)", "#d62728"),
            ("f1", "F1-score", "#2ca02c"),
        ]
    ):
        means = summary_df[f"{col}_mean"].to_numpy()
        stds = summary_df[f"{col}_std"].to_numpy()
        ax.bar(
            x_all + (offset - 1) * w,
            means,
            w,
            yerr=stds,
            capsize=3,
            label=label,
            color=color,
            alpha=0.88,
        )

    ax.set_xticks(x_all)
    ax.set_xticklabels(codes, rotation=15, ha="right", fontsize=9.5)
    ax.set_ylabel("Score")
    ax.set_ylim(0.975, 0.994)
    ax.set_title(
        "Overall Experiment Matrix Comparison (E1–E6, Mean ± Std, Zoomed Scale)",
        fontsize=13,
        fontweight="bold",
    )
    ax.legend(loc="lower right")
    ax.grid(True, axis="y", linestyle="--", alpha=0.5)
    fig.tight_layout()
    p4 = RESULTS_DIR / "overall_experiments_comparison.png"
    fig.savefig(p4, dpi=200)
    plt.close(fig)
    generated.append(p4)

    return generated


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run full E3–E6 FL-IDS experiment matrix (TLS+Auth, seeds 42/43/44)."
    )
    parser.add_argument(
        "--base-port",
        type=int,
        default=8100,
        help="Starting TCP port (incremented per run to avoid TIME_WAIT collisions)",
    )
    parser.add_argument(
        "--skip-existing",
        action="store_true",
        help="Skip runs whose results/<prefix>_metrics.json already exists",
    )
    parser.add_argument(
        "--plots-only",
        action="store_true",
        help="Only aggregate existing results and regenerate summary CSV + plots",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    with CONFIG_PATH.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    seeds: List[int] = [int(s) for s in cfg["experiment"]["seeds"]]
    rounds = int(cfg["training"]["fed_rounds"])
    local_epochs = int(cfg["training"]["local_epochs"])
    num_clients = int(cfg.get("federated", {}).get("num_clients", 4))

    specs = build_experiment_matrix()
    total_runs = len(specs) * len(seeds)

    if not args.plots_only:
        print(
            f"=== Starting Phase 4 Experiment Matrix: {total_runs} TLS+Auth runs "
            f"(seeds={seeds}, rounds={rounds}, clients={num_clients}) ===",
            flush=True,
        )
        run_idx = 0
        overall_start = time.perf_counter()

        for spec in specs:
            for seed in seeds:
                run_idx += 1
                prefix = spec.run_prefix(seed)
                metrics_path = RESULTS_DIR / f"{prefix}_metrics.json"
                port = args.base_port + run_idx

                if args.skip_existing and metrics_path.exists():
                    print(
                        f"[{run_idx:02d}/{total_runs:02d}] SKIP (exists): {prefix}",
                        flush=True,
                    )
                    continue

                t0 = time.perf_counter()
                print(
                    f"[{run_idx:02d}/{total_runs:02d}] RUN  {prefix} "
                    f"(mode={spec.data_mode}, poison={spec.poison_rate:.0%}, "
                    f"strategy={spec.strategy}, seed={seed}, port={port}, tls=True)",
                    flush=True,
                )
                run_single_fl_experiment(
                    spec=spec,
                    seed=seed,
                    port=port,
                    rounds=rounds,
                    local_epochs=local_epochs,
                    num_clients=num_clients,
                )
                s = _load_single_metrics(metrics_path)["summary"]
                dt = time.perf_counter() - t0
                print(
                    f"[{run_idx:02d}/{total_runs:02d}] DONE {prefix} in {dt:.1f}s | "
                    f"acc={s['accuracy']:.4f} prec={s['precision']:.4f} "
                    f"recall={s['attack_recall']:.4f} f1={s['f1']:.4f} fpr={s['fpr']:.4f}",
                    flush=True,
                )

        print(
            f"\n=== Completed all {total_runs} runs in {time.perf_counter() - overall_start:.1f}s ===",
            flush=True,
        )

    all_df, summary_df = aggregate_results(specs, seeds)
    plot_paths = generate_report_plots(summary_df, seeds)

    print("\n=== Summary Metrics (Mean ± Std) ===", flush=True)
    display_cols = [
        "experiment_code",
        "strategy",
        "data_mode",
        "poison_rate",
        "n_seeds",
        "accuracy_fmt",
        "precision_fmt",
        "attack_recall_fmt",
        "f1_fmt",
        "fpr_fmt",
        "total_time_sec_fmt",
    ]
    print(summary_df[display_cols].to_string(index=False), flush=True)
    print(f"\nSaved all runs CSV : {RESULTS_DIR / 'all_runs_metrics.csv'} ({len(all_df)} rows)")
    print(f"Saved summary CSV  : {RESULTS_DIR / 'summary_metrics.csv'}")
    for p in plot_paths:
        print(f"Saved plot         : {p}")


if __name__ == "__main__":
    main()

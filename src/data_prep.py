"""Data preparation, scaling, and IID/Non-IID client partitioning for CICIoT2023 FL-IDS.

Rules enforced:
- Uses the official pre-split dataset in ``data/raw/FL_TLS_Ortak_Veri_v1/`` when present
  (verifying SHA-256 checksums and preserving the exact train/val/test split & scaler
  parameters from ``ortak_yapilandirma.json``).
- Falls back to stratified 80/10/10 splitting (seed=42) + train-only StandardScaler fitting
  if a single 50,000-record raw CSV is supplied instead.
- Persists scaler parameters to ``config/scaler_params.json`` (or loads them if already saved).
- Saves server-only ``val`` and ``test`` sets separately under ``data/processed/``.
- Provides ``split_iid`` and ``split_non_iid`` (20%/40%/60%/80% Benign ratios) over training
  data only, printing exact per-client class distribution tables.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

import numpy as np
import pandas as pd
import yaml
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "experiment_config.yaml"
DEFAULT_SCALER_PATH = PROJECT_ROOT / "config" / "scaler_params.json"
DEFAULT_RAW_DIR = PROJECT_ROOT / "data" / "raw"
DEFAULT_PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
COMMON_PACKAGE_NAME = "FL_TLS_Ortak_Veri_v1"
NON_FEATURE_COLUMNS = {"sample_id", "attack_type", "label"}


def load_experiment_config(config_path: Union[str, Path] = DEFAULT_CONFIG_PATH) -> dict:
    """Load YAML experiment configuration."""
    with Path(config_path).open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ensure_common_package_extracted(raw_dir: Path) -> Optional[Path]:
    """Ensure FL_TLS_Ortak_Veri_v1 is extracted if its zip archive exists."""
    pkg_dir = raw_dir / COMMON_PACKAGE_NAME
    if (pkg_dir / "ortak_yapilandirma.json").exists():
        return pkg_dir

    zip_path = raw_dir / f"{COMMON_PACKAGE_NAME}.zip"
    if zip_path.exists():
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(raw_dir)
        if (pkg_dir / "ortak_yapilandirma.json").exists():
            return pkg_dir
    return None


def verify_common_package_integrity(pkg_dir: Path, common_cfg: dict) -> None:
    """Verify SHA-256 checksums of train/val/test files against ortak_yapilandirma.json."""
    expected_hashes = common_cfg["dataset"]["sha256"]
    rel_files = common_cfg["dataset"]["files"]
    mismatches: List[str] = []
    for split_name, rel_path in rel_files.items():
        actual = _sha256_file(pkg_dir / rel_path)
        if actual.lower() != expected_hashes[split_name].lower():
            mismatches.append(f"{rel_path} (expected {expected_hashes[split_name]}, got {actual})")
    if mismatches:
        raise ValueError("SHA-256 verification failed: " + "; ".join(mismatches))


def save_scaler_params(
    features: Sequence[str],
    mean: Sequence[float],
    scale: Sequence[float],
    scaler_path: Union[str, Path] = DEFAULT_SCALER_PATH,
    source: str = "train",
) -> Path:
    """Save StandardScaler parameters (mean & scale) to JSON."""
    out_path = Path(scaler_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "method": "z-score standardization",
        "formula": "x_scaled = (x - mean[feature]) / scale[feature]",
        "fitted_on": source,
        "input_dim": len(features),
        "features": list(features),
        "mean": {feat: float(val) for feat, val in zip(features, mean)},
        "scale": {feat: float(val) for feat, val in zip(features, scale)},
    }
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    return out_path


def load_scaler_params(scaler_path: Union[str, Path] = DEFAULT_SCALER_PATH) -> dict:
    """Load saved StandardScaler parameters from JSON."""
    with Path(scaler_path).open("r", encoding="utf-8") as f:
        return json.load(f)


def apply_scaler(X: np.ndarray, scaler_params: dict) -> np.ndarray:
    """Apply z-score scaling using saved feature-ordered mean and scale values."""
    features = scaler_params["features"]
    mean = np.array([scaler_params["mean"][feat] for feat in features], dtype=np.float64)
    scale = np.array([scaler_params["scale"][feat] for feat in features], dtype=np.float64)
    safe_scale = np.where(scale == 0.0, 1.0, scale)
    X_scaled = (np.asarray(X, dtype=np.float64) - mean) / safe_scale
    return X_scaled.astype(np.float32)


def _save_split_files(
    processed_dir: Path,
    split_name: str,
    X_scaled: np.ndarray,
    y: np.ndarray,
    features: Sequence[str],
    meta_df: Optional[pd.DataFrame] = None,
) -> Tuple[Path, Path]:
    """Persist a processed split as both fast .npz and inspectable .csv."""
    processed_dir.mkdir(parents=True, exist_ok=True)
    npz_path = processed_dir / f"{split_name}.npz"
    csv_path = processed_dir / f"{split_name}.csv"

    npz_payload: Dict[str, np.ndarray] = {
        "X": X_scaled.astype(np.float32),
        "y": y.astype(np.float32),
        "features": np.array(list(features), dtype=object),
    }

    out_df = pd.DataFrame(X_scaled.astype(np.float32), columns=list(features))
    if meta_df is not None:
        if "sample_id" in meta_df.columns:
            sample_ids = meta_df["sample_id"].to_numpy()
            out_df.insert(0, "sample_id", sample_ids)
            npz_payload["sample_id"] = sample_ids
        if "attack_type" in meta_df.columns:
            attack_types = meta_df["attack_type"].astype(str).to_numpy()
            out_df["attack_type"] = attack_types
            npz_payload["attack_type"] = attack_types
    out_df["label"] = y.astype(np.int64)

    np.savez_compressed(npz_path, **npz_payload)
    out_df.to_csv(csv_path, index=False)
    return npz_path, csv_path


def load_processed_split(
    split_name: str,
    processed_dir: Union[str, Path] = DEFAULT_PROCESSED_DIR,
) -> Tuple[np.ndarray, np.ndarray]:
    """Load preprocessed (X float32, y float32) arrays for 'train', 'val', or 'test'."""
    npz_path = Path(processed_dir) / f"{split_name}.npz"
    if not npz_path.exists():
        raise FileNotFoundError(
            f"Processed split not found: {npz_path}. Run `python src/data_prep.py` first."
        )
    data = np.load(npz_path, allow_pickle=True)
    return data["X"].astype(np.float32), data["y"].astype(np.float32)


def prepare_datasets(
    raw_dir: Union[str, Path] = DEFAULT_RAW_DIR,
    processed_dir: Union[str, Path] = DEFAULT_PROCESSED_DIR,
    scaler_path: Union[str, Path] = DEFAULT_SCALER_PATH,
    seed: int = 42,
) -> Dict[str, Tuple[np.ndarray, np.ndarray]]:
    """Load CICIoT2023 data, apply train-only StandardScaler, and save processed splits.

    When the official course dataset package ``FL_TLS_Ortak_Veri_v1`` is present in
    ``raw_dir``, this uses its pre-verified 80/10/10 stratified split (seed=42) and exact
    train-fitted scaler parameters from ``ortak_yapilandirma.json`` without recomputing them.
    """
    raw_dir = Path(raw_dir)
    processed_dir = Path(processed_dir)
    scaler_path = Path(scaler_path)

    pkg_dir = _ensure_common_package_extracted(raw_dir)
    if pkg_dir is not None:
        with (pkg_dir / "ortak_yapilandirma.json").open("r", encoding="utf-8") as f:
            common_cfg = json.load(f)

        verify_common_package_integrity(pkg_dir, common_cfg)
        print("[data_prep] Official dataset package detected: SHA-256 verified OK.")

        preproc = common_cfg["preprocessing"]
        features: List[str] = list(preproc["features"])
        label_col: str = common_cfg["dataset"]["label_column"]

        if scaler_path.exists():
            scaler_params = load_scaler_params(scaler_path)
            print(f"[data_prep] Loaded existing scaler parameters from {scaler_path}")
        else:
            mean_vals = [preproc["mean"][feat] for feat in features]
            scale_vals = [preproc["scale"][feat] for feat in features]
            save_scaler_params(
                features=features,
                mean=mean_vals,
                scale=scale_vals,
                scaler_path=scaler_path,
                source="ortak_yapilandirma.json (train 40,000 records, ddof=0)",
            )
            scaler_params = load_scaler_params(scaler_path)
            print(f"[data_prep] Saved common train scaler parameters to {scaler_path}")

        splits: Dict[str, Tuple[np.ndarray, np.ndarray]] = {}
        for split_name in ("train", "val", "test"):
            csv_file = pkg_dir / common_cfg["dataset"]["files"][split_name]
            df = pd.read_csv(csv_file)
            X_raw = df[features].to_numpy(dtype=np.float64)
            y = df[label_col].to_numpy(dtype=np.float32)
            X_scaled = apply_scaler(X_raw, scaler_params)
            _save_split_files(processed_dir, split_name, X_scaled, y, features, meta_df=df)
            splits[split_name] = (X_scaled, y)
            print(
                f"[data_prep] Saved {split_name:5s}: X={X_scaled.shape}, "
                f"Benign(0)={int((y == 0).sum()):,}, Attack(1)={int((y == 1).sum()):,}"
            )
        return splits

    # Fallback mode: single raw 50,000-record CSV in data/raw/
    csv_candidates = sorted(raw_dir.glob("*.csv"))
    if not csv_candidates:
        raise FileNotFoundError(
            f"No CICIoT2023 CSV or {COMMON_PACKAGE_NAME} package found in {raw_dir}"
        )
    raw_csv = csv_candidates[0]
    print(f"[data_prep] Loading raw CSV: {raw_csv}")
    df = pd.read_csv(raw_csv)
    label_col = "label" if "label" in df.columns else df.columns[-1]
    features = [c for c in df.columns if c not in NON_FEATURE_COLUMNS and c != label_col]

    y_all = df[label_col].to_numpy(dtype=np.int64)
    idx_all = np.arange(len(df))

    # Stratified 80% Train / 10% Val / 10% Test with seed=42
    idx_train, idx_temp, _, y_temp = train_test_split(
        idx_all, y_all, test_size=0.20, stratify=y_all, random_state=seed
    )
    idx_val, idx_test = train_test_split(
        idx_temp, test_size=0.50, stratify=y_temp, random_state=seed
    )

    df_train = df.iloc[idx_train].reset_index(drop=True)
    df_val = df.iloc[idx_val].reset_index(drop=True)
    df_test = df.iloc[idx_test].reset_index(drop=True)

    if scaler_path.exists():
        scaler_params = load_scaler_params(scaler_path)
        print(f"[data_prep] Loaded existing scaler parameters from {scaler_path}")
    else:
        scaler = StandardScaler()
        scaler.fit(df_train[features].to_numpy(dtype=np.float64))
        save_scaler_params(
            features=features,
            mean=scaler.mean_.tolist(),
            scale=scaler.scale_.tolist(),
            scaler_path=scaler_path,
            source=f"train ({len(df_train)} records, StandardScaler)",
        )
        scaler_params = load_scaler_params(scaler_path)
        print(f"[data_prep] Fitted StandardScaler on train only and saved to {scaler_path}")

    splits = {}
    for split_name, split_df in (("train", df_train), ("val", df_val), ("test", df_test)):
        X_scaled = apply_scaler(split_df[features].to_numpy(dtype=np.float64), scaler_params)
        y = split_df[label_col].to_numpy(dtype=np.float32)
        _save_split_files(processed_dir, split_name, X_scaled, y, features, meta_df=split_df)
        splits[split_name] = (X_scaled, y)
        print(
            f"[data_prep] Saved {split_name:5s}: X={X_scaled.shape}, "
            f"Benign(0)={int((y == 0).sum()):,}, Attack(1)={int((y == 1).sum()):,}"
        )
    return splits


def print_client_distribution(
    client_splits: Dict[int, Tuple[np.ndarray, np.ndarray]],
    title: str = "Client Class Distribution",
) -> None:
    """Print a formatted distribution table showing Benign/Attack counts and ratios per client."""
    print(f"\n=== {title} ===")
    header = (
        f"{'Client':>8} | {'Total':>8} | {'Benign (0)':>12} | "
        f"{'Benign %':>9} | {'Attack (1)':>12} | {'Attack %':>9}"
    )
    print(header)
    print("-" * len(header))

    total_all = 0
    total_benign = 0
    total_attack = 0

    for cid in sorted(client_splits.keys()):
        _, y_c = client_splits[cid]
        n_total = int(len(y_c))
        n_benign = int(np.sum(y_c == 0))
        n_attack = int(np.sum(y_c == 1))
        benign_pct = (100.0 * n_benign / n_total) if n_total > 0 else 0.0
        attack_pct = (100.0 * n_attack / n_total) if n_total > 0 else 0.0

        total_all += n_total
        total_benign += n_benign
        total_attack += n_attack

        print(
            f"{cid:>8d} | {n_total:>8,d} | {n_benign:>12,d} | "
            f"{benign_pct:>8.2f}% | {n_attack:>12,d} | {attack_pct:>8.2f}%"
        )

    print("-" * len(header))
    overall_benign_pct = (100.0 * total_benign / total_all) if total_all > 0 else 0.0
    overall_attack_pct = (100.0 * total_attack / total_all) if total_all > 0 else 0.0
    print(
        f"{'TOTAL':>8} | {total_all:>8,d} | {total_benign:>12,d} | "
        f"{overall_benign_pct:>8.2f}% | {total_attack:>12,d} | {overall_attack_pct:>8.2f}%"
    )


def split_iid(
    X_train: np.ndarray,
    y_train: np.ndarray,
    num_clients: int = 4,
    seed: int = 42,
    verbose: bool = True,
) -> Dict[int, Tuple[np.ndarray, np.ndarray]]:
    """Split training data IID across ``num_clients`` (1-indexed) with balanced classes.

    For 40,000 balanced records and 4 clients, each client receives exactly
    10,000 records (5,000 Benign + 5,000 Attack) with zero overlap.
    """
    rng = np.random.default_rng(seed)
    y_int = np.asarray(y_train).reshape(-1).astype(np.int64)

    benign_idx = np.where(y_int == 0)[0]
    attack_idx = np.where(y_int == 1)[0]
    rng.shuffle(benign_idx)
    rng.shuffle(attack_idx)

    benign_chunks = np.array_split(benign_idx, num_clients)
    attack_chunks = np.array_split(attack_idx, num_clients)

    client_splits: Dict[int, Tuple[np.ndarray, np.ndarray]] = {}
    for i in range(num_clients):
        client_id = i + 1
        c_idx = np.concatenate([benign_chunks[i], attack_chunks[i]])
        rng.shuffle(c_idx)
        client_splits[client_id] = (
            X_train[c_idx].astype(np.float32),
            y_train[c_idx].astype(np.float32),
        )

    if verbose:
        print_client_distribution(client_splits, title=f"IID Split (seed={seed})")
    return client_splits


def split_non_iid(
    X_train: np.ndarray,
    y_train: np.ndarray,
    benign_ratios: Sequence[float] = (0.20, 0.40, 0.60, 0.80),
    seed: int = 42,
    verbose: bool = True,
) -> Dict[int, Tuple[np.ndarray, np.ndarray]]:
    """Split training data Non-IID across clients according to target Benign ratios.

    Default ``benign_ratios=(0.20, 0.40, 0.60, 0.80)`` yields 4 clients of 10,000 records each:
        - Client 1: 20% Benign (2,000), 80% Attack (8,000)
        - Client 2: 40% Benign (4,000), 60% Attack (6,000)
        - Client 3: 60% Benign (6,000), 40% Attack (4,000)
        - Client 4: 80% Benign (8,000), 20% Attack (2,000)
    """
    num_clients = len(benign_ratios)
    if num_clients == 0:
        raise ValueError("benign_ratios must not be empty")

    rng = np.random.default_rng(seed)
    y_int = np.asarray(y_train).reshape(-1).astype(np.int64)

    benign_idx = np.where(y_int == 0)[0]
    attack_idx = np.where(y_int == 1)[0]
    rng.shuffle(benign_idx)
    rng.shuffle(attack_idx)

    total_records = len(y_int)
    records_per_client = total_records // num_clients

    benign_counts = [int(round(records_per_client * r)) for r in benign_ratios]
    attack_counts = [records_per_client - b for b in benign_counts]

    if sum(benign_counts) > len(benign_idx) or sum(attack_counts) > len(attack_idx):
        raise ValueError(
            f"Insufficient samples for requested benign_ratios={benign_ratios}: "
            f"need ({sum(benign_counts)} benign, {sum(attack_counts)} attack), "
            f"have ({len(benign_idx)} benign, {len(attack_idx)} attack)."
        )

    client_splits: Dict[int, Tuple[np.ndarray, np.ndarray]] = {}
    b_cursor = 0
    a_cursor = 0

    for i in range(num_clients):
        client_id = i + 1
        n_b = benign_counts[i]
        n_a = attack_counts[i]

        c_benign = benign_idx[b_cursor : b_cursor + n_b]
        c_attack = attack_idx[a_cursor : a_cursor + n_a]
        b_cursor += n_b
        a_cursor += n_a

        c_idx = np.concatenate([c_benign, c_attack])
        rng.shuffle(c_idx)
        client_splits[client_id] = (
            X_train[c_idx].astype(np.float32),
            y_train[c_idx].astype(np.float32),
        )

    if verbose:
        print_client_distribution(client_splits, title=f"Non-IID Split (seed={seed})")
    return client_splits


def save_client_splits(
    client_splits: Dict[int, Tuple[np.ndarray, np.ndarray]],
    output_dir: Union[str, Path],
) -> Path:
    """Save per-client numpy partitions under ``output_dir/client_<id>.npz``."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for client_id, (X_c, y_c) in sorted(client_splits.items()):
        np.savez_compressed(
            out_dir / f"client_{client_id}.npz",
            X=X_c.astype(np.float32),
            y=y_c.astype(np.float32),
        )
    return out_dir


def main() -> None:
    cfg = load_experiment_config()
    raw_dir = PROJECT_ROOT / cfg["paths"]["raw_data_dir"]
    processed_dir = PROJECT_ROOT / cfg["paths"]["processed_data_dir"]
    scaler_path = PROJECT_ROOT / cfg["paths"].get("scaler_params_path", "config/scaler_params.json")
    seeds = cfg["experiment"]["seeds"]
    default_seed = int(seeds[0])
    benign_ratios = tuple(
        cfg.get("federated", {}).get("non_iid_benign_ratios", [0.2, 0.4, 0.6, 0.8])
    )

    splits = prepare_datasets(
        raw_dir=raw_dir,
        processed_dir=processed_dir,
        scaler_path=scaler_path,
        seed=default_seed,
    )
    X_train, y_train = splits["train"]

    for seed in seeds:
        iid_splits = split_iid(
            X_train, y_train, num_clients=len(benign_ratios), seed=seed, verbose=(seed == default_seed)
        )
        save_client_splits(iid_splits, processed_dir / f"clients_iid_seed{seed}")

        non_iid_splits = split_non_iid(
            X_train, y_train, benign_ratios=benign_ratios, seed=seed, verbose=(seed == default_seed)
        )
        save_client_splits(non_iid_splits, processed_dir / f"clients_non_iid_seed{seed}")

    print(f"\n[data_prep] Saved IID and Non-IID client partitions for seeds {seeds} under {processed_dir}")


if __name__ == "__main__":
    main()

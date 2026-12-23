"""Flower 1.44.0 Federated Learning Independent Client Process.

Responsibilities:
- Runs as a standalone OS process connecting to the Flower coordinator server via gRPC.
- Loads ONLY its assigned local training partition:
  ``data/processed/clients_{data_mode}_seed{seed}/client_{client_id}.npz``
  (never accesses ``val`` or ``test``).
- Optionally applies deterministic Attack (1) -> Benign (0) label flipping when
  ``--poison-rate > 0`` (for E5/E6 experiments).
- Trains the shared PyTorch MLP (39->64->32->1) with BCEWithLogitsLoss and Adam
  (lr=0.001, batch_size=128) and returns only updated model weights + num_examples.
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path
from typing import Dict, Tuple

import flwr as fl
import numpy as np
import torch
import yaml
from torch.utils.data import DataLoader, TensorDataset

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.fl_auth import (
    ClientAuthInterceptor,
    load_private_key,
    load_public_key,
    patch_flower_client_channel,
    public_key_fingerprint,
)
from src.model import (
    build_model,
    get_criterion,
    get_model_parameters,
    get_optimizer,
    set_model_parameters,
)


def load_experiment_config(config_path: str | Path) -> dict:
    """Load YAML experiment configuration without importing pandas/sklearn."""
    with Path(config_path).open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def set_seed(seed: int) -> None:
    """Fix RNG seeds for reproducible local training."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


def normalize_data_mode(data_mode: str) -> str:
    """Map CLI data-mode ('iid', 'non-iid', 'non_iid') to directory suffix."""
    mode = data_mode.strip().lower().replace("-", "_")
    if mode not in {"iid", "non_iid"}:
        raise ValueError(f"Unsupported --data-mode '{data_mode}'. Expected 'iid' or 'non-iid'.")
    return mode


def load_client_partition(
    processed_dir: Path,
    data_mode: str,
    seed: int,
    client_id: int,
    input_dim: int = 39,
) -> Tuple[np.ndarray, np.ndarray]:
    """Load local (X, y) partition belonging strictly to ``client_id``."""
    mode_dir = normalize_data_mode(data_mode)
    part_path = processed_dir / f"clients_{mode_dir}_seed{seed}" / f"client_{client_id}.npz"
    if not part_path.exists():
        if client_id > 4:
            # Unregistered client used solely for negative auth tests; never accesses real data
            return (
                np.zeros((16, input_dim), dtype=np.float32),
                np.zeros((16,), dtype=np.float32),
            )
        raise FileNotFoundError(
            f"Client partition not found: {part_path}. Run `python src/data_prep.py` first."
        )
    data = np.load(part_path, allow_pickle=False)
    return data["X"].astype(np.float32), data["y"].astype(np.float32)


def apply_label_flipping(
    y: np.ndarray,
    poison_rate: float,
    seed: int,
    client_id: int,
) -> Tuple[np.ndarray, int]:
    """Flip Attack (1) -> Benign (0) labels ONLY when ``client_id == 1`` and ``poison_rate > 0``.

    Validation and test datasets are server-only and are never loaded or modified by clients.
    """
    if not (0.0 <= poison_rate <= 1.0):
        raise ValueError(f"--poison-rate must be within [0.0, 1.0], got {poison_rate}")
    y_out = np.array(y, dtype=np.float32, copy=True)
    if poison_rate == 0.0:
        return y_out, 0

    if client_id != 1:
        print(
            f"[Client {client_id}] Ignoring --poison-rate={poison_rate:.2f}: "
            "label flipping is strictly restricted to client_id == 1.",
            flush=True,
        )
        return y_out, 0

    attack_indices = np.where(y_out.astype(np.int64) == 1)[0]
    num_flip = int(round(len(attack_indices) * poison_rate))
    if num_flip == 0:
        return y_out, 0

    rng = np.random.default_rng(seed * 100 + client_id)
    chosen = rng.choice(attack_indices, size=num_flip, replace=False)
    y_out[chosen] = 0.0
    return y_out, int(num_flip)


class IDSClient(fl.client.NumPyClient):
    """Flower NumPyClient wrapping local PyTorch MLP training for one IDS client."""

    def __init__(
        self,
        client_id: int,
        X_train: np.ndarray,
        y_train: np.ndarray,
        hidden_dims: Tuple[int, ...],
        lr: float,
        batch_size: int,
        local_epochs: int,
        seed: int,
        poison_rate: float,
        device: torch.device,
    ) -> None:
        self.client_id = client_id
        self.X_train = X_train
        self.y_train = y_train
        self.lr = lr
        self.batch_size = batch_size
        self.local_epochs = local_epochs
        self.seed = seed
        self.poison_rate = poison_rate
        self.device = device

        self.dataset = TensorDataset(
            torch.from_numpy(self.X_train),
            torch.from_numpy(self.y_train).unsqueeze(1),
        )
        self.model = build_model(
            input_dim=int(self.X_train.shape[1]),
            hidden_dims=hidden_dims,
            device=self.device,
        )
        self.criterion = get_criterion()

    def get_parameters(self, config: Dict[str, fl.common.Scalar]):
        del config
        return get_model_parameters(self.model)

    def fit(self, parameters, config: Dict[str, fl.common.Scalar]):
        server_round = int(config.get("server_round", 1))
        lr = float(config.get("lr", self.lr))
        batch_size = int(config.get("batch_size", self.batch_size))

        set_model_parameters(self.model, parameters)

        # Deterministic per-(seed, client, round) batch shuffling
        round_seed = self.seed * 10000 + self.client_id * 100 + server_round
        gen = torch.Generator()
        gen.manual_seed(round_seed)
        loader = DataLoader(
            self.dataset,
            batch_size=batch_size,
            shuffle=True,
            generator=gen,
        )

        optimizer = get_optimizer(self.model, lr=lr)
        self.model.train()

        total_loss = 0.0
        total_samples = 0
        for _ in range(self.local_epochs):
            for X_batch, y_batch in loader:
                X_batch = X_batch.to(self.device)
                y_batch = y_batch.to(self.device)

                optimizer.zero_grad()
                logits = self.model(X_batch)
                loss = self.criterion(logits, y_batch)
                loss.backward()
                optimizer.step()

                bs = X_batch.size(0)
                total_loss += float(loss.item()) * bs
                total_samples += bs

        avg_loss = total_loss / total_samples if total_samples > 0 else 0.0
        print(
            f"[Client {self.client_id}] Round {server_round:02d} | "
            f"samples={len(self.y_train)} | local_epochs={self.local_epochs} | "
            f"train_loss={avg_loss:.6f} | poison_rate={self.poison_rate:.2f}",
            flush=True,
        )

        return (
            get_model_parameters(self.model),
            len(self.y_train),
            {
                "client_id": self.client_id,
                "train_loss": float(avg_loss),
                "local_epochs": self.local_epochs,
                "poison_rate": float(self.poison_rate),
            },
        )

    def evaluate(self, parameters, config: Dict[str, fl.common.Scalar]):
        del parameters, config
        # Evaluation is centralized on the coordinator server (val/test are server-only).
        return 0.0, len(self.y_train), {}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Flower 1.44.0 FL-IDS Independent Client Process"
    )
    parser.add_argument(
        "--client-id", type=int, required=True, help="Client ID (1..4 authorized; 5+ for negative auth tests)"
    )
    parser.add_argument(
        "--data-mode",
        type=str,
        default="iid",
        choices=["iid", "non-iid", "non_iid"],
        help="Training data distribution mode",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument(
        "--server-address",
        type=str,
        default="127.0.0.1:8080",
        help="Coordinator server host:port",
    )
    parser.add_argument("--local-epochs", type=int, default=1, help="Local epochs per round")
    parser.add_argument(
        "--poison-rate",
        type=float,
        default=0.0,
        help="Fraction of Attack(1)->Benign(0) labels to flip (0.0, 0.3, 0.6, 1.0)",
    )
    parser.add_argument("--tls", action="store_true", help="Connect to server over verified TLS + ECDSA auth")
    parser.add_argument(
        "--certs-dir",
        type=str,
        default=None,
        help="Directory containing ca.crt and client keypairs when --tls is enabled",
    )
    parser.add_argument("--ca-cert", type=str, default=None, help="Override path to trusted CA cert")
    parser.add_argument(
        "--client-key",
        type=str,
        default=None,
        help="Path to client ECDSA private key (default: certs_and_keys/client<id>.key)",
    )
    parser.add_argument(
        "--client-pub",
        type=str,
        default=None,
        help="Optional override path to claimed public key (for mismatched-key negative test)",
    )
    parser.add_argument(
        "--client-label",
        type=str,
        default=None,
        help="Client identifier sent in auth header (default: client<id>)",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=5,
        help="Maximum connection retries (set 0 for fast security rejection tests)",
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

    lr = float(cfg["training"]["lr"])
    batch_size = int(cfg["training"]["batch_size"])
    hidden_dims = tuple(int(h) for h in cfg["model"]["hidden_dims"])
    processed_dir = PROJECT_ROOT / cfg["paths"]["processed_data_dir"]
    certs_dir = Path(args.certs_dir) if args.certs_dir else (PROJECT_ROOT / cfg["paths"]["certs_dir"])

    set_seed(args.seed + args.client_id)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    X_train, y_train = load_client_partition(
        processed_dir=processed_dir,
        data_mode=args.data_mode,
        seed=args.seed,
        client_id=args.client_id,
        input_dim=int(cfg["model"].get("input_dim", 39)),
    )
    effective_poison_rate = args.poison_rate if args.client_id == 1 else 0.0
    y_train, num_flipped = apply_label_flipping(
        y_train,
        poison_rate=effective_poison_rate,
        seed=args.seed,
        client_id=args.client_id,
    )

    n_benign = int(np.sum(y_train == 0))
    n_attack = int(np.sum(y_train == 1))
    print(
        f"[Client {args.client_id}] Loaded {args.data_mode} seed={args.seed} | "
        f"N={len(y_train)} (Benign={n_benign}, Attack={n_attack}, flipped={num_flipped}) | "
        f"connecting to {args.server_address} (tls={args.tls})",
        flush=True,
    )

    client = IDSClient(
        client_id=args.client_id,
        X_train=X_train,
        y_train=y_train,
        hidden_dims=hidden_dims,
        lr=lr,
        batch_size=batch_size,
        local_epochs=args.local_epochs,
        seed=args.seed,
        poison_rate=effective_poison_rate,
        device=device,
    )

    if args.tls:
        ca_path = Path(args.ca_cert) if args.ca_cert else (certs_dir / "ca.crt")
        if not ca_path.exists():
            raise FileNotFoundError(
                f"TLS enabled (--tls), but CA certificate not found: {ca_path}"
            )
        root_certificates = ca_path.read_bytes()

        default_key_name = (
            f"client{args.client_id}.key"
            if args.client_id <= 4
            else "client5_unregistered.key"
        )
        key_path = Path(args.client_key) if args.client_key else (certs_dir / default_key_name)
        if not key_path.exists():
            raise FileNotFoundError(f"Client private key not found: {key_path}")

        private_key = load_private_key(key_path)
        public_key = (
            load_public_key(Path(args.client_pub))
            if args.client_pub
            else private_key.public_key()
        )
        client_label = args.client_label or (
            f"client{args.client_id}" if args.client_id <= 4 else "client5_unregistered"
        )
        print(
            f"[Client {args.client_id}] TLS+Auth enabled | ca={ca_path.name} | "
            f"key={key_path.name} | claimed_pub_fp={public_key_fingerprint(public_key)}",
            flush=True,
        )

        interceptor = ClientAuthInterceptor(
            private_key=private_key,
            public_key=public_key,
            client_label=client_label,
        )
        with patch_flower_client_channel(interceptor):
            fl.client.start_client(
                server_address=args.server_address,
                client=client.to_client(),
                root_certificates=root_certificates,
                insecure=False,
                max_retries=args.max_retries,
                max_wait_time=30.0,
            )
    else:
        fl.client.start_client(
            server_address=args.server_address,
            client=client.to_client(),
            root_certificates=None,
            insecure=True,
            max_retries=args.max_retries,
            max_wait_time=30.0,
        )
    print(f"[Client {args.client_id}] Finished cleanly.", flush=True)


if __name__ == "__main__":
    main()

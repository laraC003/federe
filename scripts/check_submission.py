"""Submission package verification and clean archive builder.

Verifies:
1. ``.gitignore`` strictly excludes ``certs_and_keys/``, ``data/``, and private key/cert extensions.
2. Original raw dataset integrity via ``FL_TLS_Ortak_Veri_v1/SHA256SUMS.txt`` (if present).
3. Presence of all required deliverables (configs, requirements with flwr==1.44.0, src, scripts,
   evidence pcaps & security logs, results/summary_metrics.csv, report, README.md).
4. Zero private keys or dataset files are staged/included in the deliverable file list.
5. Optional ``--build-zip`` builds a verified clean submission archive strictly excluding
   ``certs_and_keys/``, ``data/``, ``venv/``, ``__pycache__/``, and key/cert files.
"""

from __future__ import annotations

import argparse
import hashlib
import zipfile
from pathlib import Path
from typing import List

PROJECT_ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_TOP_DIRS = {
    "certs_and_keys",
    "data",
    "venv",
    ".venv",
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".vscode",
    ".idea",
}
FORBIDDEN_EXTENSIONS = {".key", ".pem", ".crt", ".csr", ".p12", ".pfx"}

REQUIRED_FILES = [
    ".gitignore",
    "README.md",
    "requirements.txt",
    "config/experiment_config.yaml",
    "config/scaler_params.json",
    "src/__init__.py",
    "src/model.py",
    "src/metrics.py",
    "src/data_prep.py",
    "src/centralized_train.py",
    "src/fl_auth.py",
    "src/defenses.py",
    "src/fl_server.py",
    "src/fl_client.py",
    "scripts/generate_certs.py",
    "scripts/generate_certs.sh",
    "scripts/run_federated.ps1",
    "scripts/run_federated.sh",
    "scripts/run_security_tests.py",
    "scripts/run_all_experiments.py",
    "scripts/check_submission.py",
    "evidence/logs/tls_invalid_cert.log",
    "evidence/logs/auth_4_positive.log",
    "evidence/logs/auth_3_negative.log",
    "results/summary_metrics.csv",
    "results/all_runs_metrics.csv",
    "results/e1_confusion_matrix.png",
    "results/learning_curves_e3_e4.png",
    "results/learning_curves_e5_e6.png",
    "results/attack_defense_comparison.png",
    "results/overall_experiments_comparison.png",
    "report/report.md",
    "report/report.html",
]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_gitignore() -> None:
    gi_path = PROJECT_ROOT / ".gitignore"
    if not gi_path.exists():
        raise AssertionError(".gitignore is missing!")
    lines = {ln.strip() for ln in gi_path.read_text(encoding="utf-8").splitlines()}
    for required in ("certs_and_keys/", "data/", "*.key", "*.pem", "*.crt"):
        if required not in lines:
            raise AssertionError(f".gitignore is missing mandatory exclusion: {required}")
    print("[CHECK 1] .gitignore exclusions (certs_and_keys/, data/, *.key/*.pem/*.crt): PASS")


def check_dataset_sha256() -> None:
    pkg_dir = PROJECT_ROOT / "data" / "raw" / "FL_TLS_Ortak_Veri_v1"
    sums_file = pkg_dir / "SHA256SUMS.txt"
    if not sums_file.exists():
        print("[CHECK 2] Raw dataset SHA256SUMS.txt not present locally (skipped).")
        return
    checked = 0
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        expected_hash, rel_path = line.split(None, 1)
        actual_hash = _sha256(pkg_dir / rel_path.strip())
        if actual_hash.lower() != expected_hash.lower():
            raise AssertionError(f"SHA-256 mismatch for {rel_path}: {actual_hash} != {expected_hash}")
        checked += 1
    print(f"[CHECK 2] Raw dataset SHA256SUMS.txt ({checked} files verified untouched): PASS")


def check_required_deliverables() -> None:
    missing = [rel for rel in REQUIRED_FILES if not (PROJECT_ROOT / rel).exists()]
    if missing:
        raise AssertionError("Missing required deliverables:\n  - " + "\n  - ".join(missing))

    reqs = (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
    if "flwr==1.44.0" not in reqs:
        raise AssertionError("requirements.txt does not pin flwr==1.44.0!")

    pcaps = sorted((PROJECT_ROOT / "evidence" / "pcaps").glob("*.pcapng*"))
    if len(pcaps) < 2:
        raise AssertionError(f"Expected >=2 pcap captures in evidence/pcaps/, found {len(pcaps)}")

    print(
        f"[CHECK 3] Required deliverables ({len(REQUIRED_FILES)} files + {len(pcaps)} pcaps + flwr==1.44.0): PASS"
    )


def collect_submission_files() -> List[Path]:
    """Return every project file eligible for submission, strictly excluding sensitive/data dirs."""
    files: List[Path] = []
    for path in sorted(PROJECT_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(PROJECT_ROOT)
        parts = rel.parts
        if any(part in EXCLUDED_TOP_DIRS for part in parts):
            continue
        if path.suffix.lower() in FORBIDDEN_EXTENSIONS:
            raise AssertionError(
                f"Sensitive key/certificate file found OUTSIDE certs_and_keys/: {rel}"
            )
        if path.name.endswith("_submission.zip"):
            continue
        files.append(path)
    return files


def verify_and_optionally_build_zip(build_zip: bool, zip_name: str) -> None:
    files = collect_submission_files()
    for f in files:
        rel_str = f.relative_to(PROJECT_ROOT).as_posix()
        if rel_str.startswith("certs_and_keys/") or rel_str.startswith("data/"):
            raise AssertionError(f"FORBIDDEN file leaked into submission list: {rel_str}")
        if f.suffix.lower() in FORBIDDEN_EXTENSIONS:
            raise AssertionError(f"FORBIDDEN extension leaked into submission list: {rel_str}")

    print(
        f"[CHECK 4] Submission hygiene scan ({len(files)} clean files; "
        "0 files from certs_and_keys/, 0 files from data/, 0 private keys/certs): PASS"
    )

    if build_zip:
        out_zip = PROJECT_ROOT / zip_name
        with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for f in files:
                zf.write(f, arcname=f.relative_to(PROJECT_ROOT).as_posix())

        # Re-read archive and strictly assert no forbidden entries exist
        with zipfile.ZipFile(out_zip, "r") as zf:
            names = zf.namelist()
            bad = [
                n
                for n in names
                if n.startswith("certs_and_keys/")
                or n.startswith("data/")
                or n.startswith("venv/")
                or Path(n).suffix.lower() in FORBIDDEN_EXTENSIONS
            ]
            if bad:
                raise AssertionError("Forbidden files detected inside zip: " + ", ".join(bad))
        size_mb = out_zip.stat().st_size / (1024 * 1024)
        print(f"[CHECK 5] Built & verified clean submission archive: {out_zip.name} ({len(names)} files, {size_mb:.2f} MB): PASS")


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify FL-IDS submission package cleanliness.")
    parser.add_argument(
        "--build-zip",
        action="store_true",
        help="Build clean fl-ids-security-project_submission.zip excluding certs_and_keys/, data/, venv/",
    )
    parser.add_argument(
        "--zip-name",
        type=str,
        default="fl-ids-security-project_submission.zip",
        help="Output zip filename when --build-zip is passed",
    )
    args = parser.parse_args()

    check_gitignore()
    check_dataset_sha256()
    check_required_deliverables()
    verify_and_optionally_build_zip(build_zip=args.build_zip, zip_name=args.zip_name)
    print("\nALL SUBMISSION CHECKS PASSED.")


if __name__ == "__main__":
    main()

"""Generate local Root CA, Server TLS cert (SAN=localhost,127.0.0.1), untrusted test cert,
and 5 distinct ECDSA P-384 client keypairs (4 authorized + 1 unregistered) under certs_and_keys/.

Produces:
- certs_and_keys/ca.key, ca.crt
- certs_and_keys/server.key, server.crt            (signed by ca.crt, SAN=DNS:localhost,IP:127.0.0.1)
- certs_and_keys/untrusted_ca.key, untrusted_ca.crt
- certs_and_keys/untrusted_server.key, untrusted_server.crt  (for TLS negative test only)
- certs_and_keys/client1..4.{key,pub,pub.pem}      (4 authorized clients, ECDSA P-384)
- certs_and_keys/client5_unregistered.{key,pub,pub.pem} (5th unregistered client, ECDSA P-384)
- certs_and_keys/authorized_keys.txt               (4 authorized public keys in OpenSSH format)
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
from pathlib import Path
from typing import List, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = PROJECT_ROOT / "certs_and_keys"


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _generate_ca(
    common_name: str,
    validity_days: int = 365,
) -> Tuple[rsa.RSAPrivateKey, x509.Certificate]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "TR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FL-IDS Security Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = _utc_now()
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return ca_key, ca_cert


def _generate_server_cert(
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    common_name: str = "localhost",
    validity_days: int = 365,
) -> Tuple[rsa.RSAPrivateKey, x509.Certificate]:
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "TR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FL-IDS Security Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = _utc_now()
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return server_key, server_cert


def _generate_ecdsa_client_keypair(
    out_dir: Path,
    name: str,
) -> Tuple[str, str]:
    """Generate a distinct ECDSA P-384 (SECP384R1) keypair compatible with Flower SuperNode Auth."""
    priv = ec.generate_private_key(ec.SECP384R1())
    pub = priv.public_key()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_ssh = (
        pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode("ascii")
        + f" {name}"
    )
    pub_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp = hashlib.sha256(pub_der).hexdigest()[:24]

    _write_bytes(out_dir / f"{name}.key", priv_pem)
    _write_bytes(out_dir / f"{name}.pub.pem", pub_pem)
    _write_bytes(out_dir / f"{name}.pub", (pub_ssh + "\n").encode("ascii"))
    return pub_ssh, fp


def generate_all(out_dir: Path, num_authorized_clients: int = 4) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Local Trusted Root CA
    ca_key, ca_cert = _generate_ca("FL-IDS Local Root CA")
    _write_bytes(
        out_dir / "ca.key",
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    _write_bytes(out_dir / "ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM))

    # 2. Server TLS Certificate (SAN=DNS:localhost,IP:127.0.0.1)
    srv_key, srv_cert = _generate_server_cert(ca_key, ca_cert, common_name="localhost")
    _write_bytes(
        out_dir / "server.key",
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    _write_bytes(out_dir / "server.crt", srv_cert.public_bytes(serialization.Encoding.PEM))

    # 3. Untrusted Rogue CA + Server Certificate (used strictly for tls_invalid_cert.log test)
    bad_ca_key, bad_ca_cert = _generate_ca("FL-IDS Untrusted Rogue CA")
    bad_srv_key, bad_srv_cert = _generate_server_cert(
        bad_ca_key, bad_ca_cert, common_name="localhost"
    )
    _write_bytes(
        out_dir / "untrusted_ca.key",
        bad_ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    _write_bytes(
        out_dir / "untrusted_ca.crt", bad_ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    _write_bytes(
        out_dir / "untrusted_server.key",
        bad_srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    _write_bytes(
        out_dir / "untrusted_server.crt",
        bad_srv_cert.public_bytes(serialization.Encoding.PEM),
    )

    # 4. 4 Authorized Client Keypairs + 1 Unregistered 5th Client Keypair
    authorized_lines: List[str] = []
    fingerprints: List[str] = []

    print(f"[generate_certs] Output directory: {out_dir}")
    print("[generate_certs] Generated Local Root CA     : ca.crt, ca.key")
    print("[generate_certs] Generated Server TLS cert   : server.crt, server.key (SAN=DNS:localhost,IP:127.0.0.1)")
    print("[generate_certs] Generated Untrusted test CA : untrusted_server.crt, untrusted_server.key")

    for cid in range(1, num_authorized_clients + 1):
        name = f"client{cid}"
        ssh_line, fp = _generate_ecdsa_client_keypair(out_dir, name)
        authorized_lines.append(ssh_line)
        fingerprints.append(fp)
        print(f"[generate_certs] Authorized   {name:20s} : {name}.key / {name}.pub (SHA256:{fp})")

    unreg_name = "client5_unregistered"
    _, unreg_fp = _generate_ecdsa_client_keypair(out_dir, unreg_name)
    fingerprints.append(unreg_fp)
    print(
        f"[generate_certs] Unregistered {unreg_name:20s} : "
        f"{unreg_name}.key / {unreg_name}.pub (SHA256:{unreg_fp})"
    )

    if len(set(fingerprints)) != len(fingerprints):
        raise RuntimeError("Duplicate key fingerprint detected!")

    auth_keys_path = out_dir / "authorized_keys.txt"
    auth_keys_path.write_text("\n".join(authorized_lines) + "\n", encoding="ascii")
    print(
        f"[generate_certs] Saved {len(authorized_lines)} authorized public keys to {auth_keys_path}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate CA, TLS server cert, and ECDSA P-384 client keys for FL-IDS."
    )
    parser.add_argument(
        "--out-dir",
        type=str,
        default=str(DEFAULT_OUT_DIR),
        help="Destination directory (default: certs_and_keys/)",
    )
    args = parser.parse_args()
    generate_all(Path(args.out_dir))


if __name__ == "__main__":
    main()

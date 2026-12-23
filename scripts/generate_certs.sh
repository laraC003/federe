#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${1:-${PROJECT_ROOT}/certs_and_keys}"
mkdir -p "${OUT_DIR}"

if command -v openssl >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then
  echo "[generate_certs.sh] Using OpenSSL + ssh-keygen -> ${OUT_DIR}"

  # 1. Local Root CA
  openssl genrsa -out "${OUT_DIR}/ca.key" 4096 2>/dev/null
  openssl req -x509 -new -nodes -key "${OUT_DIR}/ca.key" -sha256 -days 365 \
    -subj "/C=TR/O=FL-IDS Security Lab/CN=FL-IDS Local Root CA" \
    -out "${OUT_DIR}/ca.crt"

  # 2. Server TLS Certificate with SAN=DNS:localhost,IP:127.0.0.1
  cat > "${OUT_DIR}/server_san.cnf" <<'EOF'
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = TR
O = FL-IDS Security Lab
CN = localhost

[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF

  openssl genrsa -out "${OUT_DIR}/server.key" 2048 2>/dev/null
  openssl req -new -key "${OUT_DIR}/server.key" -out "${OUT_DIR}/server.csr" \
    -config "${OUT_DIR}/server_san.cnf"
  openssl x509 -req -in "${OUT_DIR}/server.csr" \
    -CA "${OUT_DIR}/ca.crt" -CAkey "${OUT_DIR}/ca.key" -CAcreateserial \
    -out "${OUT_DIR}/server.crt" -days 365 -sha256 \
    -extfile "${OUT_DIR}/server_san.cnf" -extensions v3_req

  # 3. Untrusted Rogue CA + Server Certificate (for negative TLS test)
  openssl genrsa -out "${OUT_DIR}/untrusted_ca.key" 4096 2>/dev/null
  openssl req -x509 -new -nodes -key "${OUT_DIR}/untrusted_ca.key" -sha256 -days 365 \
    -subj "/C=TR/O=FL-IDS Security Lab/CN=FL-IDS Untrusted Rogue CA" \
    -out "${OUT_DIR}/untrusted_ca.crt"
  openssl genrsa -out "${OUT_DIR}/untrusted_server.key" 2048 2>/dev/null
  openssl req -new -key "${OUT_DIR}/untrusted_server.key" -out "${OUT_DIR}/untrusted_server.csr" \
    -config "${OUT_DIR}/server_san.cnf"
  openssl x509 -req -in "${OUT_DIR}/untrusted_server.csr" \
    -CA "${OUT_DIR}/untrusted_ca.crt" -CAkey "${OUT_DIR}/untrusted_ca.key" -CAcreateserial \
    -out "${OUT_DIR}/untrusted_server.crt" -days 365 -sha256 \
    -extfile "${OUT_DIR}/server_san.cnf" -extensions v3_req
  rm -f "${OUT_DIR}/server.csr" "${OUT_DIR}/untrusted_server.csr" "${OUT_DIR}/server_san.cnf" \
        "${OUT_DIR}/ca.srl" "${OUT_DIR}/untrusted_ca.srl"

  # 4. 4 Authorized + 1 Unregistered ECDSA P-384 Client Keypairs
  : > "${OUT_DIR}/authorized_keys.txt"
  for name in client1 client2 client3 client4 client5_unregistered; do
    openssl ecparam -name secp384r1 -genkey -noout | \
      openssl pkcs8 -topk8 -nocrypt -out "${OUT_DIR}/${name}.key"
    openssl pkey -in "${OUT_DIR}/${name}.key" -pubout -out "${OUT_DIR}/${name}.pub.pem"
    PUB_SSH="$(ssh-keygen -i -m PKCS8 -f "${OUT_DIR}/${name}.pub.pem") ${name}"
    echo "${PUB_SSH}" > "${OUT_DIR}/${name}.pub"
    if [[ "${name}" != "client5_unregistered" ]]; then
      echo "${PUB_SSH}" >> "${OUT_DIR}/authorized_keys.txt"
    fi
  done

  echo "[generate_certs.sh] Done. Authorized keys written to ${OUT_DIR}/authorized_keys.txt"
else
  # Fallback to cross-platform Python cryptography generator
  if [[ -x "${PROJECT_ROOT}/venv/bin/python" ]]; then
    PYTHON_EXE="${PROJECT_ROOT}/venv/bin/python"
  elif [[ -x "${PROJECT_ROOT}/venv/Scripts/python.exe" ]]; then
    PYTHON_EXE="${PROJECT_ROOT}/venv/Scripts/python.exe"
  else
    PYTHON_EXE="python3"
  fi
  echo "[generate_certs.sh] OpenSSL/ssh-keygen not found; delegating to generate_certs.py"
  "${PYTHON_EXE}" "${SCRIPT_DIR}/generate_certs.py" --out-dir "${OUT_DIR}"
fi

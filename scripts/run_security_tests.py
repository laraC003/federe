"""Run mandatory Phase 3 TLS 1.2/1.3 and Client Authentication security tests.

Generates verified evidence logs under ``evidence/logs/``:
1. ``evidence/logs/tls_invalid_cert.log``:
   Untrusted server certificate rejection (strict CA verification, never disabled).
2. ``evidence/logs/auth_4_positive.log``:
   TLS 1.2/1.3 handshake probe + all 4 authorized clients connecting and completing a round.
3. ``evidence/logs/auth_3_negative.log``:
   (i) Unregistered 5th client rejected (UNAUTHENTICATED),
   (ii) Wrong private key for authorized public key rejected (UNAUTHENTICATED),
   (iii) Revoked client (removed from authorized_keys.txt) rejected (UNAUTHENTICATED).
"""

from __future__ import annotations

import datetime
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PYTHON_EXE = Path(sys.executable)
CERTS_DIR = PROJECT_ROOT / "certs_and_keys"
LOGS_DIR = PROJECT_ROOT / "evidence" / "logs"
RESULTS_DIR = PROJECT_ROOT / "results"


def _ts() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _wait_for_port(host: str, port: int, proc: subprocess.Popen, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stdout, stderr = proc.communicate(timeout=5)
            raise RuntimeError(
                f"Server exited early (code={proc.returncode}).\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.25)
    raise TimeoutError(f"Timed out waiting for server on {host}:{port}")


def _probe_tls_handshake(host: str, port: int, ca_cert: Path) -> Tuple[str, Tuple[str, str, int], str]:
    """Verify server cert with Python SSLContext and report negotiated TLS version & cipher."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_cert))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    with socket.create_connection((host, port), timeout=5.0) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
            version = tls_sock.version() or "unknown"
            cipher = tls_sock.cipher() or ("unknown", "unknown", 0)
            cert = tls_sock.getpeercert()
            subject = str(cert.get("subject", "")) if cert else ""
            return version, cipher, subject


def _stop_proc(proc: subprocess.Popen) -> Tuple[str, str]:
    if proc.poll() is None:
        proc.terminate()
        try:
            return proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.communicate(timeout=5)
    return proc.communicate(timeout=5)


def test_1_tls_invalid_cert() -> None:
    """Test 1: Reject server presenting a certificate signed by an untrusted CA."""
    port = 8081
    log_path = LOGS_DIR / "tls_invalid_cert.log"
    lines: List[str] = [
        f"=== PHASE 3 SECURITY TEST 1: TLS INVALID / UNTRUSTED SERVER CERTIFICATE ({_ts()}) ===",
        "Objective : Verify that client strictly validates server TLS certificate against",
        "            certs_and_keys/ca.crt and REJECTS an untrusted server certificate.",
        f"Server    : 127.0.0.1:{port} using certs_and_keys/untrusted_server.crt (Rogue CA)",
        "Client    : client1 trusting ONLY certs_and_keys/ca.crt (certificate verification ENABLED)",
        "",
    ]

    server_cmd = [
        str(PYTHON_EXE), "-u", str(PROJECT_ROOT / "src" / "fl_server.py"),
        "--host", "127.0.0.1",
        "--port", str(port),
        "--rounds", "1",
        "--num-clients", "1",
        "--output-prefix", "sec_test_invalid_cert",
        "--tls",
        "--ca-cert", str(CERTS_DIR / "untrusted_ca.crt"),
        "--server-cert", str(CERTS_DIR / "untrusted_server.crt"),
        "--server-key", str(CERTS_DIR / "untrusted_server.key"),
        "--authorized-keys", str(CERTS_DIR / "authorized_keys.txt"),
    ]
    client_cmd = [
        str(PYTHON_EXE), "-u", str(PROJECT_ROOT / "src" / "fl_client.py"),
        "--client-id", "1",
        "--data-mode", "iid",
        "--seed", "42",
        "--server-address", f"127.0.0.1:{port}",
        "--tls",
        "--ca-cert", str(CERTS_DIR / "ca.crt"),
        "--client-key", str(CERTS_DIR / "client1.key"),
        "--max-retries", "0",
    ]

    srv = subprocess.Popen(
        server_cmd, cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        _wait_for_port("127.0.0.1", port, srv)

        # Direct SSLContext probe to record exact X.509 verification error
        try:
            _probe_tls_handshake("127.0.0.1", port, CERTS_DIR / "ca.crt")
            raise AssertionError("SSL probe unexpectedly trusted untrusted_server.crt!")
        except ssl.SSLCertVerificationError as exc:
            lines.append(f"[TLS Probe] Expected SSLCertVerificationError: {exc}")

        # Actual Flower gRPC client connection attempt
        res = subprocess.run(
            client_cmd, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30
        )
        lines.append(f"[Flower Client] ExitCode={res.returncode}")
        lines.append("--- Client STDOUT ---")
        lines.append(res.stdout.strip())
        lines.append("--- Client STDERR ---")
        lines.append(res.stderr.strip())

        if res.returncode == 0:
            raise AssertionError("FAIL: Client unexpectedly succeeded with untrusted server cert!")
        combined = (res.stdout + "\n" + res.stderr).lower()
        if "certificate_verify_failed" not in combined and "ssl" not in combined and "unavailable" not in combined:
            raise AssertionError("FAIL: Expected TLS/SSL verification error in client output.")

        lines.append("")
        lines.append("RESULT: PASS — Untrusted server certificate strictly REJECTED during TLS handshake.")
    finally:
        s_out, s_err = _stop_proc(srv)
        lines.append("")
        lines.append("--- Server STDOUT ---")
        lines.append(s_out.strip())
        if s_err.strip():
            lines.append("--- Server STDERR (tail) ---")
            lines.append("\n".join(s_err.strip().splitlines()[-20:]))

    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[SecurityTest 1] PASS -> {log_path}")


def test_2_auth_4_positive() -> None:
    """Test 2: All 4 authorized clients connect over TLS 1.2/1.3 and pass ECDSA auth."""
    port = 8082
    log_path = LOGS_DIR / "auth_4_positive.log"
    auth_audit = LOGS_DIR / "_tmp_auth_4_positive_audit.log"
    if auth_audit.exists():
        auth_audit.unlink()

    lines: List[str] = [
        f"=== PHASE 3 SECURITY TEST 2: 4 AUTHORIZED CLIENTS POSITIVE TLS+AUTH ({_ts()}) ===",
        "Objective : Verify TLS 1.2/1.3 encryption + ECDSA P-384 authentication for all 4",
        "            authorized clients (client1..client4) listed in authorized_keys.txt.",
        f"Server    : 127.0.0.1:{port} using certs_and_keys/server.crt + authorized_keys.txt",
        "",
    ]

    server_cmd = [
        str(PYTHON_EXE), "-u", str(PROJECT_ROOT / "src" / "fl_server.py"),
        "--host", "127.0.0.1",
        "--port", str(port),
        "--rounds", "1",
        "--num-clients", "4",
        "--seed", "42",
        "--output-prefix", "sec_test_auth_4_positive",
        "--tls",
        "--certs-dir", str(CERTS_DIR),
        "--auth-log", str(auth_audit),
    ]

    srv = subprocess.Popen(
        server_cmd, cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    client_procs: List[Tuple[int, subprocess.Popen]] = []
    try:
        _wait_for_port("127.0.0.1", port, srv)

        tls_ver, cipher, subject = _probe_tls_handshake("127.0.0.1", port, CERTS_DIR / "ca.crt")
        lines.append(
            f"[TLS Probe] Verified server certificate against ca.crt | "
            f"Negotiated Protocol={tls_ver} | Cipher={cipher[0]} ({cipher[2]}-bit) | Subject={subject}"
        )
        lines.append("")

        for cid in range(1, 5):
            cmd = [
                str(PYTHON_EXE), "-u", str(PROJECT_ROOT / "src" / "fl_client.py"),
                "--client-id", str(cid),
                "--data-mode", "iid",
                "--seed", "42",
                "--server-address", f"127.0.0.1:{port}",
                "--local-epochs", "1",
                "--tls",
                "--certs-dir", str(CERTS_DIR),
                "--max-retries", "5",
            ]
            p = subprocess.Popen(
                cmd, cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            client_procs.append((cid, p))

        s_out, s_err = srv.communicate(timeout=90)
        lines.append(f"[Server] ExitCode={srv.returncode}")
        lines.append("--- Server STDOUT (includes [ServerAuth] ALLOW entries) ---")
        lines.append(s_out.strip())
        lines.append("")

        all_ok = srv.returncode == 0
        for cid, p in client_procs:
            c_out, c_err = p.communicate(timeout=30)
            lines.append(f"[Client {cid}] ExitCode={p.returncode}")
            lines.append(c_out.strip())
            if p.returncode != 0:
                all_ok = False
                lines.append(f"--- Client {cid} STDERR ---")
                lines.append(c_err.strip())

        audit_text = auth_audit.read_text(encoding="utf-8") if auth_audit.exists() else ""
        for cid in range(1, 5):
            expected_marker = f"authorized_client=client{cid}"
            if expected_marker not in audit_text or "[ServerAuth] ALLOW" not in audit_text:
                all_ok = False
                lines.append(f"MISSING expected ALLOW audit entry for client{cid}")

        if not all_ok:
            raise AssertionError("FAIL: Not all 4 authorized clients succeeded over TLS+Auth.")

        lines.append("")
        lines.append(
            "RESULT: PASS — All 4 authorized clients authenticated via ECDSA P-384 over "
            f"{tls_ver} and completed FL Round 1 cleanly."
        )
    finally:
        for _, p in client_procs:
            _stop_proc(p)
        if srv.poll() is None:
            _stop_proc(srv)
        if auth_audit.exists():
            auth_audit.unlink()
        # Clean up temporary sec_test_auth_4_positive* artifacts from results/
        for artifact in RESULTS_DIR.glob("sec_test_auth_4_positive*"):
            artifact.unlink(missing_ok=True)

    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[SecurityTest 2] PASS -> {log_path}")


def test_3_auth_3_negative() -> None:
    """Test 3: Reject (i) unregistered 5th client, (ii) wrong private key, (iii) revoked client."""
    port = 8083
    log_path = LOGS_DIR / "auth_3_negative.log"
    auth_audit = LOGS_DIR / "_tmp_auth_3_negative_audit.log"
    if auth_audit.exists():
        auth_audit.unlink()

    lines: List[str] = [
        f"=== PHASE 3 SECURITY TEST 3: 3 NEGATIVE CLIENT AUTH TESTS ({_ts()}) ===",
        "Objective : Verify that over valid TLS 1.2/1.3, the server strictly rejects:",
        "            (i)   Unregistered 5th client (client5_unregistered),",
        "            (ii)  Wrong private key (authorized client1.pub signed with client5_unregistered.key),",
        "            (iii) Revoked client (client4 removed from authorized_keys.txt).",
        f"Server    : 127.0.0.1:{port} using certs_and_keys/server.crt + ECDSA ServerAuthInterceptor",
        "",
    ]

    with tempfile.TemporaryDirectory() as tmpdir:
        # Use a temporary working copy of authorized_keys.txt so live revocation does not
        # alter certs_and_keys/authorized_keys.txt permanently.
        active_auth_keys = Path(tmpdir) / "authorized_keys.txt"
        original_lines = (CERTS_DIR / "authorized_keys.txt").read_text(encoding="utf-8").splitlines()
        active_auth_keys.write_text("\n".join(original_lines) + "\n", encoding="utf-8")

        server_cmd = [
            str(PYTHON_EXE), "-u", str(PROJECT_ROOT / "src" / "fl_server.py"),
            "--host", "127.0.0.1",
            "--port", str(port),
            "--rounds", "1",
            "--num-clients", "4",
            "--output-prefix", "sec_test_auth_3_negative",
            "--tls",
            "--certs-dir", str(CERTS_DIR),
            "--authorized-keys", str(active_auth_keys),
            "--auth-log", str(auth_audit),
        ]

        srv = subprocess.Popen(
            server_cmd, cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            _wait_for_port("127.0.0.1", port, srv)

            # (i) Unregistered 5th client
            lines.append("------------------------------------------------------------")
            lines.append("[CASE (i)] Unregistered 5th client (client5_unregistered.key)")
            cmd_i = [
                str(PYTHON_EXE), "-u", str(PROJECT_ROOT / "src" / "fl_client.py"),
                "--client-id", "5",
                "--data-mode", "iid",
                "--seed", "42",
                "--server-address", f"127.0.0.1:{port}",
                "--tls",
                "--certs-dir", str(CERTS_DIR),
                "--client-key", str(CERTS_DIR / "client5_unregistered.key"),
                "--client-label", "client5_unregistered",
                "--max-retries", "0",
            ]
            res_i = subprocess.run(cmd_i, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30)
            lines.append(f"Client ExitCode={res_i.returncode}")
            lines.append("Client STDOUT: " + res_i.stdout.strip())
            lines.append("Client STDERR (tail): " + "\n".join(res_i.stderr.strip().splitlines()[-8:]))
            if res_i.returncode == 0 or "UNAUTHENTICATED" not in (res_i.stdout + res_i.stderr):
                raise AssertionError("FAIL Case (i): Unregistered 5th client was NOT rejected with UNAUTHENTICATED!")
            lines.append("Case (i) Verdict: PASS (REJECTED with StatusCode.UNAUTHENTICATED)")
            lines.append("")

            # (ii) Wrong private key (claims authorized client1.pub, signs with client5_unregistered.key)
            lines.append("------------------------------------------------------------")
            lines.append("[CASE (ii)] Wrong private key (claimed client1.pub, signed with client5_unregistered.key)")
            cmd_ii = [
                str(PYTHON_EXE), "-u", str(PROJECT_ROOT / "src" / "fl_client.py"),
                "--client-id", "1",
                "--data-mode", "iid",
                "--seed", "42",
                "--server-address", f"127.0.0.1:{port}",
                "--tls",
                "--certs-dir", str(CERTS_DIR),
                "--client-key", str(CERTS_DIR / "client5_unregistered.key"),
                "--client-pub", str(CERTS_DIR / "client1.pub"),
                "--client-label", "client1_wrong_private_key",
                "--max-retries", "0",
            ]
            res_ii = subprocess.run(cmd_ii, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30)
            lines.append(f"Client ExitCode={res_ii.returncode}")
            lines.append("Client STDOUT: " + res_ii.stdout.strip())
            lines.append("Client STDERR (tail): " + "\n".join(res_ii.stderr.strip().splitlines()[-8:]))
            if res_ii.returncode == 0 or "UNAUTHENTICATED" not in (res_ii.stdout + res_ii.stderr):
                raise AssertionError("FAIL Case (ii): Wrong private key was NOT rejected with UNAUTHENTICATED!")
            lines.append("Case (ii) Verdict: PASS (REJECTED with StatusCode.UNAUTHENTICATED — invalid ECDSA signature)")
            lines.append("")

            # (iii) Revoked client (remove client4 from active authorized_keys.txt, ensure mtime advances)
            lines.append("------------------------------------------------------------")
            lines.append("[CASE (iii)] Revoked client (client4 removed live from authorized_keys.txt)")
            time.sleep(0.05)
            revoked_lines = [ln for ln in original_lines if not ln.strip().endswith(" client4")]
            assert len(revoked_lines) == 3, f"Expected 3 remaining keys after revoking client4, got {len(revoked_lines)}"
            active_auth_keys.write_text("\n".join(revoked_lines) + "\n", encoding="utf-8")
            lines.append(
                f"Revoked client4 from authorized_keys.txt (remaining authorized keys: {len(revoked_lines)})"
            )

            cmd_iii = [
                str(PYTHON_EXE), "-u", str(PROJECT_ROOT / "src" / "fl_client.py"),
                "--client-id", "4",
                "--data-mode", "iid",
                "--seed", "42",
                "--server-address", f"127.0.0.1:{port}",
                "--tls",
                "--certs-dir", str(CERTS_DIR),
                "--client-key", str(CERTS_DIR / "client4.key"),
                "--client-label", "client4_revoked",
                "--max-retries", "0",
            ]
            res_iii = subprocess.run(cmd_iii, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30)
            lines.append(f"Client ExitCode={res_iii.returncode}")
            lines.append("Client STDOUT: " + res_iii.stdout.strip())
            lines.append("Client STDERR (tail): " + "\n".join(res_iii.stderr.strip().splitlines()[-8:]))
            if res_iii.returncode == 0 or "UNAUTHENTICATED" not in (res_iii.stdout + res_iii.stderr):
                raise AssertionError("FAIL Case (iii): Revoked client4 was NOT rejected with UNAUTHENTICATED!")
            lines.append("Case (iii) Verdict: PASS (REJECTED with StatusCode.UNAUTHENTICATED — revoked key)")
            lines.append("")

            audit_text = auth_audit.read_text(encoding="utf-8") if auth_audit.exists() else ""
            lines.append("------------------------------------------------------------")
            lines.append("--- Server [ServerAuth] Audit Log ---")
            lines.append(audit_text.strip())
            lines.append("")

            for expected in (
                "claimed_id=client5_unregistered",
                "reason=invalid_ecdsa_signature",
                "claimed_id=client4_revoked",
            ):
                if expected not in audit_text:
                    raise AssertionError(f"Missing expected server audit entry: {expected}")

            lines.append(
                "RESULT: PASS — All 3 negative authentication cases (unregistered, wrong key, revoked) strictly REJECTED."
            )
        finally:
            _stop_proc(srv)
            if auth_audit.exists():
                auth_audit.unlink()

    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[SecurityTest 3] PASS -> {log_path}")


def main() -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    test_1_tls_invalid_cert()
    test_2_auth_4_positive()
    test_3_auth_3_negative()
    print("\n[SecurityTests] ALL 3 MANDATORY SECURITY TEST SUITES PASSED.")


if __name__ == "__main__":
    main()

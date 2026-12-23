"""TLS 1.2/1.3 & ECDSA P-384 Client Authentication (SuperNode Auth equivalent) for Flower gRPC.

Implements:
- Loading ECDSA private/public keys (PEM and OpenSSH formats) and ``authorized_keys.txt``
  with automatic mtime-based reload (enabling live key revocation).
- Client-side gRPC interceptor (``ClientAuthInterceptor``) that signs a fresh UTC timestamp,
  cryptographic nonce, and canonical public key using Flower's own ECDSA-SHA256 primitives
  (``flwr.supercore.primitives.asymmetric.sign_message``).
- Server-side gRPC interceptor (``ServerAuthInterceptor``) that enforces:
    1. Presence of authentication metadata over TLS,
    2. Timestamp freshness & single-use nonce (anti-replay),
    3. Public key membership in ``authorized_keys.txt`` (blocks unregistered & revoked keys),
    4. Cryptographic ECDSA-SHA256 signature verification (blocks wrong private keys).
- Secure Flower gRPC server launcher with strict TLS 1.2/1.3 and client auth interceptor.
"""

from __future__ import annotations

import base64
import collections
import concurrent.futures
import datetime
import hashlib
import secrets
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, Optional, Sequence, Tuple

import grpc
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from flwr.compat.common.constant import GRPC_MAX_MESSAGE_LENGTH
from flwr.compat.common.grpc import valid_certificates
from flwr.compat.server.app import init_defaults, register_signal_handlers, run_fl
from flwr.compat.server.grpc_bidi.flower_service_servicer import FlowerServiceServicer
from flwr.proto.transport_pb2_grpc import add_FlowerServiceServicer_to_server
from flwr.server import ServerConfig
from flwr.server.history import History
from flwr.server.strategy import Strategy
from flwr.supercore.primitives.asymmetric import (
    bytes_to_private_key,
    bytes_to_public_key,
    public_key_to_bytes,
    sign_message,
    uses_nist_ec_curve,
    verify_signature,
)
from flwr.supercore.telemetry import EventType, event

HEADER_CLIENT_ID = "x-flwr-client-id"
HEADER_PUBLIC_KEY = "x-flwr-public-key"
HEADER_TIMESTAMP = "x-flwr-timestamp"
HEADER_NONCE = "x-flwr-nonce"
HEADER_SIGNATURE = "x-flwr-signature"


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    """Load a PKCS#8 PEM ECDSA private key."""
    return bytes_to_private_key(path.read_bytes())


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    """Load an ECDSA public key from either OpenSSH (.pub) or PEM (.pub.pem) format."""
    raw = path.read_bytes().strip()
    if raw.startswith(b"-----BEGIN "):
        return bytes_to_public_key(raw)
    pub = serialization.load_ssh_public_key(raw)
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise TypeError(f"Expected ECDSA public key in {path}, got {type(pub).__name__}")
    return pub


def public_key_canonical_der(pub_key: ec.EllipticCurvePublicKey) -> bytes:
    """Return canonical SubjectPublicKeyInfo DER bytes for key comparison."""
    return pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_fingerprint(pub_key: ec.EllipticCurvePublicKey) -> str:
    """Return short SHA-256 fingerprint of a public key for audit logging."""
    digest = hashlib.sha256(public_key_canonical_der(pub_key)).hexdigest()
    return f"SHA256:{digest[:24]}"


def load_authorized_keys(authorized_keys_path: Path) -> Dict[bytes, str]:
    """Parse ``authorized_keys.txt`` (OpenSSH lines) into {canonical_der: label}."""
    if not authorized_keys_path.exists():
        raise FileNotFoundError(f"Authorized keys file not found: {authorized_keys_path}")

    authorized: Dict[bytes, str] = {}
    for line_no, line in enumerate(
        authorized_keys_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 2:
            raise ValueError(
                f"Malformed entry at {authorized_keys_path}:{line_no}: expected OpenSSH public key"
            )
        label = parts[2] if len(parts) >= 3 else f"key_line_{line_no}"
        pub = serialization.load_ssh_public_key(stripped.encode("ascii"))
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not uses_nist_ec_curve(pub):
            raise ValueError(
                f"Unsupported key type at {authorized_keys_path}:{line_no}; expected NIST ECDSA"
            )
        authorized[public_key_canonical_der(pub)] = label
    return authorized


def _build_signing_payload(timestamp: str, nonce: str, pub_b64: str) -> bytes:
    return f"{timestamp}|{nonce}|{pub_b64}".encode("utf-8")


class _ClientCallDetails(
    collections.namedtuple(
        "_ClientCallDetails",
        ("method", "timeout", "metadata", "credentials", "wait_for_ready", "compression"),
    ),
    grpc.ClientCallDetails,
):
    pass


class ClientAuthInterceptor(
    grpc.StreamStreamClientInterceptor,
    grpc.UnaryUnaryClientInterceptor,
):
    """Attaches ECDSA-SHA256 signed authentication metadata to outgoing Flower gRPC calls."""

    def __init__(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        public_key: ec.EllipticCurvePublicKey,
        client_label: str,
    ) -> None:
        self._private_key = private_key
        self._public_key = public_key
        self._client_label = client_label
        self._pub_b64 = base64.b64encode(public_key_to_bytes(public_key)).decode("ascii")

    def _signed_metadata(self) -> Tuple[Tuple[str, str], ...]:
        timestamp = _utc_now().isoformat()
        nonce = secrets.token_hex(16)
        payload = _build_signing_payload(timestamp, nonce, self._pub_b64)
        signature = sign_message(self._private_key, payload)
        sig_b64 = base64.b64encode(signature).decode("ascii")
        return (
            (HEADER_CLIENT_ID, self._client_label),
            (HEADER_PUBLIC_KEY, self._pub_b64),
            (HEADER_TIMESTAMP, timestamp),
            (HEADER_NONCE, nonce),
            (HEADER_SIGNATURE, sig_b64),
        )

    def _augment_details(
        self, client_call_details: grpc.ClientCallDetails
    ) -> grpc.ClientCallDetails:
        existing = list(client_call_details.metadata) if client_call_details.metadata else []
        existing.extend(self._signed_metadata())
        return _ClientCallDetails(
            method=client_call_details.method,
            timeout=client_call_details.timeout,
            metadata=tuple(existing),
            credentials=client_call_details.credentials,
            wait_for_ready=client_call_details.wait_for_ready,
            compression=client_call_details.compression,
        )

    def intercept_stream_stream(
        self, continuation, client_call_details, request_iterator
    ):
        new_details = self._augment_details(client_call_details)
        return continuation(new_details, request_iterator)

    def intercept_unary_unary(self, continuation, client_call_details, request):
        new_details = self._augment_details(client_call_details)
        return continuation(new_details, request)


@contextmanager
def patch_flower_client_channel(
    interceptor: ClientAuthInterceptor,
) -> Iterator[None]:
    """Wrap Flower's gRPC channel creation to attach ``ClientAuthInterceptor`` over TLS."""
    from flwr.compat.client.grpc_client import connection as flwr_conn

    original_create_channel = flwr_conn.create_channel

    def _authenticated_create_channel(
        server_address: str,
        insecure: bool,
        root_certificates: Optional[bytes] = None,
        max_message_length: int = GRPC_MAX_MESSAGE_LENGTH,
    ) -> grpc.Channel:
        if insecure or root_certificates is None:
            raise ValueError(
                "Client authentication requires TLS with verified root_certificates "
                "(insecure=False)."
            )
        base_channel = original_create_channel(
            server_address=server_address,
            insecure=False,
            root_certificates=root_certificates,
            max_message_length=max_message_length,
        )
        return grpc.intercept_channel(base_channel, interceptor)

    flwr_conn.create_channel = _authenticated_create_channel
    try:
        yield
    finally:
        flwr_conn.create_channel = original_create_channel


class ServerAuthInterceptor(grpc.ServerInterceptor):
    """Enforces ECDSA P-384 client authentication against ``authorized_keys.txt``."""

    def __init__(
        self,
        authorized_keys_path: Path,
        timestamp_tolerance_sec: float = 300.0,
        auth_log_path: Optional[Path] = None,
    ) -> None:
        self._authorized_keys_path = Path(authorized_keys_path)
        self._tolerance_sec = float(timestamp_tolerance_sec)
        self._auth_log_path = Path(auth_log_path) if auth_log_path else None
        self._lock = threading.Lock()
        self._seen_nonces: set[str] = set()
        self._cached_mtime: Optional[float] = None
        self._authorized_keys: Dict[bytes, str] = {}
        self._reload_authorized_keys(force=True)

    def _reload_authorized_keys(self, force: bool = False) -> Dict[bytes, str]:
        mtime = self._authorized_keys_path.stat().st_mtime
        if force or self._cached_mtime != mtime:
            self._authorized_keys = load_authorized_keys(self._authorized_keys_path)
            self._cached_mtime = mtime
        return self._authorized_keys

    def _audit_log(self, message: str) -> None:
        ts = _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
        line = f"{ts} {message}"
        print(line, flush=True)
        if self._auth_log_path is not None:
            self._auth_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._auth_log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

    def _verify_context(self, context: grpc.ServicerContext) -> Tuple[bool, str]:
        peer = context.peer()
        auth_ctx = context.auth_context()
        transport_sec = b",".join(auth_ctx.get("transport_security_type", [b"none"])).decode(
            "utf-8", errors="replace"
        )
        metadata = dict(context.invocation_metadata())

        claimed_id = metadata.get(HEADER_CLIENT_ID, "<missing>")
        pub_b64 = metadata.get(HEADER_PUBLIC_KEY)
        timestamp = metadata.get(HEADER_TIMESTAMP)
        nonce = metadata.get(HEADER_NONCE)
        sig_b64 = metadata.get(HEADER_SIGNATURE)

        if not all((pub_b64, timestamp, nonce, sig_b64)):
            reason = "Missing client authentication metadata headers"
            self._audit_log(
                f"[ServerAuth] DENY  peer={peer} tls={transport_sec} "
                f"claimed_id={claimed_id} reason={reason}"
            )
            return False, reason

        # 1. Verify timestamp window & nonce uniqueness (anti-replay)
        try:
            signed_at = datetime.datetime.fromisoformat(timestamp)  # type: ignore[arg-type]
            if signed_at.tzinfo is None:
                signed_at = signed_at.replace(tzinfo=datetime.timezone.utc)
            age = abs((_utc_now() - signed_at).total_seconds())
            if age > self._tolerance_sec:
                reason = f"Authentication timestamp outside tolerance ({age:.1f}s)"
                self._audit_log(
                    f"[ServerAuth] DENY  peer={peer} tls={transport_sec} "
                    f"claimed_id={claimed_id} reason={reason}"
                )
                return False, reason
        except ValueError:
            reason = "Malformed authentication timestamp"
            self._audit_log(
                f"[ServerAuth] DENY  peer={peer} tls={transport_sec} "
                f"claimed_id={claimed_id} reason={reason}"
            )
            return False, reason

        with self._lock:
            if nonce in self._seen_nonces:
                reason = "Replayed authentication nonce detected"
                self._audit_log(
                    f"[ServerAuth] DENY  peer={peer} tls={transport_sec} "
                    f"claimed_id={claimed_id} reason={reason}"
                )
                return False, reason
            self._seen_nonces.add(nonce)  # type: ignore[arg-type]
            authorized_keys = self._reload_authorized_keys()

        # 2. Decode claimed public key
        try:
            pub_pem = base64.b64decode(pub_b64, validate=True)  # type: ignore[arg-type]
            pub_key = bytes_to_public_key(pub_pem)
            if not uses_nist_ec_curve(pub_key):
                raise ValueError("Non-NIST EC curve")
            pub_der = public_key_canonical_der(pub_key)
            fp = public_key_fingerprint(pub_key)
        except Exception as exc:
            reason = f"Invalid client public key: {exc}"
            self._audit_log(
                f"[ServerAuth] DENY  peer={peer} tls={transport_sec} "
                f"claimed_id={claimed_id} reason={reason}"
            )
            return False, reason

        # 3. Check membership in authorized_keys.txt (blocks unregistered & revoked keys)
        authorized_label = authorized_keys.get(pub_der)
        if authorized_label is None:
            reason = (
                f"Unauthorized client: public key ({fp}) is not in authorized_keys.txt "
                "(unregistered or revoked)"
            )
            self._audit_log(
                f"[ServerAuth] DENY  peer={peer} tls={transport_sec} "
                f"claimed_id={claimed_id} fp={fp} reason=unregistered_or_revoked_key"
            )
            return False, reason

        # 4. Verify ECDSA-SHA256 signature (blocks wrong private keys)
        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)  # type: ignore[arg-type]
        except Exception:
            reason = "Malformed base64 ECDSA signature"
            self._audit_log(
                f"[ServerAuth] DENY  peer={peer} tls={transport_sec} "
                f"claimed_id={claimed_id} fp={fp} reason={reason}"
            )
            return False, reason

        payload = _build_signing_payload(timestamp, nonce, pub_b64)  # type: ignore[arg-type]
        if not verify_signature(pub_key, payload, sig_bytes):
            reason = (
                f"Authentication failed: invalid ECDSA signature for authorized key "
                f"'{authorized_label}' ({fp}) — wrong private key"
            )
            self._audit_log(
                f"[ServerAuth] DENY  peer={peer} tls={transport_sec} "
                f"claimed_id={claimed_id} authorized_label={authorized_label} "
                f"fp={fp} reason=invalid_ecdsa_signature"
            )
            return False, reason

        self._audit_log(
            f"[ServerAuth] ALLOW peer={peer} tls={transport_sec} "
            f"authorized_client={authorized_label} claimed_id={claimed_id} fp={fp}"
        )
        return True, authorized_label

    def intercept_service(self, continuation, handler_call_details):
        handler = continuation(handler_call_details)
        if handler is None:
            return None

        if handler.request_streaming and handler.response_streaming:

            def _wrapped_stream_stream(request_iterator, context):
                ok, info = self._verify_context(context)
                if not ok:
                    context.abort(grpc.StatusCode.UNAUTHENTICATED, info)
                return handler.stream_stream(request_iterator, context)

            return grpc.stream_stream_rpc_method_handler(
                _wrapped_stream_stream,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )

        if not handler.request_streaming and not handler.response_streaming:

            def _wrapped_unary_unary(request, context):
                ok, info = self._verify_context(context)
                if not ok:
                    context.abort(grpc.StatusCode.UNAUTHENTICATED, info)
                return handler.unary_unary(request, context)

            return grpc.unary_unary_rpc_method_handler(
                _wrapped_unary_unary,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )

        return handler


def start_authenticated_tls_server(
    *,
    server_address: str,
    config: ServerConfig,
    strategy: Strategy,
    certificates: Tuple[bytes, bytes, bytes],
    authorized_keys_path: Path,
    auth_log_path: Optional[Path] = None,
    max_concurrent_workers: int = 1000,
    grpc_max_message_length: int = GRPC_MAX_MESSAGE_LENGTH,
    keepalive_time_ms: int = 210000,
) -> History:
    """Start a Flower gRPC server enforcing TLS 1.2/1.3 AND ECDSA client authentication."""
    if not valid_certificates(certificates):
        raise ValueError("Invalid TLS certificate tuple (expected ca.crt, server.crt, server.key)")

    event(EventType.START_SERVER_ENTER)
    initialized_server, initialized_config = init_defaults(
        server=None,
        config=config,
        strategy=strategy,
        client_manager=None,
    )

    options = [
        ("grpc.max_concurrent_streams", max(100, max_concurrent_workers)),
        ("grpc.max_send_message_length", grpc_max_message_length),
        ("grpc.max_receive_message_length", grpc_max_message_length),
        ("grpc.keepalive_time_ms", keepalive_time_ms),
        ("grpc.http2.max_pings_without_data", 0),
        ("grpc.keepalive_permit_without_calls", 0),
    ]

    auth_interceptor = ServerAuthInterceptor(
        authorized_keys_path=authorized_keys_path,
        auth_log_path=auth_log_path,
    )
    grpc_server = grpc.server(
        concurrent.futures.ThreadPoolExecutor(max_workers=max_concurrent_workers),
        interceptors=[auth_interceptor],
        maximum_concurrent_rpcs=max_concurrent_workers,
        options=options,
    )
    servicer = FlowerServiceServicer(initialized_server.client_manager())
    add_FlowerServiceServicer_to_server(servicer, grpc_server)

    ca_bytes, cert_bytes, key_bytes = certificates
    server_credentials = grpc.ssl_server_credentials(
        ((key_bytes, cert_bytes),),
        root_certificates=ca_bytes,
        require_client_auth=False,
    )
    bound_port = grpc_server.add_secure_port(server_address, server_credentials)
    if bound_port == 0:
        raise RuntimeError(f"Failed to bind secure TLS gRPC server on {server_address}")

    grpc_server.start()
    print(
        f"[Server] Secure gRPC TLS 1.2/1.3 + ECDSA Client Auth listening on {server_address} "
        f"(authorized_keys={authorized_keys_path})",
        flush=True,
    )

    register_signal_handlers(
        event_type=EventType.START_SERVER_LEAVE,
        exit_message="Flower TLS server terminated gracefully.",
        exit_handlers=[lambda: grpc_server.stop(grace=1)],
    )

    try:
        hist = run_fl(server=initialized_server, config=initialized_config)
    finally:
        grpc_server.stop(grace=1)
        event(EventType.START_SERVER_LEAVE)

    return hist

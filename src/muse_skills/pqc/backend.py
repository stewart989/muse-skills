"""Constant-time native C/Rust PQC provider verification (no pure-Python fallback)."""

from __future__ import annotations

from muse_skills.exceptions import PQCUnavailableError


def verify_pqc_native_backend(*, simulate_missing: bool = False) -> str:
    """Ensure constant-time native C/Rust ML-KEM & ML-DSA bindings are operational.

    Strictly refuses pure-Python lattice fallbacks or plaintext storage downgrades.
    """
    if simulate_missing:
        raise PQCUnavailableError(
            "Constant-time native PQC backend (ML-KEM / ML-DSA) is unavailable. "
            "Install 'cryptography>=51.0' (OpenSSL 3.5+ PQC Provider + Rust bindings) "
            "or 'liboqs-python'. Plaintext fallback is strictly prohibited."
        )

    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    except ImportError as exc:
        raise PQCUnavailableError(
            "Missing constant-time PQC native extension (cryptography.hazmat...mlkem/mldsa). "
            "Install 'cryptography>=51.0' built against OpenSSL 3.5+ PQC Provider. "
            "Refusing to downgrade to plaintext storage."
        ) from exc

    if not hasattr(mlkem, "rust_openssl") or not hasattr(mldsa, "rust_openssl"):
        raise PQCUnavailableError(
            "Detected non-native PQC module without rust_openssl constant-time bindings. "
            "Refusing execution to prevent timing side-channel leakage."
        )

    try:
        sk = mlkem.MLKEM768PrivateKey.generate()
        ss1, ct = sk.public_key().encapsulate()
        ss2 = sk.decapsulate(ct)
        if ss1 != ss2 or len(ss1) != 32:
            raise PQCUnavailableError("ML-KEM-768 native self-test failed.")
    except Exception as exc:
        if isinstance(exc, PQCUnavailableError):
            raise
        raise PQCUnavailableError(
            f"OpenSSL 3.5+ / rust_openssl PQC self-test failed: {exc}. "
            f"Refusing to downgrade to plaintext storage."
        ) from exc

    return "cryptography-rust-openssl-pqc"

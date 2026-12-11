"""Hardware-adaptive Post-Quantum Cryptography (Hybrid KEM, streaming AEAD, ML-DSA-65)."""

from __future__ import annotations

from muse_skills.pqc.backend import verify_pqc_native_backend
from muse_skills.pqc.hardware import (
    DESKTOP_RAM_THRESHOLD_BYTES,
    AeadAlgorithm,
    HardwareProfile,
    KemAlgorithm,
    detect_available_ram_bytes,
    detect_hardware_aes,
    probe_hardware,
)
from muse_skills.pqc.hybrid import (
    CHUNK_SIZE_BYTES,
    HybridDekEnvelope,
    HybridDetachedSignature,
    HybridKemKeypair,
    HybridKemPublicKey,
    HybridSigningKeypair,
    HybridVerifierPublicKey,
    SessionDekCache,
    decapsulate_dek,
    decrypt_file_hybrid,
    decrypt_stream_hybrid,
    encapsulate_dek,
    encrypt_file_hybrid,
    encrypt_stream_hybrid,
)
from muse_skills.pqc.keystore import (
    OsCredentialKeystore,
    SecureBuffer,
    zeroize_buffer,
)

__all__ = [
    "CHUNK_SIZE_BYTES",
    "DESKTOP_RAM_THRESHOLD_BYTES",
    "AeadAlgorithm",
    "HardwareProfile",
    "HybridDekEnvelope",
    "HybridDetachedSignature",
    "HybridKemKeypair",
    "HybridKemPublicKey",
    "HybridSigningKeypair",
    "HybridVerifierPublicKey",
    "KemAlgorithm",
    "OsCredentialKeystore",
    "SecureBuffer",
    "SessionDekCache",
    "decapsulate_dek",
    "decrypt_file_hybrid",
    "decrypt_stream_hybrid",
    "detect_available_ram_bytes",
    "detect_hardware_aes",
    "encapsulate_dek",
    "encrypt_file_hybrid",
    "encrypt_stream_hybrid",
    "probe_hardware",
    "verify_pqc_native_backend",
    "zeroize_buffer",
]

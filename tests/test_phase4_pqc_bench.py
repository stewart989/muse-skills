"""Phase 4 verification: Hybrid PQC, ML-DSA-65 manifest signing, zeroization & PC benchmarks."""

from __future__ import annotations

import io
import os
import pathlib
import time
import tracemalloc

import pytest

from muse_skills.catalog import SkillRegistry, compile_builtin_manifest_bytes
from muse_skills.exceptions import (
    CryptographicIntegrityError,
    PQCUnavailableError,
)
from muse_skills.pqc.backend import verify_pqc_native_backend
from muse_skills.pqc.hardware import GIB, probe_hardware
from muse_skills.pqc.hybrid import (
    CHUNK_SIZE_BYTES,
    HybridDetachedSignature,
    HybridKemKeypair,
    HybridSigningKeypair,
    SessionDekCache,
    decapsulate_dek,
    decrypt_file_hybrid,
    decrypt_stream_hybrid,
    encapsulate_dek,
    encrypt_file_hybrid,
    encrypt_stream_hybrid,
)
from muse_skills.pqc.keystore import OsCredentialKeystore
from muse_skills.security.audit import write_secure_file_0600


def test_pqc_backend_requires_constant_time_native_extension() -> None:
    provider = verify_pqc_native_backend()
    assert provider == "cryptography-rust-openssl-pqc"

    with pytest.raises(PQCUnavailableError, match="Plaintext fallback is strictly prohibited"):
        verify_pqc_native_backend(simulate_missing=True)


def test_hardware_adaptive_routing_tiers() -> None:
    desktop_aes = probe_hardware(
        prefer_mlkem_1024=True,
        override_has_hw_aes=True,
        override_available_ram_bytes=16 * GIB,
    )
    assert desktop_aes.aead_algorithm == "AES-256-GCM"
    assert desktop_aes.supports_mlkem_1024 is True
    assert desktop_aes.kem_algorithm == "ML-KEM-1024"

    low_power_no_aes = probe_hardware(
        prefer_mlkem_1024=True,
        override_has_hw_aes=False,
        override_available_ram_bytes=4 * GIB,
    )
    assert low_power_no_aes.aead_algorithm == "ChaCha20-Poly1305"
    assert low_power_no_aes.supports_mlkem_1024 is False
    assert low_power_no_aes.kem_algorithm == "ML-KEM-768"
    assert low_power_no_aes.enable_session_dek_cache is True
    assert low_power_no_aes.session_dek_ttl_seconds == 300


@pytest.mark.parametrize(
    ("kem_alg", "has_aes"),
    [
        ("ML-KEM-768", True),
        ("ML-KEM-768", False),
        ("ML-KEM-1024", True),
    ],
)
def test_hybrid_kem_and_64kb_streaming_aead_roundtrip_and_tamper_rejection(
    kem_alg: str, has_aes: bool
) -> None:
    profile = probe_hardware(
        prefer_mlkem_1024=(kem_alg == "ML-KEM-1024"),
        override_has_hw_aes=has_aes,
        override_available_ram_bytes=16 * GIB,
    )
    kp = HybridKemKeypair.generate(profile.kem_algorithm)

    # Multi-chunk non-aligned payload (~2.3 chunks of 64 KB)
    plaintext = os.urandom(CHUNK_SIZE_BYTES * 2 + 19_137)
    cipher_io = io.BytesIO()
    enc_dek_refs: list[bytearray] = []

    written = encrypt_stream_hybrid(
        io.BytesIO(plaintext),
        cipher_io,
        kp.public_key,
        profile=profile,
        on_dek_allocated=enc_dek_refs.append,
    )
    assert written == len(plaintext)
    # Proof of DEK memory zeroization after encrypt finally block
    assert len(enc_dek_refs) == 1
    assert enc_dek_refs[0] == bytearray(32)

    ciphertext_bytes = cipher_io.getvalue()
    plain_out = io.BytesIO()
    dec_dek_refs: list[bytearray] = []
    read_back = decrypt_stream_hybrid(
        io.BytesIO(ciphertext_bytes),
        plain_out,
        kp,
        on_dek_allocated=dec_dek_refs.append,
    )
    assert read_back == len(plaintext)
    assert plain_out.getvalue() == plaintext
    assert len(dec_dek_refs) == 1
    assert dec_dek_refs[0] == bytearray(32)

    # Tamper 1 bit near end of ciphertext -> must fail auth and STILL zeroize DEK buffer!
    tampered = bytearray(ciphertext_bytes)
    tampered[-5] ^= 0x01
    fail_dek_refs: list[bytearray] = []
    with pytest.raises(CryptographicIntegrityError):
        decrypt_stream_hybrid(
            io.BytesIO(bytes(tampered)),
            io.BytesIO(),
            kp,
            on_dek_allocated=fail_dek_refs.append,
        )
    assert len(fail_dek_refs) == 1
    assert fail_dek_refs[0] == bytearray(32)

    # Truncate stream mid-way -> must fail premature EOF check
    with pytest.raises(CryptographicIntegrityError):
        decrypt_stream_hybrid(
            io.BytesIO(ciphertext_bytes[:-30]),
            io.BytesIO(),
            kp,
        )


def test_session_dek_envelope_ttl_reuse_and_expiry_zeroization() -> None:
    fake_now = [1000.0]
    cache = SessionDekCache(ttl_seconds=300.0, clock=lambda: fake_now[0])
    kp = HybridKemKeypair.generate("ML-KEM-768")

    env1, dek1, hit1 = cache.get_or_create(kp.public_key, aead_algorithm="AES-256-GCM")
    env2, dek2, hit2 = cache.get_or_create(kp.public_key, aead_algorithm="AES-256-GCM")
    assert hit1 is False
    assert hit2 is True
    assert env1 == env2
    assert dek1.raw == dek2.raw
    dek1.close()
    dek2.close()

    # Advance clock past 300s TTL -> must rotate envelope and zeroize old cached DEK
    fake_now[0] += 301.0
    env3, dek3, hit3 = cache.get_or_create(kp.public_key, aead_algorithm="AES-256-GCM")
    assert hit3 is False
    assert env3.mlkem_ciphertext != env1.mlkem_ciphertext
    dek3.close()
    cache.clear()


def test_os_keystore_roundtrip_and_seed_zeroization(tmp_path: pathlib.Path) -> None:
    keystore = OsCredentialKeystore(tmp_path / "vault")
    kem_kp = HybridKemKeypair.generate("ML-KEM-768")
    with kem_kp.export_secret_seed() as seed_buf:
        raw_ref = seed_buf.raw
        keystore.store_master_secret("primary_kem", seed_buf)
    assert raw_ref == bytearray(96)

    with keystore.load_master_secret("primary_kem") as loaded_seed:
        loaded_ref = loaded_seed.raw
        restored_kp = HybridKemKeypair.from_secret_seed(loaded_seed, "ML-KEM-768")
    assert loaded_ref == bytearray(96)
    assert restored_kp.public_key == kem_kp.public_key


def test_skill_registry_ed25519_mldsa65_signature_and_poisoning_rejection(
    tmp_path: pathlib.Path,
) -> None:
    rt_dir = tmp_path / "signed_registry"
    signer = HybridSigningKeypair.generate()
    manifest_path, sig_path = SkillRegistry.write_and_sign_bundle(rt_dir, signer)

    registry = SkillRegistry.load_verified_bundle(rt_dir, signer.public_key)
    assert len(registry) == 300
    assert registry.get("144").staleness_sla_seconds == 900
    assert registry.get("216").local_display_only_secrets is True

    # Poison 1 character in manifest JSON (preserving 0600 file mode) -> must reject loading
    orig_manifest = manifest_path.read_bytes()
    poisoned = orig_manifest.replace(b'"900"', b'"999"', 1)
    if poisoned == orig_manifest:
        poisoned = orig_manifest.replace(b"900", b"999", 1)
    write_secure_file_0600(manifest_path, poisoned)
    with pytest.raises(CryptographicIntegrityError):
        SkillRegistry.load_verified_bundle(rt_dir, signer.public_key)

    # Restore manifest, corrupt ML-DSA-65 signature component -> must reject loading
    write_secure_file_0600(manifest_path, orig_manifest)
    orig_sig = HybridDetachedSignature.from_json_bytes(sig_path.read_bytes())
    bad_pq = bytearray(orig_sig.mldsa65_signature)
    bad_pq[10] ^= 0xFF
    bad_sig = HybridDetachedSignature(
        ed25519_signature=orig_sig.ed25519_signature,
        mldsa65_signature=bytes(bad_pq),
    )
    write_secure_file_0600(sig_path, bad_sig.to_json_bytes())
    with pytest.raises(CryptographicIntegrityError):
        SkillRegistry.load_verified_bundle(rt_dir, signer.public_key)

    # Corrupt Ed25519 signature component while keeping ML-DSA-65 intact -> must reject loading
    bad_ed = bytearray(orig_sig.ed25519_signature)
    bad_ed[0] ^= 0xFF
    bad_sig_ed = HybridDetachedSignature(
        ed25519_signature=bytes(bad_ed),
        mldsa65_signature=orig_sig.mldsa65_signature,
    )
    with pytest.raises(CryptographicIntegrityError):
        SkillRegistry.from_signed_manifest_bytes(
            compile_builtin_manifest_bytes(), bad_sig_ed, signer.public_key
        )


def test_pc_performance_budget_kem_latency_under_3ms() -> None:
    kp = HybridKemKeypair.generate("ML-KEM-768")
    # Warm up one iteration
    env_w, dek_w = encapsulate_dek(kp.public_key)
    dek_w.close()
    decapsulate_dek(env_w, kp).close()

    iterations = 25
    t0 = time.perf_counter()
    for _ in range(iterations):
        env, dek_enc = encapsulate_dek(kp.public_key)
        dek_dec = decapsulate_dek(env, kp)
        dek_enc.close()
        dek_dec.close()
    avg_ms = ((time.perf_counter() - t0) * 1000.0) / iterations
    assert avg_ms <= 3.0, f"Hybrid KEM encap+decap {avg_ms:.3f} ms exceeded 3.0 ms budget!"


def test_pc_performance_budget_10mb_stream_under_60ms_and_memory_under_24mb(
    tmp_path: pathlib.Path,
) -> None:
    size_10mb = 10 * 1024 * 1024
    raw_10mb = os.urandom(size_10mb)
    kp = HybridKemKeypair.generate("ML-KEM-768")
    hw = probe_hardware()

    # Pre-allocate in-memory stream backing buffers outside timed section so benchmark measures
    # pure Hybrid KEM + 64 KB chunked streaming AEAD encrypt + decrypt latency.
    src_stream = io.BytesIO(raw_10mb)
    enc_backing = bytearray(size_10mb + 65536)
    dec_backing = bytearray(size_10mb)

    class _PreallocatedSink:
        def __init__(self, buf: bytearray) -> None:
            self._mv = memoryview(buf)
            self._pos = 0

        def write(self, b: bytes | bytearray | memoryview, /) -> int:
            mv = memoryview(b)
            n = mv.nbytes
            self._mv[self._pos : self._pos + n] = mv
            self._pos += n
            return n

        @property
        def length(self) -> int:
            return self._pos

    # Warm-up 64 KB once
    w_buf = io.BytesIO()
    encrypt_stream_hybrid(io.BytesIO(raw_10mb[:65536]), w_buf, kp.public_key, profile=hw)
    w_buf.seek(0)
    decrypt_stream_hybrid(w_buf, io.BytesIO(), kp)

    enc_sink = _PreallocatedSink(enc_backing)
    dec_sink = _PreallocatedSink(dec_backing)

    t0 = time.perf_counter()
    enc_written = encrypt_stream_hybrid(src_stream, enc_sink, kp.public_key, profile=hw)
    cipher_reader = io.BytesIO(memoryview(enc_backing)[: enc_sink.length])
    dec_written = decrypt_stream_hybrid(cipher_reader, dec_sink, kp)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert enc_written == size_10mb
    assert dec_written == size_10mb
    assert dec_backing == raw_10mb
    assert elapsed_ms <= 60.0, (
        f"10 MB streaming hybrid encrypt+decrypt took {elapsed_ms:.2f} ms (budget <= 60.0 ms)"
    )

    # Verify peak memory delta <= 24 MB when streaming 10 MB disk files in 64 KB chunks
    in_file = tmp_path / "bill_10mb.csv"
    enc_file = tmp_path / "bill_10mb.pqc"
    out_file = tmp_path / "bill_10mb.out"
    in_file.write_bytes(raw_10mb)

    tracemalloc.start()
    base_curr, _ = tracemalloc.get_traced_memory()
    encrypt_file_hybrid(in_file, enc_file, kp.public_key, profile=hw)
    decrypt_file_hybrid(enc_file, out_file, kp)
    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    delta_mb = max(0.0, (peak_mem - base_curr) / (1024.0 * 1024.0))
    assert delta_mb <= 24.0, (
        f"Crypto subsystem peak memory delta {delta_mb:.2f} MB exceeded 24.0 MB budget!"
    )
    assert out_file.read_bytes() == raw_10mb

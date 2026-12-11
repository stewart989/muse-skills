"""Hybrid KEM (X25519 + ML-KEM-768/1024), 64 KB streaming AEAD, and Ed25519 + ML-DSA-65 signing."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Protocol

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from muse_skills.exceptions import CryptographicIntegrityError, SecurityViolationError
from muse_skills.pqc.backend import verify_pqc_native_backend
from muse_skills.pqc.hardware import (
    AeadAlgorithm,
    HardwareProfile,
    KemAlgorithm,
    probe_hardware,
)
from muse_skills.pqc.keystore import SecureBuffer, zeroize_buffer

STREAM_MAGIC: Final[bytes] = b"MUSEPQC1"
CHUNK_SIZE_BYTES: Final[int] = 65536
AEAD_TAG_BYTES: Final[int] = 16
DEK_LEN_BYTES: Final[int] = 32
HKDF_SALT_LEN: Final[int] = 16
WRAP_NONCE_LEN: Final[int] = 12
STREAM_BASE_NONCE_LEN: Final[int] = 8
KEM_DOMAIN_LABEL: Final[bytes] = b"muse-skills-hybrid-kem-v1"
MANIFEST_SIGN_CONTEXT: Final[bytes] = b"muse-skills-manifest-v1"

KEM_ID_TO_ALG: Final[dict[int, KemAlgorithm]] = {
    1: "ML-KEM-768",
    2: "ML-KEM-1024",
}
ALG_TO_KEM_ID: Final[dict[KemAlgorithm, int]] = {
    "ML-KEM-768": 1,
    "ML-KEM-1024": 2,
}

AEAD_ID_TO_ALG: Final[dict[int, AeadAlgorithm]] = {
    1: "AES-256-GCM",
    2: "ChaCha20-Poly1305",
}
ALG_TO_AEAD_ID: Final[dict[AeadAlgorithm, int]] = {
    "AES-256-GCM": 1,
    "ChaCha20-Poly1305": 2,
}


class ReadableBinaryStream(Protocol):
    """Structural binary reader supporting zero-copy readinto()."""

    def readinto(self, buffer: bytearray | memoryview, /) -> int | None: ...


class WritableBinaryStream(Protocol):
    """Structural binary writer accepting bytes, bytearray, or memoryview."""

    def write(self, buffer: bytes | bytearray | memoryview, /) -> int: ...


def _length_prefixed_transcript(*parts: bytes) -> bytes:
    chunks: list[bytes] = []
    for part in parts:
        chunks.append(struct.pack(">I", len(part)))
        chunks.append(part)
    return b"".join(chunks)


def _make_aead(
    alg: AeadAlgorithm, key_view: bytes | bytearray | memoryview
) -> AESGCM | ChaCha20Poly1305:
    key_bytes = bytes(key_view)
    if alg == "AES-256-GCM":
        return AESGCM(key_bytes)
    if alg == "ChaCha20-Poly1305":
        return ChaCha20Poly1305(key_bytes)
    raise SecurityViolationError(f"Unsupported AEAD algorithm: {alg!r}")


@dataclass(frozen=True, slots=True)
class HybridKemPublicKey:
    """Serialized public key bundle for X25519 + ML-KEM-768/1024."""

    kem_algorithm: KemAlgorithm
    x25519_public_bytes: bytes
    mlkem_public_bytes: bytes

    def fingerprint_sha3_256(self) -> str:
        return hashlib.sha3_256(
            _length_prefixed_transcript(
                self.kem_algorithm.encode("ascii"),
                self.x25519_public_bytes,
                self.mlkem_public_bytes,
            )
        ).hexdigest()


class HybridKemKeypair:
    """Constant-time X25519 + ML-KEM-768/1024 keypair backed by rust_openssl."""

    def __init__(
        self,
        *,
        kem_algorithm: KemAlgorithm,
        x25519_sk: x25519.X25519PrivateKey,
        mlkem_sk: mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey,
    ) -> None:
        self._kem_algorithm = kem_algorithm
        self._x25519_sk = x25519_sk
        self._mlkem_sk = mlkem_sk
        self._public = HybridKemPublicKey(
            kem_algorithm=kem_algorithm,
            x25519_public_bytes=x25519_sk.public_key().public_bytes_raw(),
            mlkem_public_bytes=mlkem_sk.public_key().public_bytes_raw(),
        )

    @property
    def kem_algorithm(self) -> KemAlgorithm:
        return self._kem_algorithm

    @property
    def public_key(self) -> HybridKemPublicKey:
        return self._public

    @classmethod
    def generate(cls, kem_algorithm: KemAlgorithm = "ML-KEM-768") -> HybridKemKeypair:
        verify_pqc_native_backend()
        x_sk = x25519.X25519PrivateKey.generate()
        if kem_algorithm == "ML-KEM-768":
            m_sk: mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey = (
                mlkem.MLKEM768PrivateKey.generate()
            )
        elif kem_algorithm == "ML-KEM-1024":
            m_sk = mlkem.MLKEM1024PrivateKey.generate()
        else:
            raise SecurityViolationError(f"Unsupported KEM algorithm: {kem_algorithm!r}")
        return cls(kem_algorithm=kem_algorithm, x25519_sk=x_sk, mlkem_sk=m_sk)

    def export_secret_seed(self) -> SecureBuffer:
        """Export 96-byte combined seed (32B X25519 + 64B ML-KEM) into a zeroizable SecureBuffer."""
        x_raw = bytearray(self._x25519_sk.private_bytes_raw())
        m_raw = bytearray(self._mlkem_sk.private_bytes_raw())
        try:
            combined = SecureBuffer(len(x_raw) + len(m_raw))
            combined.raw[:32] = x_raw
            combined.raw[32:] = m_raw
            return combined
        finally:
            zeroize_buffer(x_raw)
            zeroize_buffer(m_raw)

    @classmethod
    def from_secret_seed(
        cls,
        seed: SecureBuffer,
        kem_algorithm: KemAlgorithm = "ML-KEM-768",
    ) -> HybridKemKeypair:
        verify_pqc_native_backend()
        mv = seed.view()
        if len(mv) != 96:
            raise CryptographicIntegrityError(f"Invalid hybrid KEM seed length: {len(mv)}")
        x_sk = x25519.X25519PrivateKey.from_private_bytes(mv[:32])
        m_sk: mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey
        if kem_algorithm == "ML-KEM-768":
            m_sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(mv[32:96])
        elif kem_algorithm == "ML-KEM-1024":
            m_sk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(mv[32:96])
        else:
            raise SecurityViolationError(f"Unsupported KEM algorithm: {kem_algorithm!r}")
        return cls(kem_algorithm=kem_algorithm, x25519_sk=x_sk, mlkem_sk=m_sk)

    def _decapsulate_raw(self, eph_x25519_pk: bytes, mlkem_ct: bytes, out_ikm: bytearray) -> None:
        peer_x_pk = x25519.X25519PublicKey.from_public_bytes(eph_x25519_pk)
        ss_x = self._x25519_sk.exchange(peer_x_pk)
        ss_m = self._mlkem_sk.decapsulate(mlkem_ct)
        out_ikm[:32] = ss_x
        out_ikm[32:64] = ss_m


@dataclass(frozen=True, slots=True)
class HybridDekEnvelope:
    """Wrapped 256-bit DEK bound to X25519 + ML-KEM shared secrets and public transcript."""

    kem_algorithm: KemAlgorithm
    aead_algorithm: AeadAlgorithm
    ephemeral_x25519_pk: bytes
    mlkem_ciphertext: bytes
    hkdf_salt: bytes
    wrap_nonce: bytes
    wrapped_dek: bytes

    def to_bytes(self) -> bytes:
        kem_id = ALG_TO_KEM_ID[self.kem_algorithm]
        aead_id = ALG_TO_AEAD_ID[self.aead_algorithm]
        return b"".join(
            [
                struct.pack(
                    ">BBHHHH",
                    kem_id,
                    aead_id,
                    len(self.ephemeral_x25519_pk),
                    len(self.mlkem_ciphertext),
                    len(self.hkdf_salt),
                    len(self.wrapped_dek),
                ),
                self.wrap_nonce,
                self.ephemeral_x25519_pk,
                self.mlkem_ciphertext,
                self.hkdf_salt,
                self.wrapped_dek,
            ]
        )

    @classmethod
    def from_bytes(cls, blob: bytes) -> HybridDekEnvelope:
        if len(blob) < 10 + WRAP_NONCE_LEN:
            raise CryptographicIntegrityError("Truncated HybridDekEnvelope header.")
        kem_id, aead_id, x_len, m_len, salt_len, w_len = struct.unpack_from(">BBHHHH", blob, 0)
        if kem_id not in KEM_ID_TO_ALG or aead_id not in AEAD_ID_TO_ALG:
            raise CryptographicIntegrityError("Unsupported KEM or AEAD identifier in envelope.")
        expected = 10 + WRAP_NONCE_LEN + x_len + m_len + salt_len + w_len
        if len(blob) != expected:
            raise CryptographicIntegrityError("HybridDekEnvelope length mismatch.")
        pos = 10
        wrap_nonce = blob[pos : pos + WRAP_NONCE_LEN]
        pos += WRAP_NONCE_LEN
        eph_x = blob[pos : pos + x_len]
        pos += x_len
        mlkem_ct = blob[pos : pos + m_len]
        pos += m_len
        salt = blob[pos : pos + salt_len]
        pos += salt_len
        wrapped_dek = blob[pos : pos + w_len]
        return cls(
            kem_algorithm=KEM_ID_TO_ALG[kem_id],
            aead_algorithm=AEAD_ID_TO_ALG[aead_id],
            ephemeral_x25519_pk=eph_x,
            mlkem_ciphertext=mlkem_ct,
            hkdf_salt=salt,
            wrap_nonce=wrap_nonce,
            wrapped_dek=wrapped_dek,
        )


def _build_kem_transcript(
    *,
    kem_algorithm: KemAlgorithm,
    aead_algorithm: AeadAlgorithm,
    ephemeral_x25519_pk: bytes,
    recipient_x25519_pk: bytes,
    recipient_mlkem_pk: bytes,
    mlkem_ciphertext: bytes,
    context: bytes,
) -> bytes:
    return _length_prefixed_transcript(
        KEM_DOMAIN_LABEL,
        kem_algorithm.encode("ascii"),
        aead_algorithm.encode("ascii"),
        ephemeral_x25519_pk,
        recipient_x25519_pk,
        recipient_mlkem_pk,
        mlkem_ciphertext,
        context,
    )


def encapsulate_dek(
    recipient: HybridKemPublicKey,
    *,
    aead_algorithm: AeadAlgorithm = "AES-256-GCM",
    context: bytes = b"muse-pqc-dek-v1",
) -> tuple[HybridDekEnvelope, SecureBuffer]:
    """Generate a random 256-bit DEK and wrap it via X25519 + ML-KEM + HKDF-SHA3-256."""
    verify_pqc_native_backend()
    ikm_buf = bytearray(64)
    kek_buf = bytearray(32)
    try:
        eph_x_sk = x25519.X25519PrivateKey.generate()
        eph_x_pk = eph_x_sk.public_key().public_bytes_raw()
        rec_x_pk = x25519.X25519PublicKey.from_public_bytes(recipient.x25519_public_bytes)
        ss_x = eph_x_sk.exchange(rec_x_pk)

        if recipient.kem_algorithm == "ML-KEM-768":
            m_pk768 = mlkem.MLKEM768PublicKey.from_public_bytes(recipient.mlkem_public_bytes)
            ss_m, mlkem_ct = m_pk768.encapsulate()
        elif recipient.kem_algorithm == "ML-KEM-1024":
            m_pk1024 = mlkem.MLKEM1024PublicKey.from_public_bytes(recipient.mlkem_public_bytes)
            ss_m, mlkem_ct = m_pk1024.encapsulate()
        else:
            raise SecurityViolationError(f"Unsupported KEM: {recipient.kem_algorithm!r}")

        ikm_buf[:32] = ss_x
        ikm_buf[32:64] = ss_m

        transcript = _build_kem_transcript(
            kem_algorithm=recipient.kem_algorithm,
            aead_algorithm=aead_algorithm,
            ephemeral_x25519_pk=eph_x_pk,
            recipient_x25519_pk=recipient.x25519_public_bytes,
            recipient_mlkem_pk=recipient.mlkem_public_bytes,
            mlkem_ciphertext=mlkem_ct,
            context=context,
        )
        salt = os.urandom(HKDF_SALT_LEN)
        kek_derived = HKDF(
            algorithm=hashes.SHA3_256(),
            length=32,
            salt=salt,
            info=transcript,
        ).derive(bytes(ikm_buf))
        kek_buf[:] = kek_derived

        dek_buf = SecureBuffer(os.urandom(DEK_LEN_BYTES))
        wrap_nonce = os.urandom(WRAP_NONCE_LEN)
        wrapped_dek_buf = bytearray(DEK_LEN_BYTES + AEAD_TAG_BYTES)
        wrap_aead = _make_aead(aead_algorithm, kek_buf)
        written = wrap_aead.encrypt_into(wrap_nonce, dek_buf.view(), transcript, wrapped_dek_buf)

        envelope = HybridDekEnvelope(
            kem_algorithm=recipient.kem_algorithm,
            aead_algorithm=aead_algorithm,
            ephemeral_x25519_pk=eph_x_pk,
            mlkem_ciphertext=mlkem_ct,
            hkdf_salt=salt,
            wrap_nonce=wrap_nonce,
            wrapped_dek=bytes(wrapped_dek_buf[:written]),
        )
        return envelope, dek_buf
    finally:
        zeroize_buffer(ikm_buf)
        zeroize_buffer(kek_buf)


def decapsulate_dek(
    envelope: HybridDekEnvelope,
    recipient_keypair: HybridKemKeypair,
    *,
    context: bytes = b"muse-pqc-dek-v1",
) -> SecureBuffer:
    """Decapsulate X25519 + ML-KEM and unwrap the 256-bit DEK directly into a mutable bytearray."""
    verify_pqc_native_backend()
    if envelope.kem_algorithm != recipient_keypair.kem_algorithm:
        raise CryptographicIntegrityError(
            f"KEM mismatch: env={envelope.kem_algorithm}, key={recipient_keypair.kem_algorithm}"
        )

    ikm_buf = bytearray(64)
    kek_buf = bytearray(32)
    dek_raw = bytearray(DEK_LEN_BYTES)
    try:
        try:
            recipient_keypair._decapsulate_raw(
                envelope.ephemeral_x25519_pk,
                envelope.mlkem_ciphertext,
                ikm_buf,
            )
        except Exception as exc:
            raise CryptographicIntegrityError("Hybrid KEM decapsulation failed.") from exc

        pub = recipient_keypair.public_key
        transcript = _build_kem_transcript(
            kem_algorithm=envelope.kem_algorithm,
            aead_algorithm=envelope.aead_algorithm,
            ephemeral_x25519_pk=envelope.ephemeral_x25519_pk,
            recipient_x25519_pk=pub.x25519_public_bytes,
            recipient_mlkem_pk=pub.mlkem_public_bytes,
            mlkem_ciphertext=envelope.mlkem_ciphertext,
            context=context,
        )
        kek_derived = HKDF(
            algorithm=hashes.SHA3_256(),
            length=32,
            salt=envelope.hkdf_salt,
            info=transcript,
        ).derive(bytes(ikm_buf))
        kek_buf[:] = kek_derived

        wrap_aead = _make_aead(envelope.aead_algorithm, kek_buf)
        try:
            plain_len = wrap_aead.decrypt_into(
                envelope.wrap_nonce,
                envelope.wrapped_dek,
                transcript,
                dek_raw,
            )
        except InvalidTag as exc:
            zeroize_buffer(dek_raw)
            raise CryptographicIntegrityError(
                "Wrapped DEK authentication tag verification failed."
            ) from exc

        if plain_len != DEK_LEN_BYTES:
            zeroize_buffer(dek_raw)
            raise CryptographicIntegrityError("Unwrapped DEK length mismatch.")

        sec = SecureBuffer(dek_raw)
        zeroize_buffer(dek_raw)
        return sec
    finally:
        zeroize_buffer(ikm_buf)
        zeroize_buffer(kek_buf)


@dataclass(slots=True)
class _CachedSessionDek:
    envelope: HybridDekEnvelope
    dek_buffer: SecureBuffer
    expires_at: float


class SessionDekCache:
    """In-process TTL-bounded session DEK envelope cache for batch bill processing."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive.")
        self._ttl = ttl_seconds
        self._clock = clock
        self._entries: dict[tuple[str, KemAlgorithm, AeadAlgorithm, bytes], _CachedSessionDek] = {}

    def get_or_create(
        self,
        recipient: HybridKemPublicKey,
        *,
        aead_algorithm: AeadAlgorithm,
        context: bytes = b"muse-pqc-dek-v1",
    ) -> tuple[HybridDekEnvelope, SecureBuffer, bool]:
        """Return (envelope, cloned_dek_buffer, was_cache_hit); evicts and zeroizes expired DEKs."""
        now = self._clock()
        cache_key = (
            recipient.fingerprint_sha3_256(),
            recipient.kem_algorithm,
            aead_algorithm,
            context,
        )
        existing = self._entries.get(cache_key)
        if existing is not None:
            if now < existing.expires_at:
                cloned = SecureBuffer(existing.dek_buffer.raw)
                return existing.envelope, cloned, True
            existing.dek_buffer.close()
            del self._entries[cache_key]

        envelope, fresh_dek = encapsulate_dek(
            recipient,
            aead_algorithm=aead_algorithm,
            context=context,
        )
        caller_copy = SecureBuffer(fresh_dek.raw)
        self._entries[cache_key] = _CachedSessionDek(
            envelope=envelope,
            dek_buffer=fresh_dek,
            expires_at=now + self._ttl,
        )
        return envelope, caller_copy, False

    def clear(self) -> None:
        """Explicitly zeroize all cached session DEK buffers."""
        for item in self._entries.values():
            item.dek_buffer.close()
        self._entries.clear()


def encrypt_stream_hybrid(
    source: ReadableBinaryStream,
    dest: WritableBinaryStream,
    recipient: HybridKemPublicKey,
    *,
    profile: HardwareProfile | None = None,
    session_cache: SessionDekCache | None = None,
    context: bytes = b"muse-pqc-stream-v1",
    on_dek_allocated: Callable[[bytearray], None] | None = None,
) -> int:
    """Encrypt arbitrary-sized stream in 64 KB AEAD chunks without buffering full payload in RAM."""
    hw = profile if profile is not None else probe_hardware()
    aead_alg = hw.aead_algorithm

    if session_cache is not None and hw.enable_session_dek_cache:
        envelope, dek_buf, _ = session_cache.get_or_create(
            recipient,
            aead_algorithm=aead_alg,
            context=context,
        )
    else:
        envelope, dek_buf = encapsulate_dek(
            recipient,
            aead_algorithm=aead_alg,
            context=context,
        )

    b_in = bytearray(CHUNK_SIZE_BYTES)
    b_nxt = bytearray(CHUNK_SIZE_BYTES)
    b_ct = bytearray(CHUNK_SIZE_BYTES + AEAD_TAG_BYTES)
    nonce_buf = bytearray(WRAP_NONCE_LEN)
    aad_buf = bytearray(37)
    hdr_buf = bytearray(5)

    try:
        if on_dek_allocated is not None:
            on_dek_allocated(dek_buf.raw)

        env_bytes = envelope.to_bytes()
        stream_base_nonce = os.urandom(STREAM_BASE_NONCE_LEN)
        nonce_buf[:STREAM_BASE_NONCE_LEN] = stream_base_nonce

        file_header = b"".join(
            [
                STREAM_MAGIC,
                stream_base_nonce,
                struct.pack(">I", len(env_bytes)),
                env_bytes,
            ]
        )
        header_digest = hashlib.sha3_256(file_header + context).digest()
        aad_buf[:32] = header_digest
        dest.write(file_header)

        data_aead = _make_aead(aead_alg, dek_buf.raw)
        total_plain_bytes = 0
        chunk_idx = 0

        n_curr = source.readinto(b_in) or 0
        if n_curr == 0:
            # Authenticate empty stream with a single terminal 0-byte chunk
            struct.pack_into(">I", nonce_buf, 8, 0)
            struct.pack_into(">IB", aad_buf, 32, 0, 1)
            empty_ct_view = memoryview(b_ct)[:AEAD_TAG_BYTES]
            written = data_aead.encrypt_into(nonce_buf, b"", aad_buf, empty_ct_view)
            struct.pack_into(">IB", hdr_buf, 0, written, 1)
            dest.write(hdr_buf)
            dest.write(memoryview(b_ct)[:written])
            return 0

        while n_curr > 0:
            total_plain_bytes += n_curr
            n_next = source.readinto(b_nxt) or 0
            is_last = 1 if n_next == 0 else 0

            struct.pack_into(">I", nonce_buf, 8, chunk_idx)
            struct.pack_into(">IB", aad_buf, 32, chunk_idx, is_last)
            if n_curr == CHUNK_SIZE_BYTES:
                written = data_aead.encrypt_into(nonce_buf, b_in, aad_buf, b_ct)
            else:
                plain_view = memoryview(b_in)[:n_curr]
                out_ct_view = memoryview(b_ct)[: n_curr + AEAD_TAG_BYTES]
                written = data_aead.encrypt_into(nonce_buf, plain_view, aad_buf, out_ct_view)

            struct.pack_into(">IB", hdr_buf, 0, written, is_last)
            dest.write(hdr_buf)
            if written == CHUNK_SIZE_BYTES + AEAD_TAG_BYTES:
                dest.write(b_ct)
            else:
                dest.write(memoryview(b_ct)[:written])

            b_in, b_nxt = b_nxt, b_in
            n_curr = n_next
            chunk_idx += 1

        return total_plain_bytes
    finally:
        dek_buf.close()
        zeroize_buffer(b_in)
        zeroize_buffer(b_nxt)


def _read_exact(stream: ReadableBinaryStream, target: bytearray | memoryview) -> int:
    mv = target if isinstance(target, memoryview) else memoryview(target)
    total = 0
    goal = len(mv)
    while total < goal:
        got = stream.readinto(mv[total:])
        if not got:
            break
        total += got
    return total


def decrypt_stream_hybrid(
    source: ReadableBinaryStream,
    dest: WritableBinaryStream,
    recipient_keypair: HybridKemKeypair,
    *,
    context: bytes = b"muse-pqc-stream-v1",
    on_dek_allocated: Callable[[bytearray], None] | None = None,
) -> int:
    """Decrypt 64 KB chunked hybrid PQC stream, authenticating every chunk before writing output."""
    prefix_buf = bytearray(20)
    if _read_exact(source, prefix_buf) != 20:
        raise CryptographicIntegrityError("Truncated PQC stream header.")
    if bytes(prefix_buf[:8]) != STREAM_MAGIC:
        raise CryptographicIntegrityError("Invalid PQC stream magic header.")

    stream_base_nonce = bytes(prefix_buf[8:16])
    (env_len,) = struct.unpack_from(">I", prefix_buf, 16)
    if env_len == 0 or env_len > 65536:
        raise CryptographicIntegrityError(f"Illegal envelope length in stream: {env_len}")

    env_bytes_buf = bytearray(env_len)
    if _read_exact(source, env_bytes_buf) != env_len:
        raise CryptographicIntegrityError("Truncated HybridDekEnvelope in stream.")
    env_bytes = bytes(env_bytes_buf)
    envelope = HybridDekEnvelope.from_bytes(env_bytes)

    file_header = bytes(prefix_buf) + env_bytes
    header_digest = hashlib.sha3_256(file_header + context).digest()

    dek_buf = decapsulate_dek(envelope, recipient_keypair, context=context)
    b_ct = bytearray(CHUNK_SIZE_BYTES + AEAD_TAG_BYTES)
    b_pt = bytearray(CHUNK_SIZE_BYTES)
    nonce_buf = bytearray(WRAP_NONCE_LEN)
    nonce_buf[:STREAM_BASE_NONCE_LEN] = stream_base_nonce
    aad_buf = bytearray(37)
    aad_buf[:32] = header_digest
    hdr_buf = bytearray(5)

    try:
        if on_dek_allocated is not None:
            on_dek_allocated(dek_buf.raw)

        data_aead = _make_aead(envelope.aead_algorithm, dek_buf.raw)
        total_plain = 0
        chunk_idx = 0
        saw_final = False

        while True:
            hdr_read = _read_exact(source, hdr_buf)
            if hdr_read == 0:
                break
            if saw_final:
                raise CryptographicIntegrityError("Trailing bytes detected after final AEAD chunk.")
            if hdr_read != 5:
                raise CryptographicIntegrityError("Truncated chunk frame header.")

            ct_len, is_last = struct.unpack_from(">IB", hdr_buf, 0)
            if is_last not in (0, 1):
                raise CryptographicIntegrityError("Invalid final-chunk flag in stream frame.")
            if ct_len < AEAD_TAG_BYTES or ct_len > CHUNK_SIZE_BYTES + AEAD_TAG_BYTES:
                raise CryptographicIntegrityError(f"Illegal AEAD chunk length: {ct_len}")

            ct_view: bytearray | memoryview = (
                b_ct if ct_len == CHUNK_SIZE_BYTES + AEAD_TAG_BYTES else memoryview(b_ct)[:ct_len]
            )
            if _read_exact(source, ct_view) != ct_len:
                raise CryptographicIntegrityError("Truncated AEAD chunk ciphertext.")

            struct.pack_into(">I", nonce_buf, 8, chunk_idx)
            struct.pack_into(">IB", aad_buf, 32, chunk_idx, is_last)
            expected_pt_len = ct_len - AEAD_TAG_BYTES
            pt_out_view: bytearray | memoryview = (
                b_pt if expected_pt_len == CHUNK_SIZE_BYTES else memoryview(b_pt)[:expected_pt_len]
            )
            try:
                plain_len = data_aead.decrypt_into(nonce_buf, ct_view, aad_buf, pt_out_view)
            except InvalidTag as exc:
                raise CryptographicIntegrityError(
                    f"AEAD chunk {chunk_idx} authentication failed (ciphertext tampered)."
                ) from exc

            if plain_len == CHUNK_SIZE_BYTES:
                dest.write(b_pt)
            elif plain_len > 0:
                dest.write(memoryview(b_pt)[:plain_len])

            total_plain += plain_len
            chunk_idx += 1
            if is_last == 1:
                saw_final = True

        if not saw_final:
            raise CryptographicIntegrityError("Premature EOF: missing authenticated final chunk.")

        return total_plain
    finally:
        dek_buf.close()
        zeroize_buffer(b_pt)


def encrypt_file_hybrid(
    src_path: pathlib.Path,
    dst_path: pathlib.Path,
    recipient: HybridKemPublicKey,
    *,
    profile: HardwareProfile | None = None,
    session_cache: SessionDekCache | None = None,
) -> int:
    """Stream-encrypt a file on disk in 64 KB chunks."""
    with src_path.open("rb") as fin, dst_path.open("wb") as fout:
        return encrypt_stream_hybrid(
            fin,
            fout,
            recipient,
            profile=profile,
            session_cache=session_cache,
        )


def decrypt_file_hybrid(
    src_path: pathlib.Path,
    dst_path: pathlib.Path,
    recipient_keypair: HybridKemKeypair,
) -> int:
    """Stream-decrypt a file on disk in 64 KB chunks."""
    with src_path.open("rb") as fin, dst_path.open("wb") as fout:
        return decrypt_stream_hybrid(fin, fout, recipient_keypair)


@dataclass(frozen=True, slots=True)
class HybridVerifierPublicKey:
    """Public verification key bundle for Ed25519 + ML-DSA-65 (NIST FIPS 204)."""

    ed25519_public_bytes: bytes
    mldsa65_public_bytes: bytes

    def verify_detached(self, payload: bytes, signature: HybridDetachedSignature) -> None:
        """Require BOTH Ed25519 and ML-DSA-65 detached signatures to pass verification."""
        verify_pqc_native_backend()
        try:
            ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(self.ed25519_public_bytes)
            ed_pk.verify(signature.ed25519_signature, payload)
        except (InvalidSignature, ValueError) as exc:
            raise CryptographicIntegrityError(
                "Manifest classical Ed25519 signature verification failed."
            ) from exc

        try:
            pq_pk = mldsa.MLDSA65PublicKey.from_public_bytes(self.mldsa65_public_bytes)
            pq_pk.verify(signature.mldsa65_signature, payload, MANIFEST_SIGN_CONTEXT)
        except (InvalidSignature, ValueError) as exc:
            raise CryptographicIntegrityError(
                "Manifest post-quantum ML-DSA-65 signature verification failed."
            ) from exc


@dataclass(frozen=True, slots=True)
class HybridDetachedSignature:
    """Detached dual signature combining Ed25519 and ML-DSA-65."""

    ed25519_signature: bytes
    mldsa65_signature: bytes

    def to_json_bytes(self) -> bytes:
        return json.dumps(
            {
                "algorithm": "Ed25519+ML-DSA-65",
                "ed25519_hex": self.ed25519_signature.hex(),
                "mldsa65_hex": self.mldsa65_signature.hex(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> HybridDetachedSignature:
        try:
            obj = json.loads(raw.decode("utf-8"))
            if not isinstance(obj, dict) or obj.get("algorithm") != "Ed25519+ML-DSA-65":
                raise CryptographicIntegrityError("Invalid detached signature metadata.")
            ed_sig = bytes.fromhex(str(obj["ed25519_hex"]))
            pq_sig = bytes.fromhex(str(obj["mldsa65_hex"]))
        except (ValueError, KeyError, UnicodeDecodeError) as exc:
            raise CryptographicIntegrityError("Malformed detached signature JSON.") from exc
        return cls(ed25519_signature=ed_sig, mldsa65_signature=pq_sig)


class HybridSigningKeypair:
    """Dual signing keypair for Ed25519 + ML-DSA-65 skill registry anti-poisoning."""

    def __init__(
        self,
        *,
        ed25519_sk: ed25519.Ed25519PrivateKey,
        mldsa65_sk: mldsa.MLDSA65PrivateKey,
    ) -> None:
        self._ed25519_sk = ed25519_sk
        self._mldsa65_sk = mldsa65_sk
        self._public = HybridVerifierPublicKey(
            ed25519_public_bytes=ed25519_sk.public_key().public_bytes_raw(),
            mldsa65_public_bytes=mldsa65_sk.public_key().public_bytes_raw(),
        )

    @property
    def public_key(self) -> HybridVerifierPublicKey:
        return self._public

    @classmethod
    def generate(cls) -> HybridSigningKeypair:
        verify_pqc_native_backend()
        return cls(
            ed25519_sk=ed25519.Ed25519PrivateKey.generate(),
            mldsa65_sk=mldsa.MLDSA65PrivateKey.generate(),
        )

    def export_secret_seed(self) -> SecureBuffer:
        """Export 64-byte combined seed (32B Ed25519 + 32B ML-DSA-65) into SecureBuffer."""
        ed_raw = bytearray(self._ed25519_sk.private_bytes_raw())
        pq_raw = bytearray(self._mldsa65_sk.private_bytes_raw())
        try:
            sec = SecureBuffer(64)
            sec.raw[:32] = ed_raw
            sec.raw[32:64] = pq_raw
            return sec
        finally:
            zeroize_buffer(ed_raw)
            zeroize_buffer(pq_raw)

    @classmethod
    def from_secret_seed(cls, seed: SecureBuffer) -> HybridSigningKeypair:
        verify_pqc_native_backend()
        mv = seed.view()
        if len(mv) != 64:
            raise CryptographicIntegrityError(f"Invalid hybrid signing seed length: {len(mv)}")
        ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(mv[:32])
        pq_sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(mv[32:64])
        return cls(ed25519_sk=ed_sk, mldsa65_sk=pq_sk)

    def sign_detached(self, payload: bytes) -> HybridDetachedSignature:
        verify_pqc_native_backend()
        ed_sig = self._ed25519_sk.sign(payload)
        pq_sig = self._mldsa65_sk.sign(payload, MANIFEST_SIGN_CONTEXT)
        return HybridDetachedSignature(ed25519_signature=ed_sig, mldsa65_signature=pq_sig)

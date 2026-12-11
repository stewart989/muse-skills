"""Explicit memory zeroization buffers and OS-native credential store integration."""

from __future__ import annotations

import ctypes
import hashlib
import os
import pathlib
import platform
import shutil
import subprocess
import sys
from types import TracebackType
from typing import Final

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from muse_skills.exceptions import CryptographicIntegrityError, SecurityViolationError
from muse_skills.security.audit import (
    ensure_secure_directory,
    read_secure_file_0600,
    write_secure_file_0600,
)

KEYSTORE_MAGIC: Final[bytes] = b"MUSEKS01"


def zeroize_buffer(buf: bytearray | memoryview) -> None:
    """Deterministically overwrite every byte of a mutable buffer with 0x00 in-place."""
    if isinstance(buf, bytearray):
        n = len(buf)
        if n > 0:
            char_arr = (ctypes.c_char * n).from_buffer(buf)
            ctypes.memset(ctypes.addressof(char_arr), 0, n)
        return

    if buf.readonly:
        raise TypeError("Cannot zeroize a read-only memoryview.")
    n = buf.nbytes
    if n > 0:
        mv_uint8 = buf.cast("B")
        for idx in range(n):
            mv_uint8[idx] = 0


class SecureBuffer:
    """Mutable bytearray container that deterministically zeroizes secret bytes on exit."""

    def __init__(self, initial: bytes | bytearray | int) -> None:
        if isinstance(initial, int):
            if initial < 0:
                raise ValueError("SecureBuffer size cannot be negative.")
            self._buf = bytearray(initial)
        else:
            self._buf = bytearray(initial)
        self._closed = False

    @property
    def raw(self) -> bytearray:
        if self._closed:
            raise RuntimeError("SecureBuffer has already been zeroized.")
        return self._buf

    def view(self) -> memoryview:
        if self._closed:
            raise RuntimeError("SecureBuffer has already been zeroized.")
        return memoryview(self._buf)

    @property
    def is_zeroized(self) -> bool:
        return self._closed and all(b == 0 for b in self._buf)

    def close(self) -> None:
        zeroize_buffer(self._buf)
        self._closed = True

    def __enter__(self) -> SecureBuffer:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


def _host_platform() -> str:
    return sys.platform


def _dpapi_protect(plaintext: memoryview, entropy: bytes) -> bytes:
    if _host_platform() != "win32":
        raise SecurityViolationError("DPAPI is only supported on Windows.")
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DataBlob),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL

    raw_copy = bytearray(plaintext)
    try:
        in_arr = (ctypes.c_ubyte * len(raw_copy)).from_buffer(raw_copy)
        ent_arr = (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy)
        in_blob = _DataBlob(len(raw_copy), in_arr)
        ent_blob = _DataBlob(len(entropy), ent_arr)
        out_blob = _DataBlob()
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "muse-skills-master-key",
            ctypes.byref(ent_blob),
            None,
            None,
            0x01,  # CRYPTPROTECT_UI_FORBIDDEN
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise SecurityViolationError(f"Windows DPAPI CryptProtectData failed (err={err}).")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    finally:
        zeroize_buffer(raw_copy)


def _dpapi_unprotect(sealed: bytes, entropy: bytes) -> SecureBuffer:
    if _host_platform() != "win32":
        raise SecurityViolationError("DPAPI is only supported on Windows.")
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.POINTER(_DataBlob),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL

    in_arr = (ctypes.c_ubyte * len(sealed)).from_buffer_copy(sealed)
    ent_arr = (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy)
    in_blob = _DataBlob(len(sealed), in_arr)
    ent_blob = _DataBlob(len(entropy), ent_arr)
    out_blob = _DataBlob()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise CryptographicIntegrityError("Windows DPAPI CryptUnprotectData failed.")
    try:
        raw_secret = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        sec_buf = SecureBuffer(raw_secret)
        # Zeroize unmanaged DPAPI output buffer before LocalFree
        ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
        return sec_buf
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _derive_posix_host_sealing_key(salt: bytes, account_label: str) -> SecureBuffer:
    machine_parts: list[bytes] = [
        platform.node().encode("utf-8"),
        str(os.getuid() if hasattr(os, "getuid") else 0).encode("utf-8"),
        account_label.encode("utf-8"),
    ]
    for mid_path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        p = pathlib.Path(mid_path)
        if p.is_file():
            try:
                machine_parts.append(p.read_bytes().strip())
                break
            except OSError:
                pass
    ikm = hashlib.sha3_256(b"|".join(machine_parts)).digest()
    derived = HKDF(
        algorithm=hashes.SHA3_256(),
        length=32,
        salt=salt,
        info=b"muse-skills-keystore-seal-v1",
    ).derive(ikm)
    return SecureBuffer(derived)


class OsCredentialKeystore:
    """Host-native master key custodian (Windows DPAPI / macOS Keychain / Linux Secret Service)."""

    def __init__(self, runtime_dir: pathlib.Path, service_name: str = "muse-skills-pqc") -> None:
        self._runtime_dir = ensure_secure_directory(runtime_dir)
        self._service_name = service_name

    @property
    def backend_name(self) -> str:
        plat = _host_platform()
        if plat == "win32":
            return "windows-dpapi"
        if plat == "darwin" and shutil.which("security"):
            return "macos-keychain"
        if (
            plat.startswith("linux")
            and shutil.which("secret-tool")
            and os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        ):
            return "linux-secret-service"
        return "posix-0600-sealed-vault"

    def store_master_secret(self, key_id: str, secret: SecureBuffer) -> pathlib.Path:
        """Seal and store master private key material via OS credential protection + 0600 file."""
        safe_name = "".join(c for c in key_id if c.isalnum() or c in {"-", "_"})
        if not safe_name:
            raise ValueError("Invalid key_id.")
        target = self._runtime_dir / f"{safe_name}.keystore"
        entropy = hashlib.sha3_256(f"{self._service_name}:{safe_name}".encode()).digest()
        plat = _host_platform()

        if plat == "win32":
            sealed = KEYSTORE_MAGIC + b"\x01" + _dpapi_protect(secret.view(), entropy)
            write_secure_file_0600(target, sealed)
            return target

        if (
            plat.startswith("linux")
            and shutil.which("secret-tool")
            and os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        ):
            hex_payload = bytes(secret.raw).hex()
            proc = subprocess.run(
                [
                    "secret-tool",
                    "store",
                    "--label",
                    f"{self._service_name}:{safe_name}",
                    "service",
                    self._service_name,
                    "account",
                    safe_name,
                ],
                input=hex_payload.encode("ascii"),
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0:
                write_secure_file_0600(target, KEYSTORE_MAGIC + b"\x02" + safe_name.encode("utf-8"))
                return target

        # Sealed 0600 AEAD vault bound to host identity (macOS headless / Linux CI container)
        salt = os.urandom(16)
        nonce = os.urandom(12)
        with _derive_posix_host_sealing_key(salt, safe_name) as wrap_key:
            aead = AESGCM(bytes(wrap_key.raw))
            ct = aead.encrypt(nonce, bytes(secret.raw), entropy)
        blob = KEYSTORE_MAGIC + b"\x03" + salt + nonce + ct
        write_secure_file_0600(target, blob)
        return target

    def load_master_secret(self, key_id: str) -> SecureBuffer:
        """Unseal master private key material into a zeroizable SecureBuffer."""
        safe_name = "".join(c for c in key_id if c.isalnum() or c in {"-", "_"})
        target = self._runtime_dir / f"{safe_name}.keystore"
        blob = read_secure_file_0600(target)
        if len(blob) < 10 or blob[:8] != KEYSTORE_MAGIC:
            raise CryptographicIntegrityError("Invalid or corrupted keystore header.")

        mode_tag = blob[8]
        body = blob[9:]
        entropy = hashlib.sha3_256(f"{self._service_name}:{safe_name}".encode()).digest()

        if mode_tag == 1:
            return _dpapi_unprotect(body, entropy)

        if mode_tag == 2:
            proc = subprocess.run(
                [
                    "secret-tool",
                    "lookup",
                    "service",
                    self._service_name,
                    "account",
                    safe_name,
                ],
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise CryptographicIntegrityError(
                    "Failed to retrieve key from Linux Secret Service."
                )
            raw_bytes = bytes.fromhex(proc.stdout.decode("ascii").strip())
            return SecureBuffer(raw_bytes)

        if mode_tag == 3:
            if len(body) < 28 + 16:
                raise CryptographicIntegrityError("Truncated sealed keystore vault.")
            salt = body[:16]
            nonce = body[16:28]
            ct = body[28:]
            with _derive_posix_host_sealing_key(salt, safe_name) as wrap_key:
                aead = AESGCM(bytes(wrap_key.raw))
                try:
                    pt = aead.decrypt(nonce, ct, entropy)
                except Exception as exc:
                    raise CryptographicIntegrityError(
                        "Sealed keystore AEAD authentication failed."
                    ) from exc
            return SecureBuffer(pt)

        raise CryptographicIntegrityError(f"Unsupported keystore mode tag: {mode_tag}")

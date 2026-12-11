"""Startup PC hardware probe for AES-NI / ARMv8 Crypto, cores, and physical RAM tiering."""

from __future__ import annotations

import ctypes
import os
import pathlib
import platform
import subprocess
import sys
from dataclasses import dataclass
from typing import Final, Literal

AeadAlgorithm = Literal["AES-256-GCM", "ChaCha20-Poly1305"]
KemAlgorithm = Literal["ML-KEM-768", "ML-KEM-1024"]

GIB: Final[int] = 1024 * 1024 * 1024
DESKTOP_RAM_THRESHOLD_BYTES: Final[int] = 8 * GIB
DEFAULT_SESSION_DEK_TTL_SECONDS: Final[int] = 300


@dataclass(frozen=True, slots=True)
class HardwareProfile:
    """Detected host capabilities and selected adaptive cryptographic routing tier."""

    has_hw_aes: bool
    logical_cores: int
    available_ram_bytes: int
    aead_algorithm: AeadAlgorithm
    kem_algorithm: KemAlgorithm
    supports_mlkem_1024: bool
    enable_session_dek_cache: bool
    session_dek_ttl_seconds: int


def _host_platform() -> str:
    return sys.platform


def _detect_windows_aes() -> bool:
    if _host_platform() != "win32" or not hasattr(ctypes, "WinDLL"):
        return False
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    machine = platform.machine().lower()
    if "arm" in machine or "aarch64" in machine:
        # PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE = 30
        return bool(kernel32.IsProcessorFeaturePresent(30))

    if machine in {"amd64", "x86_64"} and ctypes.sizeof(ctypes.c_void_p) == 8:
        # W^X-compliant CPUID(EAX=1) probe reading ECX bit 25 (AES-NI)
        kernel32.VirtualAlloc.argtypes = [
            wintypes.LPVOID,
            ctypes.c_size_t,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        kernel32.VirtualAlloc.restype = wintypes.LPVOID
        kernel32.VirtualProtect.argtypes = [
            wintypes.LPVOID,
            ctypes.c_size_t,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.VirtualProtect.restype = wintypes.BOOL
        kernel32.VirtualFree.argtypes = [
            wintypes.LPVOID,
            ctypes.c_size_t,
            wintypes.DWORD,
        ]
        kernel32.VirtualFree.restype = wintypes.BOOL

        stub = bytes(
            [
                0x53,  # push rbx
                0xB8,
                0x01,
                0x00,
                0x00,
                0x00,  # mov eax, 1
                0x31,
                0xC9,  # xor ecx, ecx
                0x0F,
                0xA2,  # cpuid
                0x89,
                0xC8,  # mov eax, ecx
                0x5B,  # pop rbx
                0xC3,  # ret
            ]
        )
        mem = kernel32.VirtualAlloc(None, 4096, 0x3000, 0x04)  # PAGE_READWRITE
        if mem:
            try:
                ctypes.memmove(mem, stub, len(stub))
                old_prot = wintypes.DWORD()
                if kernel32.VirtualProtect(mem, 4096, 0x20, ctypes.byref(old_prot)):
                    cpuid_fn = ctypes.CFUNCTYPE(ctypes.c_uint32)(mem)
                    ecx_val = int(cpuid_fn())
                    return bool((ecx_val >> 25) & 1)
            finally:
                kernel32.VirtualFree(mem, 0, 0x8000)
    return False


def _detect_linux_aes() -> bool:
    cpuinfo = pathlib.Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return False
    try:
        text = cpuinfo.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False
    for line in text.splitlines():
        if line.startswith(("flags", "features")) and ":" in line:
            tokens = set(line.split(":", 1)[1].split())
            if "aes" in tokens:
                return True
    return False


def _detect_macos_aes() -> bool:
    for key in ("hw.optional.arm.FEAT_AES", "hw.optional.aes", "machdep.cpu.features"):
        proc = subprocess.run(
            ["sysctl", "-n", key],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            out = proc.stdout.strip().upper()
            if out == "1" or "AES" in out.split():
                return True
    return False


def detect_hardware_aes() -> bool:
    """Detect CPU AES-NI (x86_64) or ARMv8 Crypto hardware instruction support."""
    plat = _host_platform()
    if plat == "win32":
        return _detect_windows_aes()
    if plat.startswith("linux"):
        return _detect_linux_aes()
    if plat == "darwin":
        return _detect_macos_aes()
    return False


def detect_available_ram_bytes() -> int:
    """Query currently available physical memory in bytes from OS kernel."""
    plat = _host_platform()
    if plat == "win32" and hasattr(ctypes, "WinDLL"):
        from ctypes import wintypes

        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", wintypes.DWORD),
                ("dwMemoryLoad", wintypes.DWORD),
                ("ullTotalPhys", ctypes.c_uint64),
                ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64),
                ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64),
                ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64),
            ]

        ms = _MemoryStatusEx()
        ms.dwLength = ctypes.sizeof(_MemoryStatusEx)
        win_dll = ctypes.WinDLL
        kernel32 = win_dll("kernel32", use_last_error=True)
        kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MemoryStatusEx)]
        kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            return int(ms.ullAvailPhys)
        return 4 * GIB

    if plat.startswith("linux"):
        meminfo = pathlib.Path("/proc/meminfo")
        if meminfo.is_file():
            try:
                for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("MemAvailable:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            return int(parts[1]) * 1024
            except OSError:
                pass
        return 4 * GIB

    if plat == "darwin":
        proc = subprocess.run(
            ["sysctl", "-n", "hw.memsize"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip().isdigit():
            return int(proc.stdout.strip()) // 2
    return 4 * GIB


def probe_hardware(
    *,
    prefer_mlkem_1024: bool = False,
    session_dek_ttl_seconds: int = DEFAULT_SESSION_DEK_TTL_SECONDS,
    override_has_hw_aes: bool | None = None,
    override_available_ram_bytes: int | None = None,
) -> HardwareProfile:
    """Probe CPU crypto instructions, cores, and available RAM to select PQC & AEAD tier."""
    if session_dek_ttl_seconds <= 0:
        raise ValueError("session_dek_ttl_seconds must be positive.")

    has_aes = detect_hardware_aes() if override_has_hw_aes is None else override_has_hw_aes
    avail_ram = (
        detect_available_ram_bytes()
        if override_available_ram_bytes is None
        else override_available_ram_bytes
    )
    cores = max(1, os.cpu_count() or 1)

    aead_alg: AeadAlgorithm = "AES-256-GCM" if has_aes else "ChaCha20-Poly1305"
    supports_1024 = avail_ram >= DESKTOP_RAM_THRESHOLD_BYTES

    if supports_1024 and prefer_mlkem_1024:
        kem_alg: KemAlgorithm = "ML-KEM-1024"
    else:
        kem_alg = "ML-KEM-768"

    # Low-memory (< 8 GiB) environments mandate TTL session DEK reuse; also available on desktop
    enable_cache = bool(session_dek_ttl_seconds > 0)

    return HardwareProfile(
        has_hw_aes=has_aes,
        logical_cores=cores,
        available_ram_bytes=avail_ram,
        aead_algorithm=aead_alg,
        kem_algorithm=kem_alg,
        supports_mlkem_1024=supports_1024,
        enable_session_dek_cache=enable_cache,
        session_dek_ttl_seconds=session_dek_ttl_seconds,
    )

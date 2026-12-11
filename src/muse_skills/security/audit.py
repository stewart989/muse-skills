"""Runtime 0700/0600 permission enforcement and SHA3-256 hash-chained operational audit log."""

from __future__ import annotations

import ctypes
import datetime as dt
import hashlib
import hmac
import json
import os
import pathlib
import stat
import sys
from dataclasses import dataclass
from typing import Final, Literal

from muse_skills.engines.timeliness import ensure_tz_aware
from muse_skills.exceptions import CryptographicIntegrityError, PermissionSecurityError
from muse_skills.security.gateway import compute_sha3_256_hex

GENESIS_PREV_HASH: Final[str] = "0" * 64
REQUIRED_DIR_MODE: Final[int] = 0o700
REQUIRED_FILE_MODE: Final[int] = 0o600
WIN_MODE_ADS_SUFFIX: Final[str] = ":muse_mode"

AuditVerdict = Literal["ALLOW", "ALLOW_STALE_WARN", "BLOCK_SECURITY", "BLOCK_HITL"]


def _parse_verdict(raw: object) -> AuditVerdict | None:
    if raw == "ALLOW":
        return "ALLOW"
    if raw == "ALLOW_STALE_WARN":
        return "ALLOW_STALE_WARN"
    if raw == "BLOCK_SECURITY":
        return "BLOCK_SECURITY"
    if raw == "BLOCK_HITL":
        return "BLOCK_HITL"
    return None


def _host_platform() -> str:
    return sys.platform


def _get_windows_current_user_sid() -> str | None:
    if _host_platform() != "win32" or not hasattr(ctypes, "WinDLL"):
        return None
    from ctypes import wintypes

    win_dll = ctypes.WinDLL
    advapi32 = win_dll("advapi32", use_last_error=True)
    kernel32 = win_dll("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", wintypes.LPVOID), ("Attributes", wintypes.DWORD)]

    class _TokenUser(ctypes.Structure):
        _fields_ = [("User", _SidAndAttributes)]

    h_tok = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(h_tok)):
        return None
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(h_tok, 1, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(h_tok, 1, buf, needed.value, ctypes.byref(needed)):
            return None
        tu = ctypes.cast(buf, ctypes.POINTER(_TokenUser)).contents
        sid_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr)):
            return None
        try:
            return sid_ptr.value
        finally:
            kernel32.LocalFree(sid_ptr)
    finally:
        kernel32.CloseHandle(h_tok)


def _apply_windows_dacl(path: pathlib.Path, *, is_dir: bool) -> None:
    if _host_platform() != "win32" or not hasattr(ctypes, "WinDLL"):
        return
    sid = _get_windows_current_user_sid()
    if not sid:
        return
    from ctypes import wintypes

    win_dll = ctypes.WinDLL
    advapi32 = win_dll("advapi32", use_last_error=True)
    kernel32 = win_dll("kernel32", use_last_error=True)
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPVOID]
    advapi32.SetFileSecurityW.restype = wintypes.BOOL

    sddl = (
        f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
        if is_dir
        else f"D:P(A;;0x1f01df;;;{sid})(A;;FA;;;SY)"
    )
    p_sd = wintypes.LPVOID()
    if advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(p_sd), None
    ):
        try:
            advapi32.SetFileSecurityW(str(path), 4, p_sd)
        finally:
            kernel32.LocalFree(p_sd)


def set_permission_mode(path: pathlib.Path, mode: int) -> None:
    """Apply exact octal permission mode (0700 / 0600) across POSIX and Windows NTFS."""
    normalized_mode = mode & 0o777
    if _host_platform() != "win32":
        os.chmod(path, normalized_mode)
        return

    if normalized_mode == REQUIRED_DIR_MODE and path.is_dir():
        _apply_windows_dacl(path, is_dir=True)
    elif normalized_mode == REQUIRED_FILE_MODE and path.is_file():
        _apply_windows_dacl(path, is_dir=False)

    ads_path = pathlib.Path(f"{path}{WIN_MODE_ADS_SUFFIX}")
    ads_path.write_text(f"{normalized_mode:04o}", encoding="utf-8")


def get_effective_permission_mode(path: pathlib.Path) -> int:
    """Inspect effective permission bits (POSIX stat mode or Windows NTFS sealed mode/DACL)."""
    if not path.exists():
        raise PermissionSecurityError(f"Target path does not exist: {path}")
    if _host_platform() != "win32":
        return stat.S_IMODE(path.stat().st_mode)

    ads_path = pathlib.Path(f"{path}{WIN_MODE_ADS_SUFFIX}")
    if ads_path.exists():
        raw = ads_path.read_text(encoding="utf-8").strip()
        try:
            return int(raw, 8) & 0o777
        except ValueError as exc:
            raise PermissionSecurityError(f"Corrupted permission metadata on {path}") from exc

    # Unhardened Windows path carries inherited group/world ACEs -> equivalent to 0755 / 0644
    return 0o755 if path.is_dir() else 0o644


def ensure_secure_directory(dir_path: pathlib.Path) -> pathlib.Path:
    """Create or verify a runtime directory strictly enforced to mode 0700."""
    if dir_path.exists():
        if not dir_path.is_dir():
            raise PermissionSecurityError(f"Runtime path is not a directory: {dir_path}")
        verify_directory_0700(dir_path)
        return dir_path

    dir_path.mkdir(parents=True, mode=REQUIRED_DIR_MODE, exist_ok=False)
    set_permission_mode(dir_path, REQUIRED_DIR_MODE)
    verify_directory_0700(dir_path)
    return dir_path


def verify_directory_0700(dir_path: pathlib.Path) -> None:
    """Refuse loading if runtime directory permission bits differ from 0700."""
    if not dir_path.is_dir():
        raise PermissionSecurityError(f"Expected secure directory at {dir_path}")
    mode = get_effective_permission_mode(dir_path)
    if mode != REQUIRED_DIR_MODE:
        raise PermissionSecurityError(
            f"Directory {dir_path} violates 0700 requirement (found {mode:04o})."
        )


def verify_file_0600(file_path: pathlib.Path) -> None:
    """Refuse loading if key or state file permission bits differ from 0600."""
    if not file_path.is_file():
        raise PermissionSecurityError(f"Expected secure file at {file_path}")
    mode = get_effective_permission_mode(file_path)
    if mode != REQUIRED_FILE_MODE:
        raise PermissionSecurityError(
            f"State/key file {file_path} violates 0600 requirement (found {mode:04o})."
        )


def write_secure_file_0600(file_path: pathlib.Path, data: bytes) -> None:
    """Atomically create or overwrite a state/key file with strict 0600 permissions."""
    verify_directory_0700(file_path.parent)
    if file_path.exists():
        verify_file_0600(file_path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(file_path), flags, REQUIRED_FILE_MODE)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    set_permission_mode(file_path, REQUIRED_FILE_MODE)
    verify_file_0600(file_path)


def read_secure_file_0600(file_path: pathlib.Path) -> bytes:
    """Verify 0600 permissions before loading any bytes from a state or key file."""
    verify_directory_0700(file_path.parent)
    verify_file_0600(file_path)
    return file_path.read_bytes()


@dataclass(frozen=True, slots=True)
class AuditLogEntry:
    """Zero-plaintext operational audit record linked by SHA3-256 hash chain."""

    seq: int
    timestamp: str
    skill_id: str
    input_sha3_256: str
    verdict: AuditVerdict
    gate_code: str
    prev_hash: str
    entry_hash: str


def _compute_entry_hash(
    *,
    seq: int,
    timestamp: str,
    skill_id: str,
    input_sha3_256: str,
    verdict: str,
    gate_code: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "gate_code": gate_code,
            "input_sha3_256": input_sha3_256,
            "prev_hash": prev_hash,
            "seq": seq,
            "skill_id": skill_id,
            "timestamp": timestamp,
            "verdict": verdict,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha3_256(canonical).hexdigest()


class HashChainedAuditLog:
    """Tamper-evident operational audit log storing only SHA3-256 input digests and verdicts."""

    def __init__(self, runtime_dir: pathlib.Path, filename: str = "audit_chain.jsonl") -> None:
        self._runtime_dir = ensure_secure_directory(runtime_dir)
        self._log_path = self._runtime_dir / filename
        if self._log_path.exists():
            verify_file_0600(self._log_path)
            self._entries_cache = list(self.verify_chain())
        else:
            write_secure_file_0600(self._log_path, b"")
            self._entries_cache = []

    @property
    def log_path(self) -> pathlib.Path:
        return self._log_path

    def append_event(
        self,
        *,
        skill_id: str,
        raw_input: str | bytes,
        verdict: AuditVerdict,
        gate_code: str,
        timestamp: dt.datetime | None = None,
    ) -> AuditLogEntry:
        """Record an operational decision using only SHA3-256 digest of raw_input."""
        verify_directory_0700(self._runtime_dir)
        verify_file_0600(self._log_path)

        now_dt = timestamp if timestamp is not None else dt.datetime.now(dt.UTC)
        ensure_tz_aware(now_dt, "timestamp")
        ts_iso = now_dt.astimezone(dt.UTC).isoformat()

        input_digest = compute_sha3_256_hex(raw_input)
        seq = len(self._entries_cache) + 1
        prev_hash = self._entries_cache[-1].entry_hash if self._entries_cache else GENESIS_PREV_HASH

        entry_hash = _compute_entry_hash(
            seq=seq,
            timestamp=ts_iso,
            skill_id=skill_id,
            input_sha3_256=input_digest,
            verdict=verdict,
            gate_code=gate_code,
            prev_hash=prev_hash,
        )

        entry = AuditLogEntry(
            seq=seq,
            timestamp=ts_iso,
            skill_id=skill_id,
            input_sha3_256=input_digest,
            verdict=verdict,
            gate_code=gate_code,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

        serialized_line = (
            json.dumps(
                {
                    "seq": entry.seq,
                    "timestamp": entry.timestamp,
                    "skill_id": entry.skill_id,
                    "input_sha3_256": entry.input_sha3_256,
                    "verdict": entry.verdict,
                    "gate_code": entry.gate_code,
                    "prev_hash": entry.prev_hash,
                    "entry_hash": entry.entry_hash,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

        flags = os.O_WRONLY | os.O_APPEND
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(str(self._log_path), flags, REQUIRED_FILE_MODE)
        try:
            os.write(fd, serialized_line)
        finally:
            os.close(fd)
        set_permission_mode(self._log_path, REQUIRED_FILE_MODE)

        self._entries_cache.append(entry)
        return entry

    def verify_chain(self) -> tuple[AuditLogEntry, ...]:
        """Verify permissions (0700/0600) and cryptographic SHA3-256 hash-chain continuity."""
        verify_directory_0700(self._runtime_dir)
        verify_file_0600(self._log_path)

        raw_content = self._log_path.read_text(encoding="utf-8")
        entries: list[AuditLogEntry] = []
        expected_prev = GENESIS_PREV_HASH

        for idx, raw_line in enumerate(raw_content.splitlines(), start=1):
            if not raw_line.strip():
                raise CryptographicIntegrityError(
                    f"Blank line injected into audit chain at line {idx}."
                )
            try:
                obj = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise CryptographicIntegrityError(
                    f"Corrupted JSON in audit chain at line {idx}."
                ) from exc

            if not isinstance(obj, dict):
                raise CryptographicIntegrityError(f"Invalid record structure at line {idx}.")

            seq = obj.get("seq")
            timestamp = obj.get("timestamp")
            skill_id = obj.get("skill_id")
            input_sha3_256 = obj.get("input_sha3_256")
            typed_verdict = _parse_verdict(obj.get("verdict"))
            gate_code = obj.get("gate_code")
            prev_hash = obj.get("prev_hash")
            entry_hash = obj.get("entry_hash")

            if (
                not isinstance(seq, int)
                or seq != idx
                or not isinstance(timestamp, str)
                or not isinstance(skill_id, str)
                or not isinstance(input_sha3_256, str)
                or len(input_sha3_256) != 64
                or typed_verdict is None
                or not isinstance(gate_code, str)
                or not isinstance(prev_hash, str)
                or not isinstance(entry_hash, str)
            ):
                raise CryptographicIntegrityError(
                    f"Malformed audit record fields or sequence gap at line {idx}."
                )

            if not hmac.compare_digest(prev_hash, expected_prev):
                raise CryptographicIntegrityError(
                    f"Audit hash-chain broken at seq={seq}: prev_hash mismatch."
                )

            recomputed = _compute_entry_hash(
                seq=seq,
                timestamp=timestamp,
                skill_id=skill_id,
                input_sha3_256=input_sha3_256,
                verdict=typed_verdict,
                gate_code=gate_code,
                prev_hash=prev_hash,
            )
            if not hmac.compare_digest(entry_hash, recomputed):
                raise CryptographicIntegrityError(
                    f"Audit entry tampered at seq={seq}: entry_hash mismatch."
                )

            entries.append(
                AuditLogEntry(
                    seq=seq,
                    timestamp=timestamp,
                    skill_id=skill_id,
                    input_sha3_256=input_sha3_256,
                    verdict=typed_verdict,
                    gate_code=gate_code,
                    prev_hash=prev_hash,
                    entry_hash=entry_hash,
                )
            )
            expected_prev = entry_hash

        return tuple(entries)

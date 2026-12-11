"""Strictly typed exception hierarchy for Muse Skills runtime."""

from __future__ import annotations


class MuseSkillsError(Exception):
    """Base exception for all deterministic runtime errors."""


class SecurityViolationError(MuseSkillsError):
    """Raised when zero-trust input, egress, or contract boundaries are violated."""


class HitlGateBlockedError(SecurityViolationError):
    """Raised when a high-risk or unconfirmed external action is blocked by HITL gate."""


class PermissionSecurityError(SecurityViolationError):
    """Raised when runtime directory (0700) or key/state file (0600) permissions are unsafe."""


class CryptographicIntegrityError(SecurityViolationError):
    """Raised on AEAD tag failure, manifest signature mismatch, or audit hash-chain tampering."""


class InvalidBillFormatError(MuseSkillsError):
    """Raised when a bill CSV lacks valid headers or contains malformed monetary records."""


class FinancialValidationError(MuseSkillsError):
    """Raised when installment principal, periods, or fee rates violate financial domain bounds."""


class NaiveDatetimeError(MuseSkillsError):
    """Raised when a timezone-naive datetime is supplied to timeliness comparisons."""


class PQCUnavailableError(MuseSkillsError):
    """Raised when no constant-time native C/Rust PQC provider (ML-KEM / ML-DSA) is available."""

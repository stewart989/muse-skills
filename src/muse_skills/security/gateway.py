"""Zero-trust input gateway: hard credential blocking and deterministic local PII redaction."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import re
from dataclasses import dataclass
from typing import Final

from muse_skills.engines.timeliness import SnapshotFreshness, evaluate_snapshot_staleness
from muse_skills.exceptions import SecurityViolationError

# 1. Hard-block credential, browser session, cookie-export JSON, password, and OTP patterns.
SESSION_TOKEN_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "COOKIE_EDITOR_MARKER",
        re.compile(r"\bcookie[\s_-]*editor\b", re.IGNORECASE),
    ),
    (
        "HTTP_COOKIE_HEADER",
        re.compile(r"(?:^|\n)\s*(?:set-cookie|cookie)\s*:\s*[^\s;=]+=[^\s;]+", re.IGNORECASE),
    ),
    (
        "JD_SESSION_COOKIE",
        re.compile(r"\b(?:pt_key|pt_pin|wskey)\s*=\s*[^\s;&]{3,}", re.IGNORECASE),
    ),
    (
        "WEB_SESSION_ID",
        re.compile(
            r"\b(?:sessionid|session_id|jsessionid|phpsessid|sessdata|bili_jct|csrftoken|auth_token)\s*=\s*[^\s;&]{4,}",
            re.IGNORECASE,
        ),
    ),
    (
        "BEARER_TOKEN",
        re.compile(
            r"(?:authorization\s*:\s*)?\bbearer\s+[A-Za-z0-9\-._~+/]{10,}=*",
            re.IGNORECASE,
        ),
    ),
    (
        "PASSWORD_DISCLOSURE",
        re.compile(
            r"(?:支付密码|登录密码|交易密码|银行卡密码|取款密码|网银密码|账号密码|口令密码"
            r"|pay[\s_-]*password|login[\s_-]*password|password|passwd)"
            r"\s*(?:[：:=是为]|is)\s*\S{4,}",
            re.IGNORECASE,
        ),
    ),
    (
        "PASSWORD_INLINE_CN",
        re.compile(r"(?:密码|口令)\s*(?:是|为|[：:=])\s*[A-Za-z0-9!@#$%^&*._+-]{4,}"),
    ),
    (
        "SMS_OTP_CODE",
        re.compile(
            r"(?:短信验证码|动态验证码|登录验证码|支付验证码|校验码|动态码|安全验证码|验证码"
            r"|verification\s+code|otp(?:\s+code)?)"
            r"(?:[^\d\n]{0,10}|[\s：:=是为]{1,6})\b\d{4,8}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SMS_OTP_REVERSE",
        re.compile(r"\b\d{4,8}\b[^\n]{0,12}(?:是您的|为您的)(?:短信|动态|登录)?(?:验证码|校验码)"),
    ),
    (
        "REFERRAL_SPAM_INJECTION",
        re.compile(
            r"(?:我的|填|填写|输入|注册[^。\n]{0,16})?(?:邀请码|推荐码|referral\s+code)"
            r"\s*[：:是为]\s*\*{0,2}[A-Za-z0-9]{5,12}\*{0,2}",
            re.IGNORECASE,
        ),
    ),
)

COOKIE_JSON_KEYS_REQUIRED: Final[frozenset[str]] = frozenset({"name", "value", "domain"})
COOKIE_JSON_KEYS_AUX: Final[frozenset[str]] = frozenset(
    {"httpOnly", "hostOnly", "sameSite", "storeId", "expirationDate", "session", "secure", "path"}
)

# 2. Deterministic PII candidate patterns
CN_ID18_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Za-z])([1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![0-9A-Za-z])"
)
ISO7064_WEIGHTS: Final[tuple[int, ...]] = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
ISO7064_CHECK_CHARS: Final[tuple[str, ...]] = (
    "1",
    "0",
    "X",
    "9",
    "8",
    "7",
    "6",
    "5",
    "4",
    "3",
    "2",
)

BANK_CARD_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(r"(?<!\d)(\d(?:[ -]?\d){15,18})(?!\d)")

CN_MOBILE_RE: Final[re.Pattern[str]] = re.compile(r"(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)")


@dataclass(frozen=True, slots=True)
class SanitizedInput:
    """Validated and locally PII-redacted input payload ready for deterministic engines."""

    sanitized_text: str
    input_sha3_256: str
    redacted_id_count: int
    redacted_bank_card_count: int
    redacted_phone_count: int


@dataclass(frozen=True, slots=True)
class GuardedSnapshot:
    """Sanitized external snapshot paired with mandatory staleness SLA evaluation."""

    sanitized: SanitizedInput
    freshness: SnapshotFreshness


def compute_sha3_256_hex(raw: str | bytes) -> str:
    """Compute SHA3-256 hex digest without storing plaintext."""
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    return hashlib.sha3_256(data).hexdigest()


def _contains_cookie_export_json(text: str) -> bool:
    stripped = text.strip()
    if "[" not in stripped and "{" not in stripped:
        return False

    # Structural check for browser cookie-export JSON array/object schema
    candidates: list[str] = [stripped]
    bracket_match = re.search(r"\[\s*\{.*?\}\s*\]", stripped, re.DOTALL)
    if bracket_match is not None:
        candidates.append(bracket_match.group(0))

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            continue
        items = parsed if isinstance(parsed, list) else [parsed]
        for entry in items:
            if isinstance(entry, dict):
                keys = {str(k) for k in entry}
                if COOKIE_JSON_KEYS_REQUIRED.issubset(keys) and (keys & COOKIE_JSON_KEYS_AUX):
                    return True
    return False


def assert_no_credentials(raw_text: str) -> None:
    """Hard-block browser cookies, session tokens, passwords, and SMS OTPs before memory/LLM."""
    if _contains_cookie_export_json(raw_text):
        raise SecurityViolationError(
            "SECURITY_BLOCK[COOKIE_EXPORT_JSON]: Browser Cookie export JSON is strictly forbidden."
        )
    for code, pattern in SESSION_TOKEN_PATTERNS:
        if pattern.search(raw_text) is not None:
            raise SecurityViolationError(
                f"SECURITY_BLOCK[{code}]: Sensitive credential or session token rejected."
            )


def is_valid_cn_id18(candidate: str) -> bool:
    """Validate 18-digit Resident ID number via calendar check and ISO 7064 Mod 11-2."""
    if len(candidate) != 18:
        return False
    body = candidate[:17]
    if not body.isdigit():
        return False
    year = int(candidate[6:10])
    month = int(candidate[10:12])
    day = int(candidate[12:14])
    try:
        dt.date(year, month, day)
    except ValueError:
        return False

    weighted_sum = sum(int(ch) * w for ch, w in zip(body, ISO7064_WEIGHTS, strict=True))
    expected_check = ISO7064_CHECK_CHARS[weighted_sum % 11]
    return candidate[17].upper() == expected_check


def is_valid_luhn_bank_card(digits: str) -> bool:
    """Validate 16-19 digit bank card number via Luhn mod-10 checksum."""
    if not (16 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total > 0 and (total % 10 == 0)


def redact_pii(text: str) -> tuple[str, int, int, int]:
    """Deterministically mask 18-digit ISO 7064 IDs, 16-19 digit Luhn cards, and 11-digit phones."""
    id_count = 0
    card_count = 0
    phone_count = 0

    def _replace_id(match: re.Match[str]) -> str:
        nonlocal id_count
        token = match.group(1)
        if is_valid_cn_id18(token):
            id_count += 1
            return f"{token[:3]}{'*' * 13}{token[-2:].upper()}"
        return token

    stage1 = CN_ID18_CANDIDATE_RE.sub(_replace_id, text)

    def _replace_card(match: re.Match[str]) -> str:
        nonlocal card_count
        raw_span = match.group(1)
        digits = raw_span.replace(" ", "").replace("-", "")
        if not (16 <= len(digits) <= 19):
            return raw_span
        # Avoid masking 18-digit strings that failed ISO 7064 unless they pass Luhn
        if is_valid_luhn_bank_card(digits):
            card_count += 1
            return f"{digits[:4]}{'*' * (len(digits) - 8)}{digits[-4:]}"
        return raw_span

    stage2 = BANK_CARD_CANDIDATE_RE.sub(_replace_card, stage1)

    def _replace_phone(match: re.Match[str]) -> str:
        nonlocal phone_count
        phone_count += 1
        return f"{match.group(1)}****{match.group(3)}"

    stage3 = CN_MOBILE_RE.sub(_replace_phone, stage2)
    return stage3, id_count, card_count, phone_count


def inspect_and_sanitize_input(raw_text: str) -> SanitizedInput:
    """Unified zero-trust input gateway: block credentials first, then redact PII locally."""
    digest = compute_sha3_256_hex(raw_text)
    assert_no_credentials(raw_text)
    sanitized, id_cnt, card_cnt, phone_cnt = redact_pii(raw_text)
    return SanitizedInput(
        sanitized_text=sanitized,
        input_sha3_256=digest,
        redacted_id_count=id_cnt,
        redacted_bank_card_count=card_cnt,
        redacted_phone_count=phone_cnt,
    )


def guard_file_input(
    file_path: pathlib.Path | str, *, encoding: str = "utf-8-sig"
) -> SanitizedInput:
    """Read an external file through the unified zero-trust credential blocker and PII redactor."""
    path = pathlib.Path(file_path)
    raw_bytes = path.read_bytes()
    raw_text = raw_bytes.decode(encoding)
    return inspect_and_sanitize_input(raw_text)


def guard_snapshot_input(
    snapshot_text: str,
    *,
    captured_at: dt.datetime,
    now: dt.datetime,
    staleness_sla_seconds: int = 900,
) -> GuardedSnapshot:
    """Validate an external snapshot through credential/PII gateway and enforce staleness SLA."""
    sanitized = inspect_and_sanitize_input(snapshot_text)
    freshness = evaluate_snapshot_staleness(
        captured_at,
        now,
        staleness_sla_seconds=staleness_sla_seconds,
    )
    return GuardedSnapshot(sanitized=sanitized, freshness=freshness)

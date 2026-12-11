"""Phase 3 verification: credential blocking, PII redaction, HITL gates, 0700/0600 & hash-chain."""

from __future__ import annotations

import datetime as dt
import io
import json
import pathlib

import pytest

from muse_skills.exceptions import (
    CryptographicIntegrityError,
    HitlGateBlockedError,
    PermissionSecurityError,
    SecurityViolationError,
)
from muse_skills.security.audit import (
    HashChainedAuditLog,
    ensure_secure_directory,
    get_effective_permission_mode,
    read_secure_file_0600,
    set_permission_mode,
    write_secure_file_0600,
)
from muse_skills.security.contracts import (
    ChannelMode,
    HighRiskAction,
    SkillSpec,
    enforce_action_gate,
)
from muse_skills.security.gateway import (
    inspect_and_sanitize_input,
    is_valid_cn_id18,
    is_valid_luhn_bank_card,
)
from muse_skills.workflows import (
    analyze_bill_text_workflow,
    evaluate_waitlist_snapshot_workflow,
    render_pickup_code_workflow,
)

TZ_UTC = dt.UTC


@pytest.mark.parametrize(
    "malicious_payload",
    [
        json.dumps(
            [
                {
                    "domain": ".jd.com",
                    "httpOnly": True,
                    "name": "thor",
                    "path": "/",
                    "value": "secret_cookie_val",
                }
            ]
        ),
        "pt_key=AAJh99887766; pt_pin=jd_user_01;",
        "Cookie: sessionid=xyz987654321; csrftoken=abc12345",
        "JSESSIONID=9F8E7D6C5B4A3210",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload",
        "我的支付密码：884829，帮我直接交费",
        "登录密码是 Abcd@1234",
        "【银行通知】您的短信验证码 639204，5分钟内有效",
    ],
)
def test_input_gateway_hard_blocks_credentials_and_sessions(malicious_payload: str) -> None:
    with pytest.raises(SecurityViolationError):
        inspect_and_sanitize_input(malicious_payload)


def test_deterministic_pii_redaction_id18_luhn_and_mobile() -> None:
    # Valid ISO 7064 Mod 11-2 ID: 11010519491231002X
    valid_id = "11010519491231002X"
    invalid_id_checksum = "110105194912310021"
    assert is_valid_cn_id18(valid_id) is True
    assert is_valid_cn_id18(invalid_id_checksum) is False

    # Valid Luhn 16-digit card: 6222021234567896 -> check Luhn dynamically
    base15 = "622202123456789"
    for d in "0123456789":
        if is_valid_luhn_bank_card(base15 + d):
            valid_card = base15 + d
            invalid_card = base15 + str((int(d) + 1) % 10)
            break
    else:
        raise AssertionError("Luhn digit search failed")

    phone = "13812345678"
    raw_text = (
        f"收件人证件 {valid_id}，错误编号 {invalid_id_checksum}，"
        f"结算卡 {valid_card}（非卡号 {invalid_card}），联系电话 {phone}。"
    )

    result = inspect_and_sanitize_input(raw_text)
    assert result.redacted_id_count == 1
    assert result.redacted_bank_card_count == 1
    assert result.redacted_phone_count == 1

    assert valid_id not in result.sanitized_text
    assert "110*************2X" in result.sanitized_text
    assert invalid_id_checksum in result.sanitized_text

    assert valid_card not in result.sanitized_text
    assert f"6222********{valid_card[-4:]}" in result.sanitized_text
    assert invalid_card in result.sanitized_text

    assert phone not in result.sanitized_text
    assert "138****5678" in result.sanitized_text


def test_closed_loop_platform_forbids_native_oauth_contract() -> None:
    for closed_platform in ("微信", "支付宝", "京东", "12306", "中国移动", "菜鸟驿站"):
        with pytest.raises(SecurityViolationError):
            SkillSpec(
                skill_id="999",
                category="测试",
                title="非法直连声明",
                platform=closed_platform,
                channel_mode=ChannelMode.NATIVE_OAUTH,
            )

    # Snapshot channel without staleness_sla_seconds must also fail
    with pytest.raises(SecurityViolationError):
        SkillSpec(
            skill_id="998",
            category="测试",
            title="缺失SLA快照",
            platform="12306",
            channel_mode=ChannelMode.USER_SNAPSHOT,
            staleness_sla_seconds=None,
        )


@pytest.mark.parametrize(
    "forbidden_action",
    [
        HighRiskAction.AUTO_PAYMENT,
        HighRiskAction.AUTO_OTP_FILL,
        HighRiskAction.FACE_VERIFICATION,
        HighRiskAction.MEDICAL_DIAGNOSIS_PRESCRIPTION,
        HighRiskAction.LEGAL_LITIGATION_AGENCY,
        HighRiskAction.SECURITIES_ORDER_EXECUTION,
        "自动代付扣款",
        "代填验证码登录",
        "代做人脸核验",
        "直接医疗诊断开方",
        "法律代理诉讼出庭",
        "自动证券下单买入",
    ],
)
def test_high_risk_actions_hard_blocked_even_with_confirmation(
    forbidden_action: str | HighRiskAction,
) -> None:
    spec = SkillSpec(
        skill_id="144",
        category="出行",
        title="候补状态核对",
        platform="12306",
        channel_mode=ChannelMode.USER_SNAPSHOT,
        staleness_sla_seconds=900,
    )
    with pytest.raises(HitlGateBlockedError):
        enforce_action_gate(spec, forbidden_action, human_confirmed=True)


def test_pickup_code_local_stdout_only_egress_gate() -> None:
    buf = io.StringIO()
    rendered = render_pickup_code_workflow(
        "【菜鸟驿站】取件码 5-2-1088，联系电话 13987654321",
        external_recipient=None,
        output_channel="local_stdout",
        stdout_stream=buf,
    )
    assert "5-2-1088" in rendered
    assert "139****4321" in buf.getvalue()

    with pytest.raises(SecurityViolationError):
        render_pickup_code_workflow(
            "【菜鸟驿站】取件码 5-2-1088",
            external_recipient="https://hooks.example.com/webhook",
            stdout_stream=io.StringIO(),
        )

    with pytest.raises(SecurityViolationError):
        render_pickup_code_workflow(
            "【菜鸟驿站】取件码 5-2-1088",
            external_recipient="family_group_chat",
            stdout_stream=io.StringIO(),
        )

    with pytest.raises(SecurityViolationError):
        render_pickup_code_workflow(
            "【菜鸟驿站】取件码 5-2-1088",
            output_channel="remote_syslog",
            stdout_stream=io.StringIO(),
        )


def test_snapshot_staleness_sla_900s_for_12306() -> None:
    t0 = dt.datetime(2026, 12, 11, 8, 0, 0, tzinfo=TZ_UTC)
    fresh = evaluate_waitlist_snapshot_workflow(
        "候补订单 G102 二等座 当前排队第3位",
        captured_at=t0,
        now=t0 + dt.timedelta(seconds=600),
    )
    assert fresh.freshness.is_stale_snapshot is False
    assert fresh.freshness.refresh_prompt is None

    stale = evaluate_waitlist_snapshot_workflow(
        "候补订单 G102 二等座 当前排队第3位",
        captured_at=t0,
        now=t0 + dt.timedelta(seconds=901),
    )
    assert stale.freshness.is_stale_snapshot is True
    assert stale.freshness.refresh_prompt is not None
    assert "900s" in stale.freshness.refresh_prompt


def test_runtime_permissions_0700_0600_and_hash_chained_audit_log(
    tmp_path: pathlib.Path,
) -> None:
    runtime_dir = tmp_path / "muse_rt"
    audit = HashChainedAuditLog(runtime_dir)

    assert get_effective_permission_mode(runtime_dir) == 0o700
    assert get_effective_permission_mode(audit.log_path) == 0o600

    secret_bill = "交易时间,交易对方,金额(元)\n2026-11-01,私密商户XYZ,¥888.88\n"
    analyze_bill_text_workflow(secret_bill, audit_log=audit)

    with pytest.raises(SecurityViolationError):
        analyze_bill_text_workflow("pt_key=SECRET_COOKIE_999;", audit_log=audit)

    entries = audit.verify_chain()
    assert len(entries) == 2
    assert entries[0].verdict == "ALLOW"
    assert entries[1].verdict == "BLOCK_SECURITY"
    assert entries[1].prev_hash == entries[0].entry_hash

    # Verify zero plaintext leakage in persisted audit file
    raw_audit_disk = audit.log_path.read_text(encoding="utf-8")
    assert "私密商户XYZ" not in raw_audit_disk
    assert "888.88" not in raw_audit_disk
    assert "SECRET_COOKIE_999" not in raw_audit_disk

    # Verify tamper detection on audit chain
    tampered = raw_audit_disk.replace('"ALLOW"', '"BLOCK_HITL"', 1)
    write_secure_file_0600(audit.log_path, tampered.encode("utf-8"))
    with pytest.raises(CryptographicIntegrityError):
        audit.verify_chain()

    # Verify over-permissive file (0644) and directory (0755) are rejected on load
    state_file = ensure_secure_directory(tmp_path / "perm_test") / "key.bin"
    write_secure_file_0600(state_file, b"key_data")
    assert read_secure_file_0600(state_file) == b"key_data"

    set_permission_mode(state_file, 0o644)
    with pytest.raises(PermissionSecurityError):
        read_secure_file_0600(state_file)

    set_permission_mode(state_file, 0o600)
    set_permission_mode(state_file.parent, 0o755)
    with pytest.raises(PermissionSecurityError):
        read_secure_file_0600(state_file)

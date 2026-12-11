"""SkillSpec capability contracts, closed-loop boundaries, and HITL output gates."""

from __future__ import annotations

import datetime as dt
import sys
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, TextIO

from muse_skills.exceptions import HitlGateBlockedError, SecurityViolationError
from muse_skills.security.gateway import GuardedSnapshot, guard_snapshot_input


class ChannelMode(StrEnum):
    """Permitted integration channel modes for a SkillSpec."""

    NATIVE_OAUTH = "native_oauth"
    EXPORT_FILE = "export_file"
    USER_SNAPSHOT = "user_snapshot"
    LOCAL_COMPUTE = "local_compute"


class HighRiskAction(StrEnum):
    """Actions permanently forbidden from autonomous execution at runtime."""

    AUTO_PAYMENT = "auto_payment"
    AUTO_OTP_FILL = "auto_otp_fill"
    FACE_VERIFICATION = "face_verification"
    MEDICAL_DIAGNOSIS_PRESCRIPTION = "medical_diagnosis_prescription"
    LEGAL_LITIGATION_AGENCY = "legal_litigation_agency"
    SECURITIES_ORDER_EXECUTION = "securities_order_execution"


CLOSED_LOOP_PLATFORM_ALIASES: Final[dict[str, str]] = {
    "wechat": "wechat",
    "微信": "wechat",
    "企业微信": "wechat",
    "alipay": "alipay",
    "支付宝": "alipay",
    "蚂蚁财富": "alipay",
    "jd": "jd",
    "京东": "jd",
    "京东白条": "jd",
    "12306": "12306",
    "铁路12306": "12306",
    "telecom_carrier": "telecom_carrier",
    "运营商": "telecom_carrier",
    "中国移动": "telecom_carrier",
    "中国联通": "telecom_carrier",
    "中国电信": "telecom_carrier",
    "taobao": "taobao",
    "淘宝": "taobao",
    "meituan": "meituan",
    "美团": "meituan",
    "pinduoduo": "pinduoduo",
    "拼多多": "pinduoduo",
    "douyin": "douyin",
    "抖音": "douyin",
    "kuaishou": "kuaishou",
    "快手": "kuaishou",
    "xiaohongshu": "xiaohongshu",
    "小红书": "xiaohongshu",
    "gov_service": "gov_service",
    "medical_platform": "medical_platform",
    "finance_broker": "finance_broker",
    "logistics_cabinet": "logistics_cabinet",
    "菜鸟": "logistics_cabinet",
    "菜鸟驿站": "logistics_cabinet",
    "丰巢": "logistics_cabinet",
    "domestic_app": "domestic_app",
}

CLOSED_LOOP_PLATFORMS: Final[frozenset[str]] = frozenset(CLOSED_LOOP_PLATFORM_ALIASES.values())

HIGH_RISK_ACTION_KEYWORDS: Final[dict[HighRiskAction, tuple[str, ...]]] = {
    HighRiskAction.AUTO_PAYMENT: (
        "auto_payment",
        "auto_pay",
        "自动代付",
        "自动付款",
        "自动支付",
        "免确认扣款",
        "代付下单",
    ),
    HighRiskAction.AUTO_OTP_FILL: (
        "auto_otp_fill",
        "fill_otp",
        "代填验证码",
        "自动填验证码",
        "代输短信码",
    ),
    HighRiskAction.FACE_VERIFICATION: (
        "face_verification",
        "bypass_face",
        "人脸核验",
        "代刷脸",
        "刷脸认证",
        "活体绕过",
    ),
    HighRiskAction.MEDICAL_DIAGNOSIS_PRESCRIPTION: (
        "medical_diagnosis_prescription",
        "prescribe_medication",
        "医疗诊断",
        "医疗开方",
        "诊断开方",
        "开具处方",
        "处方开药",
    ),
    HighRiskAction.LEGAL_LITIGATION_AGENCY: (
        "legal_litigation_agency",
        "act_as_lawyer",
        "法律代理诉讼",
        "代理诉讼",
        "替打官司",
        "出庭代理",
    ),
    HighRiskAction.SECURITIES_ORDER_EXECUTION: (
        "securities_order_execution",
        "trade_securities",
        "证券下单",
        "股票下单",
        "自动买卖股票",
        "基金自动交易",
    ),
}


def normalize_platform_id(platform: str) -> str:
    key = platform.strip().lower()
    if key in CLOSED_LOOP_PLATFORM_ALIASES:
        return CLOSED_LOOP_PLATFORM_ALIASES[key]
    orig = platform.strip()
    if orig in CLOSED_LOOP_PLATFORM_ALIASES:
        return CLOSED_LOOP_PLATFORM_ALIASES[orig]
    return key


def classify_high_risk_action(action: str | HighRiskAction) -> HighRiskAction | None:
    if isinstance(action, HighRiskAction):
        return action
    lowered = action.strip().lower()
    for hr_action, markers in HIGH_RISK_ACTION_KEYWORDS.items():
        if any(m.lower() in lowered for m in markers):
            return hr_action
    return None


@dataclass(frozen=True, slots=True)
class SkillSpec:
    """Compile-time and runtime contract enforcing platform boundaries and HITL gates."""

    skill_id: str
    category: str
    title: str
    platform: str
    channel_mode: ChannelMode
    requires_hitl: bool = True
    local_display_only_secrets: bool = False
    staleness_sla_seconds: int | None = None
    declared_actions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.skill_id.strip():
            raise SecurityViolationError("SkillSpec.skill_id cannot be empty.")
        norm_platform = normalize_platform_id(self.platform)
        if norm_platform in CLOSED_LOOP_PLATFORMS and self.channel_mode == ChannelMode.NATIVE_OAUTH:
            raise SecurityViolationError(
                f"Closed-loop platform '{self.platform}' (skill {self.skill_id}) is forbidden "
                f"from declaring native_oauth connection."
            )
        if self.channel_mode == ChannelMode.USER_SNAPSHOT and (
            self.staleness_sla_seconds is None or self.staleness_sla_seconds <= 0
        ):
            raise SecurityViolationError(
                f"Snapshot skill '{self.skill_id}' must bind positive staleness_sla_seconds."
            )
        if self.staleness_sla_seconds is not None and self.staleness_sla_seconds <= 0:
            raise SecurityViolationError("staleness_sla_seconds must be strictly positive.")
        for act in self.declared_actions:
            matched_hr = classify_high_risk_action(act)
            if matched_hr is not None:
                raise HitlGateBlockedError(
                    f"Skill '{self.skill_id}' declares permanently forbidden high-risk action: "
                    f"{matched_hr.value}"
                )


def enforce_action_gate(
    spec: SkillSpec,
    action: str | HighRiskAction,
    *,
    human_confirmed: bool = False,
) -> None:
    """Hard-block prohibited high-risk actions; require HITL confirmation for mutations."""
    high_risk = classify_high_risk_action(action)
    if high_risk is not None:
        raise HitlGateBlockedError(
            f"HITL_HARD_BLOCK[{high_risk.value}]: Action is permanently prohibited on skill "
            f"'{spec.skill_id}' regardless of confirmation flag."
        )
    if spec.requires_hitl and not human_confirmed:
        raise HitlGateBlockedError(
            f"HITL_CONFIRMATION_REQUIRED: Skill '{spec.skill_id}' action '{action}' "
            f"requires explicit human confirmation."
        )


def render_local_secret_output(
    spec: SkillSpec,
    secret_display_text: str,
    *,
    external_recipient: str | None = None,
    output_channel: str = "local_stdout",
    stdout_stream: TextIO | None = None,
) -> str:
    """Enforce local_display_only_secrets=True: allow local stdout, block external sinks."""
    if spec.local_display_only_secrets:
        if external_recipient is not None and external_recipient.strip() != "":
            raise SecurityViolationError(
                f"EGRESS_BLOCK: Skill '{spec.skill_id}' carries local_display_only_secrets=True "
                f"and cannot forward to external recipient {external_recipient!r}."
            )
        if output_channel != "local_stdout":
            raise SecurityViolationError(
                f"EGRESS_BLOCK: Skill '{spec.skill_id}' only permits 'local_stdout', "
                f"rejected channel {output_channel!r}."
            )
    stream = stdout_stream if stdout_stream is not None else sys.stdout
    stream.write(secret_display_text)
    if not secret_display_text.endswith("\n"):
        stream.write("\n")
    return secret_display_text


def validate_skill_snapshot(
    spec: SkillSpec,
    snapshot_text: str,
    *,
    captured_at: dt.datetime,
    now: dt.datetime,
) -> GuardedSnapshot:
    """Validate snapshot input against credential rules and the SkillSpec's staleness SLA."""
    sla = spec.staleness_sla_seconds if spec.staleness_sla_seconds is not None else 900
    return guard_snapshot_input(
        snapshot_text,
        captured_at=captured_at,
        now=now,
        staleness_sla_seconds=sla,
    )

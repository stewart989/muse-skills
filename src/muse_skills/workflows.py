"""Public workflow entry points enforcing unified zero-trust input gateway and HITL audit."""

from __future__ import annotations

import datetime as dt
import pathlib
from collections.abc import Sequence
from decimal import Decimal
from typing import TextIO

from muse_skills.engines.billing import BillAnalysisReport, analyze_bill_csv
from muse_skills.engines.finance import InstallmentIrrResult, calculate_installment_irr
from muse_skills.engines.timeliness import (
    DeadlineAlert,
    DeadlineTask,
    LogisticsEvaluation,
    evaluate_deadline_alerts,
    evaluate_logistics_status,
)
from muse_skills.exceptions import HitlGateBlockedError, SecurityViolationError
from muse_skills.security.audit import AuditVerdict, HashChainedAuditLog
from muse_skills.security.contracts import (
    ChannelMode,
    SkillSpec,
    enforce_action_gate,
    render_local_secret_output,
)
from muse_skills.security.gateway import (
    GuardedSnapshot,
    SanitizedInput,
    guard_file_input,
    guard_snapshot_input,
    inspect_and_sanitize_input,
)

BILL_ANALYSIS_SPEC = SkillSpec(
    skill_id="143",
    category="本土生活服务",
    title="支付宝账单分类（离线导出核算）",
    platform="alipay",
    channel_mode=ChannelMode.EXPORT_FILE,
    requires_hitl=True,
)

WAITLIST_12306_SPEC = SkillSpec(
    skill_id="144",
    category="本土生活服务",
    title="12306 抢票盯候补（快照时效核验）",
    platform="12306",
    channel_mode=ChannelMode.USER_SNAPSHOT,
    requires_hitl=True,
    staleness_sla_seconds=900,
)

PICKUP_CODE_SPEC = SkillSpec(
    skill_id="216",
    category="智能设备与创作",
    title="一键查快递，取件码不用翻短信",
    platform="logistics_cabinet",
    channel_mode=ChannelMode.USER_SNAPSHOT,
    requires_hitl=True,
    local_display_only_secrets=True,
    staleness_sla_seconds=1800,
)


def analyze_bill_text_workflow(
    csv_text: str,
    *,
    previous_month: str | None = None,
    current_month: str | None = None,
    audit_log: HashChainedAuditLog | None = None,
    skill_id: str = "143",
) -> tuple[BillAnalysisReport, SanitizedInput]:
    """Sanitize CSV bill text via security gateway, log digest, and run Decimal accounting."""
    try:
        sanitized = inspect_and_sanitize_input(csv_text)
    except SecurityViolationError:
        if audit_log is not None:
            audit_log.append_event(
                skill_id=skill_id,
                raw_input=csv_text,
                verdict="BLOCK_SECURITY",
                gate_code="CREDENTIAL_OR_SESSION_BLOCKED",
            )
        raise

    if audit_log is not None:
        audit_log.append_event(
            skill_id=skill_id,
            raw_input=csv_text,
            verdict="ALLOW",
            gate_code="INPUT_SANITIZED",
        )
    report = analyze_bill_csv(
        sanitized.sanitized_text,
        previous_month=previous_month,
        current_month=current_month,
    )
    return report, sanitized


def analyze_bill_file_workflow(
    csv_path: pathlib.Path | str,
    *,
    previous_month: str | None = None,
    current_month: str | None = None,
    audit_log: HashChainedAuditLog | None = None,
    skill_id: str = "142",
) -> tuple[BillAnalysisReport, SanitizedInput]:
    """Read exported bill CSV file via unified file security gateway and compute Decimal totals."""
    raw_bytes = pathlib.Path(csv_path).read_bytes()
    try:
        sanitized = guard_file_input(csv_path)
    except SecurityViolationError:
        if audit_log is not None:
            audit_log.append_event(
                skill_id=skill_id,
                raw_input=raw_bytes,
                verdict="BLOCK_SECURITY",
                gate_code="FILE_CREDENTIAL_BLOCKED",
            )
        raise

    if audit_log is not None:
        audit_log.append_event(
            skill_id=skill_id,
            raw_input=raw_bytes,
            verdict="ALLOW",
            gate_code="FILE_SANITIZED",
        )
    report = analyze_bill_csv(
        sanitized.sanitized_text,
        previous_month=previous_month,
        current_month=current_month,
    )
    return report, sanitized


def calculate_installment_irr_workflow(
    principal: Decimal | int | float,
    periods: int,
    fee_rate_per_period: Decimal | int | float,
) -> InstallmentIrrResult:
    """Compute installment monthly IRR and effective annual rate from typed numeric inputs."""
    return calculate_installment_irr(principal, periods, fee_rate_per_period)


def evaluate_logistics_workflow(
    tracking_id: str,
    status_text: str,
    *,
    last_updated: dt.datetime,
    now: dt.datetime,
    audit_log: HashChainedAuditLog | None = None,
) -> LogisticsEvaluation:
    """Guard external tracking text through security gateway and classify parcel timeliness."""
    combined_raw = f"{tracking_id}\n{status_text}"
    try:
        sanitized_id = inspect_and_sanitize_input(tracking_id)
        sanitized_status = inspect_and_sanitize_input(status_text)
    except SecurityViolationError:
        if audit_log is not None:
            audit_log.append_event(
                skill_id="009",
                raw_input=combined_raw,
                verdict="BLOCK_SECURITY",
                gate_code="LOGISTICS_INPUT_BLOCKED",
            )
        raise

    if audit_log is not None:
        audit_log.append_event(
            skill_id="009",
            raw_input=combined_raw,
            verdict="ALLOW",
            gate_code="LOGISTICS_CHECK_OK",
        )
    return evaluate_logistics_status(
        sanitized_id.sanitized_text,
        sanitized_status.sanitized_text,
        last_updated=last_updated,
        now=now,
    )


def evaluate_waitlist_snapshot_workflow(
    snapshot_text: str,
    *,
    captured_at: dt.datetime,
    now: dt.datetime,
    spec: SkillSpec = WAITLIST_12306_SPEC,
    requested_action: str | None = None,
    human_confirmed: bool = False,
    audit_log: HashChainedAuditLog | None = None,
) -> GuardedSnapshot:
    """Guard 12306 / external waitlist snapshot with 900s SLA and HITL high-risk action gate."""
    sla = spec.staleness_sla_seconds if spec.staleness_sla_seconds is not None else 900
    try:
        guarded = guard_snapshot_input(
            snapshot_text,
            captured_at=captured_at,
            now=now,
            staleness_sla_seconds=sla,
        )
    except SecurityViolationError:
        if audit_log is not None:
            audit_log.append_event(
                skill_id=spec.skill_id,
                raw_input=snapshot_text,
                verdict="BLOCK_SECURITY",
                gate_code="SNAPSHOT_CREDENTIAL_BLOCKED",
            )
        raise

    if requested_action is not None:
        try:
            enforce_action_gate(spec, requested_action, human_confirmed=human_confirmed)
        except HitlGateBlockedError:
            if audit_log is not None:
                audit_log.append_event(
                    skill_id=spec.skill_id,
                    raw_input=snapshot_text,
                    verdict="BLOCK_HITL",
                    gate_code="HIGH_RISK_OR_UNCONFIRMED_ACTION",
                )
            raise

    if audit_log is not None:
        verdict: AuditVerdict = (
            "ALLOW_STALE_WARN" if guarded.freshness.is_stale_snapshot else "ALLOW"
        )
        code = "STALE_SNAPSHOT_REFRESH_REQUIRED" if guarded.freshness.is_stale_snapshot else "OK"
        audit_log.append_event(
            skill_id=spec.skill_id,
            raw_input=snapshot_text,
            verdict=verdict,
            gate_code=code,
        )
    return guarded


def evaluate_deadline_alerts_workflow(
    tasks: Sequence[DeadlineTask],
    *,
    now: dt.datetime,
    upcoming_window: dt.timedelta = dt.timedelta(days=3),
) -> tuple[DeadlineAlert, ...]:
    """Sanitize task titles through unified security gateway and compute deadline alerts."""
    sanitized_tasks: list[DeadlineTask] = []
    for task in tasks:
        clean_id = inspect_and_sanitize_input(task.task_id)
        clean_title = inspect_and_sanitize_input(task.title)
        sanitized_tasks.append(
            DeadlineTask(
                task_id=clean_id.sanitized_text,
                title=clean_title.sanitized_text,
                due_at=task.due_at,
                completed=task.completed,
            )
        )
    return evaluate_deadline_alerts(sanitized_tasks, now, upcoming_window=upcoming_window)


def render_pickup_code_workflow(
    pickup_sms_text: str,
    *,
    external_recipient: str | None = None,
    output_channel: str = "local_stdout",
    stdout_stream: TextIO | None = None,
    spec: SkillSpec = PICKUP_CODE_SPEC,
    audit_log: HashChainedAuditLog | None = None,
) -> str:
    """Sanitize pickup notification and enforce local-stdout-only rendering (no external egress)."""
    try:
        sanitized = inspect_and_sanitize_input(pickup_sms_text)
        rendered = render_local_secret_output(
            spec,
            sanitized.sanitized_text,
            external_recipient=external_recipient,
            output_channel=output_channel,
            stdout_stream=stdout_stream,
        )
    except SecurityViolationError:
        if audit_log is not None:
            audit_log.append_event(
                skill_id=spec.skill_id,
                raw_input=pickup_sms_text,
                verdict="BLOCK_SECURITY",
                gate_code="PICKUP_SECRET_EGRESS_OR_CREDENTIAL_BLOCKED",
            )
        raise

    if audit_log is not None:
        audit_log.append_event(
            skill_id=spec.skill_id,
            raw_input=pickup_sms_text,
            verdict="ALLOW",
            gate_code="LOCAL_STDOUT_RENDERED",
        )
    return rendered

"""Timezone-aware timeliness engine for logistics, snapshots, and deadline alerts."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final, Literal

from muse_skills.exceptions import MuseSkillsError, NaiveDatetimeError

# Reverse anomaly / non-terminal markers MUST be checked before terminal delivery markers
# so strings like "未签收", "异常签收", "退回签收", or "待取件" never misclassify as DELIVERED.
REVERSE_ANOMALY_TERMS: Final[tuple[str, ...]] = (
    "未签收",
    "异常签收",
    "签收异常",
    "签收失败",
    "虚假签收",
    "未妥投",
    "投递失败",
    "派送失败",
    "派送异常",
    "包裹异常",
    "物流异常",
    "拒签",
    "拒收",
    "退回签收",
    "退件签收",
    "退回发件",
    "超时未取",
    "柜子已满",
    "柜机已满",
    "入柜失败",
    "滞留",
    "破损",
    "遗失",
    "丢件",
)

AWAITING_PICKUP_TERMS: Final[tuple[str, ...]] = (
    "待取件",
    "未取件",
    "请凭取件码",
    "取件码",
    "待您取件",
    "请及时取件",
    "已到达菜鸟驿站",
    "已入库菜鸟驿站",
    "菜鸟驿站待取",
    "已存放入丰巢",
    "丰巢智能柜待取",
    "已放入快递柜",
    "已到代收点",
    "代收点待取",
    "免费保管",
)

TERMINAL_DELIVERED_TERMS: Final[tuple[str, ...]] = (
    "已签收",
    "本人签收",
    "家人签收",
    "同事签收",
    "门卫签收",
    "前台签收",
    "他人代签",
    "已取件",
    "取件成功",
    "包裹已取走",
    "已从驿站取走",
    "菜鸟驿站已取件",
    "菜鸟驿站已签收",
    "驿站已出库",
    "包裹已出库",
    "出库成功",
    "丰巢已取件",
    "丰巢柜已取",
    "柜机已取件",
    "快递柜已取",
    "代收点已取",
    "代收点已签收",
    "已妥投",
    "妥投",
    "派送成功",
)


class LogisticsState(StrEnum):
    """Normalized deterministic logistics lifecycle states."""

    DELIVERED = "delivered"
    AWAITING_PICKUP = "awaiting_pickup"
    IN_TRANSIT = "in_transit"
    ANOMALY = "anomaly"


@dataclass(frozen=True, slots=True)
class LogisticsEvaluation:
    """Result of evaluating a parcel's latest tracking status and timestamp."""

    tracking_id: str
    state: LogisticsState
    is_terminal: bool
    requires_alert: bool
    elapsed_hours: float
    reason: str


@dataclass(frozen=True, slots=True)
class SnapshotFreshness:
    """Staleness SLA evaluation for an external screenshot or webpage snapshot."""

    captured_at: datetime
    evaluated_at: datetime
    staleness_sla_seconds: int
    elapsed_seconds: float
    is_stale_snapshot: bool
    refresh_prompt: str | None


@dataclass(frozen=True, slots=True)
class DeadlineTask:
    """User deadline item with mandatory timezone-aware due timestamp."""

    task_id: str
    title: str
    due_at: datetime
    completed: bool = False


@dataclass(frozen=True, slots=True)
class DeadlineAlert:
    """Prioritized alert entry retaining overdue incomplete items in high-priority window."""

    task_id: str
    title: str
    due_at: datetime
    is_overdue: bool
    priority: Literal["HIGH", "UPCOMING"]
    remaining_seconds: float


def ensure_tz_aware(dt: datetime, field_name: str = "datetime") -> datetime:
    """Reject timezone-naive datetime instances strictly."""
    if not isinstance(dt, datetime):
        raise NaiveDatetimeError(f"{field_name} must be a datetime instance, got {type(dt)!r}.")
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        raise NaiveDatetimeError(
            f"{field_name} must be timezone-aware; naive datetime is forbidden: {dt!r}"
        )
    return dt


def evaluate_logistics_status(
    tracking_id: str,
    status_text: str,
    last_updated: datetime,
    now: datetime,
    *,
    stagnant_threshold_hours: float = 48.0,
    pickup_timeout_hours: float = 18.0,
) -> LogisticsEvaluation:
    """Classify parcel status with station/cabinet terminal lexicon and negative-term protection."""
    ensure_tz_aware(last_updated, "last_updated")
    ensure_tz_aware(now, "now")
    if stagnant_threshold_hours <= 0 or pickup_timeout_hours <= 0:
        raise MuseSkillsError("Threshold hours must be positive.")

    normalized = status_text.strip()
    elapsed_hours = max(0.0, (now - last_updated).total_seconds() / 3600.0)

    # 1. Reverse anomaly protection first
    for term in REVERSE_ANOMALY_TERMS:
        if term in normalized:
            return LogisticsEvaluation(
                tracking_id=tracking_id,
                state=LogisticsState.ANOMALY,
                is_terminal=False,
                requires_alert=True,
                elapsed_hours=elapsed_hours,
                reason=f"异常物流状态命中: {term}",
            )

    # 2. Check terminal delivered vs awaiting-pickup markers
    has_awaiting = any(term in normalized for term in AWAITING_PICKUP_TERMS)
    matched_terminal = next((term for term in TERMINAL_DELIVERED_TERMS if term in normalized), None)

    if matched_terminal is not None and not has_awaiting:
        return LogisticsEvaluation(
            tracking_id=tracking_id,
            state=LogisticsState.DELIVERED,
            is_terminal=True,
            requires_alert=False,
            elapsed_hours=elapsed_hours,
            reason=f"终态已完结: {matched_terminal}",
        )

    if has_awaiting:
        near_timeout = elapsed_hours >= pickup_timeout_hours
        return LogisticsEvaluation(
            tracking_id=tracking_id,
            state=LogisticsState.AWAITING_PICKUP,
            is_terminal=False,
            requires_alert=near_timeout,
            elapsed_hours=elapsed_hours,
            reason="驿站/快递柜待取超期预警" if near_timeout else "驿站/快递柜待取件",
        )

    is_stagnant = elapsed_hours >= stagnant_threshold_hours
    return LogisticsEvaluation(
        tracking_id=tracking_id,
        state=LogisticsState.ANOMALY if is_stagnant else LogisticsState.IN_TRANSIT,
        is_terminal=False,
        requires_alert=is_stagnant,
        elapsed_hours=elapsed_hours,
        reason="在途物流停滞超期" if is_stagnant else "正常在途运输",
    )


def evaluate_snapshot_staleness(
    captured_at: datetime,
    now: datetime,
    *,
    staleness_sla_seconds: int = 900,
) -> SnapshotFreshness:
    """Enforce external snapshot SLA (e.g., 900s for 12306 waitlist) and flag stale data."""
    ensure_tz_aware(captured_at, "captured_at")
    ensure_tz_aware(now, "now")
    if staleness_sla_seconds <= 0:
        raise MuseSkillsError(
            f"staleness_sla_seconds must be positive, got {staleness_sla_seconds}."
        )

    elapsed = (now - captured_at).total_seconds()
    is_stale = elapsed > float(staleness_sla_seconds) or elapsed < -60.0
    prompt = (
        f"外部快照已超过时效阈值（SLA={staleness_sla_seconds}s），请人工刷新最新页面后再执行决策。"
        if is_stale
        else None
    )
    return SnapshotFreshness(
        captured_at=captured_at,
        evaluated_at=now,
        staleness_sla_seconds=staleness_sla_seconds,
        elapsed_seconds=elapsed,
        is_stale_snapshot=is_stale,
        refresh_prompt=prompt,
    )


def evaluate_deadline_alerts(
    tasks: Sequence[DeadlineTask],
    now: datetime,
    *,
    upcoming_window: timedelta = timedelta(days=3),
) -> tuple[DeadlineAlert, ...]:
    """Build schedule alerts, retaining all overdue incomplete tasks in HIGH priority."""
    ensure_tz_aware(now, "now")
    if upcoming_window < timedelta(0):
        raise MuseSkillsError("upcoming_window cannot be negative.")

    alerts: list[DeadlineAlert] = []
    horizon_end = now + upcoming_window

    for task in tasks:
        ensure_tz_aware(task.due_at, f"task[{task.task_id}].due_at")
        if task.completed:
            continue

        remaining = (task.due_at - now).total_seconds()
        if task.due_at < now:
            alerts.append(
                DeadlineAlert(
                    task_id=task.task_id,
                    title=task.title,
                    due_at=task.due_at,
                    is_overdue=True,
                    priority="HIGH",
                    remaining_seconds=remaining,
                )
            )
        elif task.due_at <= horizon_end:
            alerts.append(
                DeadlineAlert(
                    task_id=task.task_id,
                    title=task.title,
                    due_at=task.due_at,
                    is_overdue=False,
                    priority="UPCOMING",
                    remaining_seconds=remaining,
                )
            )

    alerts.sort(key=lambda a: (0 if a.is_overdue else 1, a.due_at, a.task_id))
    return tuple(alerts)

"""Phase 2 verification: Decimal billing engine, installment IRR solver, and tz-aware timeliness."""

from __future__ import annotations

import datetime as dt
import math
from decimal import Decimal

import pytest

from muse_skills.engines.billing import analyze_bill_csv, parse_currency_decimal
from muse_skills.engines.finance import calculate_installment_irr
from muse_skills.engines.timeliness import (
    DeadlineTask,
    LogisticsState,
    evaluate_deadline_alerts,
    evaluate_logistics_status,
    evaluate_snapshot_staleness,
)
from muse_skills.exceptions import (
    FinancialValidationError,
    InvalidBillFormatError,
    NaiveDatetimeError,
)

TZ_CN = dt.timezone(dt.timedelta(hours=8))


def test_billing_csv_bom_preamble_footer_thousands_refunds_renewals_and_tiebreak() -> None:
    csv_payload = (
        "\ufeff微信支付账单明细\n"
        "昵称：[测试账本]\n"
        "----------------------微信支付账单明细列表--------------------\n"
        "  交易时间 , 交易分类 , 交易对方 , 商品 , 收/支 , 金额(元) , 当前状态 , 退款金额 \n"
        '2026-10-05 09:00:00, 餐饮, 咖啡店, 拿铁, 支出, "¥100.00", 支付成功, 0.00\n'
        '2026-10-06 09:00:00, 交通, 地铁出行, 乘车码, 支出, "¥100.00", 支付成功, 0.00\n'
        '2026-10-15 08:00:00, 娱乐, 云音乐平台, 会员月卡, 支出, "¥18.00", 支付成功, 0.00\n'
        '2026-11-02 12:30:00, 餐饮, 餐厅A, 双人餐, 支出, "¥350.00", 部分退款, "¥50.00"\n'
        '2026-11-04 18:20:00, 交通, 高铁票务, 车票, 支出, "¥300.00", 支付成功, 0.00\n'
        '2026-11-10 10:00:00, 数码, 旗舰店, 耳机, 支出, "¥1,250.50", 交易关闭, 0.00\n'
        '2026-11-11 10:00:00, 数码, 旗舰店, 键盘, 支出, "¥899.00", 全额退款, 0.00\n'
        '2026-11-12 10:00:00, 转账, 零钱通, 转入, 不计收支, "¥2,000.00", 支付成功, 0.00\n'
        '2026-11-15 08:00:00, 娱乐, 云音乐平台, 会员月卡, 支出, "¥18.00", 支付成功, 0.00\n'
        '2026-11-20 07:00:00, 软件, 云盘服务, 连续包月自动续费, 支出, "¥30.00", 支付成功, 0.00\n'
        '2026-11-22 15:00:00, 购物, 百货店, 外套(部分退款¥20.50), 支出, "¥120.50", 部分退款, \n'
        '2026-11-25 09:00:00, 工资, 科技公司, 薪酬, 收入, "¥15,000.00", 支付成功, 0.00\n'
        "------------------------------------------------------------------\n"
        "共12笔记录\n"
        "支出合计：¥99999.00\n"
    )

    report = analyze_bill_csv(csv_payload)

    # Verify unsettled exclusions: 交易关闭, 全额退款, 不计收支 -> 3 excluded
    assert report.excluded_count == 3

    # Expected net expenses:
    # Oct: 餐饮 100.00 + 交通 100.00 + 娱乐 18.00 = 218.00
    # Nov: 餐饮 300 + 交通 300 + 娱乐 18 + 软件 30 + 购物 100 = 748.00
    # Total net expense = 966.00; Total income = 15000.00
    assert report.total_net_expense == Decimal("966.00")
    assert report.total_income == Decimal("15000.00")
    assert isinstance(report.total_net_expense, Decimal)

    # Verify MoM tie-breaking:
    # 餐饮 grew 100 -> 300 (+200.00), 交通 grew 100 -> 300 (+200.00).
    # Lexicographical order: "交通" ("\u4ea4\u901a") < "餐饮" ("\u9910\u996e")
    assert report.previous_month == "2026-10"
    assert report.current_month == "2026-11"
    assert report.top_growing_category == "交通"
    assert report.category_mom_growth[0].category == "交通"
    assert report.category_mom_growth[0].growth_amount == Decimal("200.00")
    assert report.category_mom_growth[1].category == "餐饮"
    assert report.category_mom_growth[1].growth_amount == Decimal("200.00")

    # Verify dual-path auto-renewal detection
    by_merchant = {c.merchant: c for c in report.auto_renewals}
    assert "云音乐平台" in by_merchant
    assert "cross_month_equal" in by_merchant["云音乐平台"].detection_paths
    assert "云盘服务" in by_merchant
    assert "keyword" in by_merchant["云盘服务"].detection_paths


def test_billing_rejects_missing_or_invalid_headers_and_bad_amounts() -> None:
    with pytest.raises(InvalidBillFormatError):
        analyze_bill_csv("")

    with pytest.raises(InvalidBillFormatError):
        analyze_bill_csv("序号,备注信息\n1,随便写两列没有金额和时间\n")

    with pytest.raises(InvalidBillFormatError):
        analyze_bill_csv("交易时间,交易分类,金额(元)\n2026-11-01,餐饮,NOT_A_NUMBER\n")

    assert parse_currency_decimal(' "¥1,250.50" ') == Decimal("1250.50")


@pytest.mark.parametrize(
    ("principal", "periods", "fee_rate"),
    [
        (Decimal("12000"), 12, Decimal("0.006")),
        (Decimal("6000"), 6, Decimal("0.0075")),
        (Decimal("3000"), 3, Decimal("0.005")),
        (Decimal("24000"), 24, Decimal("0.0045")),
    ],
)
def test_installment_irr_precision_below_1e9(
    principal: Decimal, periods: int, fee_rate: Decimal
) -> None:
    result = calculate_installment_irr(principal, periods, fee_rate)
    r_m = result.monthly_irr
    assert r_m > 0.0

    # Verify cashflow NPV equilibrium: P == sum_{t=1..N} A / (1 + r_m)^t
    p_float = float(principal)
    a_float = float(principal / Decimal(periods) + principal * fee_rate)
    pv = sum(a_float * math.exp(-t * math.log1p(r_m)) for t in range(1, periods + 1))
    assert abs(pv - p_float) / p_float < 1e-12

    expected_ear = (1.0 + r_m) ** 12 - 1.0
    assert abs(result.effective_annual_rate - expected_ear) < 1e-9


def test_installment_irr_zero_fee_and_invalid_inputs() -> None:
    zero_res = calculate_installment_irr(Decimal("5000"), 10, Decimal("0"))
    assert zero_res.monthly_irr == 0.0
    assert zero_res.effective_annual_rate == 0.0
    assert zero_res.total_fee == Decimal("0.00")

    with pytest.raises(FinancialValidationError):
        calculate_installment_irr(0, 12, Decimal("0.006"))
    with pytest.raises(FinancialValidationError):
        calculate_installment_irr(-1000, 12, Decimal("0.006"))
    with pytest.raises(FinancialValidationError):
        calculate_installment_irr(1000, 0, Decimal("0.006"))
    with pytest.raises(FinancialValidationError):
        calculate_installment_irr(1000, True, Decimal("0.006"))
    with pytest.raises(FinancialValidationError):
        calculate_installment_irr(1000, 12, Decimal("-0.001"))


def test_timeliness_rejects_naive_datetime() -> None:
    naive_now = dt.datetime(2026, 12, 11, 12, 0, 0)
    aware_now = dt.datetime(2026, 12, 11, 12, 0, 0, tzinfo=TZ_CN)

    with pytest.raises(NaiveDatetimeError):
        evaluate_logistics_status("SF1", "运输中", naive_now, aware_now)
    with pytest.raises(NaiveDatetimeError):
        evaluate_logistics_status("SF1", "运输中", aware_now, naive_now)
    with pytest.raises(NaiveDatetimeError):
        evaluate_snapshot_staleness(naive_now, aware_now)
    with pytest.raises(NaiveDatetimeError):
        evaluate_deadline_alerts([DeadlineTask("t1", "task", naive_now)], aware_now)


def test_logistics_terminal_lexicon_and_reverse_anomaly_protection() -> None:
    now = dt.datetime(2026, 12, 11, 18, 0, 0, tzinfo=TZ_CN)
    recent = now - dt.timedelta(hours=2)

    for terminal_msg in (
        "您的快件已签收，感谢使用顺丰",
        "【菜鸟驿站】包裹已出库，菜鸟驿站已取件",
        "【丰巢】丰巢已取件，欢迎再次使用",
        "社区代收点已取",
    ):
        ev = evaluate_logistics_status("YT001", terminal_msg, recent, now)
        assert ev.state == LogisticsState.DELIVERED
        assert ev.is_terminal is True
        assert ev.requires_alert is False

    for anomaly_msg in (
        "客户反馈未签收，正在核实",
        "包裹异常签收，请联系网点",
        "派送异常：客户拒收退回签收",
        "丰巢超时未取，请尽快处理",
    ):
        ev_bad = evaluate_logistics_status("YT002", anomaly_msg, recent, now)
        assert ev_bad.state == LogisticsState.ANOMALY
        assert ev_bad.is_terminal is False
        assert ev_bad.requires_alert is True

    awaiting = evaluate_logistics_status(
        "YT003", "快件已到达菜鸟驿站，请凭取件码及时领取", recent, now
    )
    assert awaiting.state == LogisticsState.AWAITING_PICKUP
    assert awaiting.is_terminal is False


def test_overdue_incomplete_deadlines_retained_in_high_priority_window() -> None:
    now = dt.datetime(2026, 12, 11, 10, 0, 0, tzinfo=TZ_CN)
    tasks = [
        DeadlineTask(
            "overdue-incomplete", "信用卡还款", now - dt.timedelta(days=5), completed=False
        ),
        DeadlineTask("overdue-done", "已缴水费", now - dt.timedelta(days=4), completed=True),
        DeadlineTask("upcoming-soon", "项目周报", now + dt.timedelta(days=1), completed=False),
        DeadlineTask("far-future", "年度复审", now + dt.timedelta(days=30), completed=False),
    ]

    alerts = evaluate_deadline_alerts(tasks, now, upcoming_window=dt.timedelta(days=3))
    assert [a.task_id for a in alerts] == ["overdue-incomplete", "upcoming-soon"]
    assert alerts[0].is_overdue is True
    assert alerts[0].priority == "HIGH"
    assert alerts[1].is_overdue is False
    assert alerts[1].priority == "UPCOMING"

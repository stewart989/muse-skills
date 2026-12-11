"""Deterministic Decimal-only CSV bill accounting engine."""

from __future__ import annotations

import csv
import io
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation, localcontext
from typing import Final, Literal

from muse_skills.exceptions import InvalidBillFormatError

ROUND_MODE: Final[str] = ROUND_HALF_UP
CENT: Final[Decimal] = Decimal("0.01")
RATE_QUANT: Final[Decimal] = Decimal("0.0001")
ZERO: Final[Decimal] = Decimal("0.00")

TIME_HEADERS: Final[frozenset[str]] = frozenset(
    {
        "交易时间",
        "时间",
        "日期",
        "账单日期",
        "付款时间",
        "交易创建时间",
        "date",
        "time",
        "timestamp",
    }
)
AMOUNT_HEADERS: Final[frozenset[str]] = frozenset(
    {"金额(元)", "金额（元）", "金额", "交易金额", "实付金额", "amount"}
)
DIRECTION_HEADERS: Final[frozenset[str]] = frozenset(
    {"收/支", "收支", "资金方向", "收支类型", "direction"}
)
CATEGORY_HEADERS: Final[frozenset[str]] = frozenset(
    {"交易分类", "交易类型", "分类", "类别", "类型", "账单分类", "category"}
)
COUNTERPARTY_HEADERS: Final[frozenset[str]] = frozenset(
    {"交易对方", "商户名称", "对方", "商户", "counterparty", "merchant"}
)
ITEM_HEADERS: Final[frozenset[str]] = frozenset(
    {"商品", "商品说明", "商品名称", "说明", "备注", "交易说明", "item", "description"}
)
STATUS_HEADERS: Final[frozenset[str]] = frozenset(
    {"当前状态", "交易状态", "资金状态", "状态", "status"}
)
REFUND_HEADERS: Final[frozenset[str]] = frozenset(
    {"退款金额", "退款金额(元)", "退款金额（元）", "已退款", "refund", "refund_amount"}
)

UNSETTLED_STATUS_KEYWORDS: Final[tuple[str, ...]] = (
    "交易关闭",
    "全额退款",
    "已全额退款",
    "不计收支",
    "未支付",
    "支付失败",
    "已关闭",
    "已撤销",
    "资金解冻",
)

RENEWAL_KEYWORDS: Final[tuple[str, ...]] = (
    "自动续费",
    "自动扣款",
    "免密支付",
    "连续包月",
    "连续包季",
    "连续包年",
    "订阅续费",
    "订阅",
    "周期扣款",
    "代扣",
    "auto-renew",
    "autorenew",
    "subscription",
)

FOOTER_PREFIX_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:[-=*]{3,}|#|注[:：]|说明[:：]|导出时间[:：]?|统计时间[:：]?|共\s*\d+\s*笔|(?:合计|总计|汇总|收入合计|支出合计)(?:[:：,，\s]|$))"
)

CURRENCY_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*([+-])?\s*(?:¥|￥|RMB|CNY|\$)?\s*([+-])?\s*"
    r"(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?\s*$",
    re.IGNORECASE,
)

INLINE_REFUND_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:部分退款|已退款?|退回)[^\d+-]{0,6}(?:¥|￥|RMB|CNY|\$)?\s*(\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)",
    re.IGNORECASE,
)

DATE_FORMATS: Final[tuple[str, ...]] = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%d",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y/%m/%d",
    "%Y.%m.%d %H:%M:%S",
    "%Y.%m.%d",
)

RenewalPath = Literal["keyword", "cross_month_equal"]


def _quantize_cent(value: Decimal) -> Decimal:
    with localcontext() as ctx:
        ctx.rounding = ROUND_MODE
        return value.quantize(CENT, rounding=ROUND_MODE)


def _quantize_rate(value: Decimal) -> Decimal:
    with localcontext() as ctx:
        ctx.rounding = ROUND_MODE
        return value.quantize(RATE_QUANT, rounding=ROUND_MODE)


def parse_currency_decimal(raw: str) -> Decimal:
    """Parse a currency string (supporting symbols and thousand separators) into exact Decimal."""
    cleaned = raw.strip().lstrip("\ufeff")
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {'"', "'"}:
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        raise InvalidBillFormatError("Empty monetary field in bill record.")
    match = CURRENCY_RE.match(cleaned)
    if match is None:
        raise InvalidBillFormatError(f"Malformed monetary value: {raw!r}")
    sign1, sign2, int_part, frac_part = match.groups()
    if sign1 and sign2:
        raise InvalidBillFormatError(f"Duplicate sign in monetary value: {raw!r}")
    negative = (sign1 == "-") or (sign2 == "-")
    digits = int_part.replace(",", "")
    num_str = f"{digits}.{frac_part}" if frac_part is not None else digits
    if negative:
        num_str = f"-{num_str}"
    try:
        return Decimal(num_str)
    except InvalidOperation as exc:
        raise InvalidBillFormatError(f"Invalid Decimal monetary value: {raw!r}") from exc


def _parse_year_month(raw_time: str) -> tuple[str, str]:
    text = raw_time.strip()
    if not text:
        raise InvalidBillFormatError("Missing transaction timestamp in bill row.")
    iso_candidate = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        return text, f"{dt.year:04d}-{dt.month:02d}"
    except ValueError:
        pass
    for fmt in DATE_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            return text, f"{dt.year:04d}-{dt.month:02d}"
        except ValueError:
            continue
    raise InvalidBillFormatError(f"Unsupported transaction timestamp format: {raw_time!r}")


@dataclass(frozen=True, slots=True)
class BillRecord:
    """Normalized, Decimal-backed single settled transaction record."""

    timestamp: str
    month: str
    category: str
    counterparty: str
    item: str
    direction: Literal["expense", "income"]
    gross_amount: Decimal
    refund_amount: Decimal
    net_amount: Decimal
    status: str


@dataclass(frozen=True, slots=True)
class AutoRenewalCandidate:
    """Detected recurring subscription / auto-renewal entry."""

    merchant: str
    amount: Decimal
    months: tuple[str, ...]
    detection_paths: tuple[RenewalPath, ...]


@dataclass(frozen=True, slots=True)
class CategoryMoMGrowth:
    """Month-over-month net expense comparison for a single billing category."""

    category: str
    previous_amount: Decimal
    current_amount: Decimal
    growth_amount: Decimal
    growth_rate: Decimal | None


@dataclass(frozen=True, slots=True)
class BillAnalysisReport:
    """Deterministic summary output of bill CSV accounting."""

    total_net_expense: Decimal
    total_income: Decimal
    excluded_count: int
    settled_records: tuple[BillRecord, ...]
    category_totals: dict[str, Decimal]
    previous_month: str | None
    current_month: str | None
    category_mom_growth: tuple[CategoryMoMGrowth, ...]
    top_growing_category: str | None
    auto_renewals: tuple[AutoRenewalCandidate, ...]


@dataclass(frozen=True, slots=True)
class _HeaderMap:
    time_idx: int
    amount_idx: int
    direction_idx: int | None
    category_idx: int | None
    counterparty_idx: int | None
    item_idx: int | None
    status_idx: int | None
    refund_idx: int | None


def _match_header_row(row: list[str]) -> _HeaderMap | None:
    normalized = [cell.strip().lstrip("\ufeff").lower() for cell in row]
    raw_stripped = [cell.strip().lstrip("\ufeff") for cell in row]

    def _find(candidates: frozenset[str]) -> int | None:
        lowered = {c.lower() for c in candidates}
        for idx, (low, orig) in enumerate(zip(normalized, raw_stripped, strict=True)):
            if low in lowered or orig in candidates:
                return idx
        return None

    time_idx = _find(TIME_HEADERS)
    amount_idx = _find(AMOUNT_HEADERS)
    if time_idx is None or amount_idx is None:
        return None

    direction_idx = _find(DIRECTION_HEADERS)
    category_idx = _find(CATEGORY_HEADERS)
    counterparty_idx = _find(COUNTERPARTY_HEADERS)
    item_idx = _find(ITEM_HEADERS)
    status_idx = _find(STATUS_HEADERS)
    refund_idx = _find(REFUND_HEADERS)

    if category_idx is None and counterparty_idx is None and item_idx is None:
        return None

    return _HeaderMap(
        time_idx=time_idx,
        amount_idx=amount_idx,
        direction_idx=direction_idx,
        category_idx=category_idx,
        counterparty_idx=counterparty_idx,
        item_idx=item_idx,
        status_idx=status_idx,
        refund_idx=refund_idx,
    )


def _is_footer_row(row: list[str]) -> bool:
    joined = ",".join(cell.strip() for cell in row if cell.strip())
    if not joined:
        return True
    first = next((cell.strip() for cell in row if cell.strip()), "")
    return bool(FOOTER_PREFIX_RE.match(first) or FOOTER_PREFIX_RE.match(joined))


def _extract_partial_refund(
    row: list[str],
    hmap: _HeaderMap,
    gross_abs: Decimal,
    status_text: str,
    item_text: str,
) -> Decimal:
    if hmap.refund_idx is not None and hmap.refund_idx < len(row):
        raw_refund = row[hmap.refund_idx].strip()
        if raw_refund and raw_refund not in {"0", "0.0", "0.00", "-", "无", "¥0.00", "￥0.00"}:
            refund_val = abs(parse_currency_decimal(raw_refund))
            if refund_val > gross_abs:
                raise InvalidBillFormatError(
                    f"Partial refund {refund_val} exceeds gross amount {gross_abs}."
                )
            return refund_val

    combined = f"{status_text} {item_text}"
    if "部分退款" in combined or "已退" in combined:
        match = INLINE_REFUND_RE.search(combined)
        if match is not None:
            refund_val = abs(parse_currency_decimal(match.group(1)))
            if refund_val > gross_abs:
                raise InvalidBillFormatError(
                    f"Inline partial refund {refund_val} exceeds gross amount {gross_abs}."
                )
            return refund_val
    return ZERO


def parse_bill_csv(csv_text: str) -> tuple[tuple[BillRecord, ...], int]:
    """Parse exported bill CSV into validated Decimal records and excluded count."""
    cleaned_text = csv_text.lstrip("\ufeff")
    if not cleaned_text.strip():
        raise InvalidBillFormatError("Bill CSV content is empty.")

    reader = csv.reader(io.StringIO(cleaned_text), skipinitialspace=True)
    all_rows = list(reader)

    header_pos: int | None = None
    hmap: _HeaderMap | None = None
    for idx, row in enumerate(all_rows):
        if not any(cell.strip() for cell in row):
            continue
        candidate = _match_header_row(row)
        if candidate is not None:
            header_pos = idx
            hmap = candidate
            break

    if header_pos is None or hmap is None:
        raise InvalidBillFormatError("Bill CSV is missing required transaction headers.")

    records: list[BillRecord] = []
    excluded_count = 0
    saw_data_or_footer_sep = False

    for row_num, row in enumerate(all_rows[header_pos + 1 :], start=header_pos + 2):
        if not any(cell.strip() for cell in row):
            continue
        first_non_empty = next((cell.strip() for cell in row if cell.strip()), "")
        if re.match(r"^[-=*]{3,}$", first_non_empty):
            if saw_data_or_footer_sep:
                break
            continue
        if _is_footer_row(row):
            continue

        saw_data_or_footer_sep = True
        max_required = max(hmap.time_idx, hmap.amount_idx)
        if len(row) <= max_required:
            raise InvalidBillFormatError(
                f"Malformed CSV row at line {row_num}: insufficient columns ({len(row)})."
            )

        raw_time = row[hmap.time_idx].strip()
        timestamp, month = _parse_year_month(raw_time)

        raw_amount = row[hmap.amount_idx].strip()
        signed_amount = parse_currency_decimal(raw_amount)

        direction_raw = (
            row[hmap.direction_idx].strip()
            if hmap.direction_idx is not None and hmap.direction_idx < len(row)
            else ""
        )
        category = (
            row[hmap.category_idx].strip()
            if hmap.category_idx is not None and hmap.category_idx < len(row)
            else ""
        ) or "未分类"
        counterparty = (
            row[hmap.counterparty_idx].strip()
            if hmap.counterparty_idx is not None and hmap.counterparty_idx < len(row)
            else ""
        )
        item = (
            row[hmap.item_idx].strip()
            if hmap.item_idx is not None and hmap.item_idx < len(row)
            else ""
        )
        status = (
            row[hmap.status_idx].strip()
            if hmap.status_idx is not None and hmap.status_idx < len(row)
            else ""
        )

        # Exclude unsettled / closed / neutral / full-refund records
        if any(kw in status for kw in UNSETTLED_STATUS_KEYWORDS) or any(
            kw in direction_raw for kw in ("不计收支", "其他", "中性交易")
        ):
            excluded_count += 1
            continue
        if (
            status == "退款成功"
            and "部分退款" not in f"{status} {item}"
            and direction_raw in {"支出", "支", "expense", "out", ""}
        ):
            excluded_count += 1
            continue

        gross_abs = _quantize_cent(abs(signed_amount))
        if gross_abs == ZERO:
            excluded_count += 1
            continue

        # Handle separate partial-refund deduction row (refund row offsetting outflow)
        is_partial_refund_offset_row = (
            ("部分退款" in status or "部分退款" in item or "退款" in direction_raw)
            and (
                direction_raw in {"收入", "收", "退款", "income", "in"}
                or signed_amount < Decimal("0")
            )
            and hmap.refund_idx is None
            and not INLINE_REFUND_RE.search(f"{status} {item}")
        )
        if is_partial_refund_offset_row:
            records.append(
                BillRecord(
                    timestamp=timestamp,
                    month=month,
                    category=category,
                    counterparty=counterparty,
                    item=item,
                    direction="expense",
                    gross_amount=ZERO,
                    refund_amount=gross_abs,
                    net_amount=-gross_abs,
                    status=status or "部分退款抵扣",
                )
            )
            continue

        # Determine expense vs income
        dir_low = direction_raw.lower()
        if dir_low in {"收入", "收", "income", "in", "+"}:
            direction: Literal["expense", "income"] = "income"
        elif dir_low in {"支出", "支", "expense", "out", "-"}:
            direction = "expense"
        else:
            direction = "income" if raw_amount.lstrip().startswith("+") else "expense"

        if direction == "expense":
            refund_amt = _quantize_cent(_extract_partial_refund(row, hmap, gross_abs, status, item))
            net_amt = _quantize_cent(gross_abs - refund_amt)
            if net_amt == ZERO:
                excluded_count += 1
                continue
        else:
            refund_amt = ZERO
            net_amt = gross_abs

        records.append(
            BillRecord(
                timestamp=timestamp,
                month=month,
                category=category,
                counterparty=counterparty,
                item=item,
                direction=direction,
                gross_amount=gross_abs,
                refund_amount=refund_amt,
                net_amount=net_amt,
                status=status,
            )
        )

    return tuple(records), excluded_count


def analyze_bill_csv(
    csv_text: str,
    *,
    previous_month: str | None = None,
    current_month: str | None = None,
) -> BillAnalysisReport:
    """Run full deterministic Decimal accounting, dual-path renewal detection, and MoM ranking."""
    records, excluded_count = parse_bill_csv(csv_text)

    total_expense = ZERO
    total_income = ZERO
    category_totals_acc: dict[str, Decimal] = defaultdict(lambda: ZERO)
    month_cat_acc: dict[tuple[str, str], Decimal] = defaultdict(lambda: ZERO)
    months_seen: set[str] = set()

    # Auto-renewal tracking structures
    # Key: (merchant_label, exact_net_amount)
    renewal_months_by_key: dict[tuple[str, Decimal], set[str]] = defaultdict(set)
    keyword_hits_by_key: set[tuple[str, Decimal]] = set()

    for rec in records:
        months_seen.add(rec.month)
        if rec.direction == "expense":
            total_expense = _quantize_cent(total_expense + rec.net_amount)
            category_totals_acc[rec.category] = _quantize_cent(
                category_totals_acc[rec.category] + rec.net_amount
            )
            month_cat_acc[(rec.month, rec.category)] = _quantize_cent(
                month_cat_acc[(rec.month, rec.category)] + rec.net_amount
            )

            if rec.net_amount > ZERO:
                merchant_label = (rec.counterparty or rec.item or rec.category).strip()
                rkey = (merchant_label, rec.net_amount)
                renewal_months_by_key[rkey].add(rec.month)
                searchable = f"{rec.counterparty} {rec.item} {rec.category} {rec.status}".lower()
                if any(kw.lower() in searchable for kw in RENEWAL_KEYWORDS):
                    keyword_hits_by_key.add(rkey)
        else:
            total_income = _quantize_cent(total_income + rec.net_amount)

    # Finalize sorted category_totals (lexicographical key order)
    category_totals = {cat: category_totals_acc[cat] for cat in sorted(category_totals_acc.keys())}

    # Resolve MoM comparison window
    sorted_months = sorted(months_seen)
    resolved_curr = current_month
    resolved_prev = previous_month
    if resolved_curr is None and sorted_months:
        resolved_curr = sorted_months[-1]
    if resolved_prev is None and len(sorted_months) >= 2 and resolved_curr == sorted_months[-1]:
        resolved_prev = sorted_months[-2]

    mom_list: list[CategoryMoMGrowth] = []
    if resolved_curr is not None:
        relevant_cats = {
            cat
            for (m, cat) in month_cat_acc
            if m == resolved_curr or (resolved_prev is not None and m == resolved_prev)
        }
        for cat in relevant_cats:
            prev_val = (
                month_cat_acc.get((resolved_prev, cat), ZERO) if resolved_prev is not None else ZERO
            )
            curr_val = month_cat_acc.get((resolved_curr, cat), ZERO)
            delta = _quantize_cent(curr_val - prev_val)
            rate = _quantize_rate((curr_val - prev_val) / prev_val) if prev_val > ZERO else None
            mom_list.append(
                CategoryMoMGrowth(
                    category=cat,
                    previous_amount=prev_val,
                    current_amount=curr_val,
                    growth_amount=delta,
                    growth_rate=rate,
                )
            )

    # Deterministic tie-breaking: descending growth_amount, then ascending lexicographical category
    mom_list.sort(key=lambda item: (-item.growth_amount, item.category))
    top_growing = mom_list[0].category if mom_list else None

    # Dual-path auto-renewal candidates
    candidates: list[AutoRenewalCandidate] = []
    for rkey, mset in renewal_months_by_key.items():
        merchant_label, amt = rkey
        paths: list[RenewalPath] = []
        if rkey in keyword_hits_by_key:
            paths.append("keyword")
        if len(mset) >= 2:
            paths.append("cross_month_equal")
        if paths:
            candidates.append(
                AutoRenewalCandidate(
                    merchant=merchant_label,
                    amount=amt,
                    months=tuple(sorted(mset)),
                    detection_paths=tuple(paths),
                )
            )
    candidates.sort(key=lambda c: (-c.amount, c.merchant))

    return BillAnalysisReport(
        total_net_expense=total_expense,
        total_income=total_income,
        excluded_count=excluded_count,
        settled_records=records,
        category_totals=category_totals,
        previous_month=resolved_prev,
        current_month=resolved_curr,
        category_mom_growth=tuple(mom_list),
        top_growing_category=top_growing,
        auto_renewals=tuple(candidates),
    )

"""Installment True Effective Annual Rate (IRR) solver using validated bisection."""

from __future__ import annotations

import math
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation, localcontext
from typing import Final

from muse_skills.exceptions import FinancialValidationError

ROUND_MODE: Final[str] = ROUND_HALF_UP
CENT: Final[Decimal] = Decimal("0.01")
MAX_PERIODS: Final[int] = 1200
MAX_FEE_RATE: Final[Decimal] = Decimal("10")
BISECTION_ITERATIONS: Final[int] = 108


@dataclass(frozen=True, slots=True)
class InstallmentIrrResult:
    """Deterministic installment cashflow and compounded effective annual IRR metrics."""

    principal: Decimal
    periods: int
    fee_rate_per_period: Decimal
    payment_per_period: Decimal
    total_fee: Decimal
    total_repayment: Decimal
    monthly_irr: float
    effective_annual_rate: float


def _to_validated_decimal(value: Decimal | int | float | str, field_name: str) -> Decimal:
    if isinstance(value, bool):
        raise FinancialValidationError(f"{field_name} must be numeric, got bool.")
    if isinstance(value, float) and not math.isfinite(value):
        raise FinancialValidationError(f"{field_name} must be finite, got {value!r}.")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
    except InvalidOperation as exc:
        raise FinancialValidationError(
            f"Invalid numeric value for {field_name}: {value!r}"
        ) from exc
    if not dec.is_finite():
        raise FinancialValidationError(f"{field_name} must be finite, got {value!r}.")
    return dec


def _quantize_cent(value: Decimal) -> Decimal:
    with localcontext() as ctx:
        ctx.rounding = ROUND_MODE
        return value.quantize(CENT, rounding=ROUND_MODE)


def _npv_per_unit_principal(monthly_rate: float, periods: int, payment_ratio: float) -> float:
    """Evaluate PV(payments)/P - 1 using math.log1p to preserve precision for small rates."""
    if monthly_rate <= -1.0:
        raise FinancialValidationError("Monthly IRR cannot be <= -100%.")
    log_one_plus_r = math.log1p(monthly_rate)
    if log_one_plus_r == 0.0:
        return payment_ratio * periods - 1.0
    pv_sum = math.fsum(math.exp(-t * log_one_plus_r) for t in range(1, periods + 1))
    return payment_ratio * pv_sum - 1.0


def calculate_installment_irr(
    principal: Decimal | int | float | str,
    periods: int,
    fee_rate_per_period: Decimal | int | float | str,
) -> InstallmentIrrResult:
    """Solve monthly IRR and compounded effective annual rate (1 + r_m)**12 - 1 (< 1e-9 error).

    Cashflow model:
      t = 0:      +P
      t = 1..N:   -(P / N + P * fee_rate_per_period)
    """
    if isinstance(periods, bool) or not isinstance(periods, int):
        raise FinancialValidationError(f"periods must be an integer, got {periods!r}.")
    if periods < 1 or periods > MAX_PERIODS:
        raise FinancialValidationError(
            f"periods must be between 1 and {MAX_PERIODS}, got {periods}."
        )

    dec_principal = _to_validated_decimal(principal, "principal")
    if dec_principal <= Decimal("0"):
        raise FinancialValidationError(f"principal must be strictly positive, got {dec_principal}.")

    dec_fee_rate = _to_validated_decimal(fee_rate_per_period, "fee_rate_per_period")
    if dec_fee_rate < Decimal("0"):
        raise FinancialValidationError(
            f"fee_rate_per_period cannot be negative, got {dec_fee_rate}."
        )
    if dec_fee_rate > MAX_FEE_RATE:
        raise FinancialValidationError(
            f"fee_rate_per_period exceeds domain ceiling ({MAX_FEE_RATE}): {dec_fee_rate}."
        )

    period_dec = Decimal(periods)
    exact_payment = dec_principal / period_dec + dec_principal * dec_fee_rate
    exact_total_fee = dec_principal * dec_fee_rate * period_dec
    exact_total_repayment = dec_principal + exact_total_fee

    if dec_fee_rate == Decimal("0"):
        return InstallmentIrrResult(
            principal=_quantize_cent(dec_principal),
            periods=periods,
            fee_rate_per_period=dec_fee_rate,
            payment_per_period=_quantize_cent(exact_payment),
            total_fee=Decimal("0.00"),
            total_repayment=_quantize_cent(exact_total_repayment),
            monthly_irr=0.0,
            effective_annual_rate=0.0,
        )

    payment_ratio = float(Decimal("1") / period_dec + dec_fee_rate)

    low = 0.0
    f_low = _npv_per_unit_principal(low, periods, payment_ratio)
    if f_low <= 0.0:
        raise FinancialValidationError(
            "Invalid cashflow bracket at lower bound: non-positive fee yield."
        )

    high = max(float(dec_fee_rate) * 4.0, 0.25)
    f_high = _npv_per_unit_principal(high, periods, payment_ratio)
    while f_high > 0.0:
        high *= 2.0
        if high > 1_000_000.0 or not math.isfinite(high):
            raise FinancialValidationError("Failed to bracket monthly IRR upper bound.")
        f_high = _npv_per_unit_principal(high, periods, payment_ratio)

    # Monotonic validated bisection: f(low) > 0 >= f(high)
    mid = 0.5 * (low + high)
    for _ in range(BISECTION_ITERATIONS):
        mid = 0.5 * (low + high)
        if mid in (low, high):
            break
        f_mid = _npv_per_unit_principal(mid, periods, payment_ratio)
        if f_mid == 0.0:
            break
        if f_mid > 0.0:
            low = mid
        else:
            high = mid

    monthly_irr = 0.5 * (low + high)
    # Compounded effective annual rate: (1 + r_m)**12 - 1 via log1p / expm1
    effective_annual_rate = math.expm1(12.0 * math.log1p(monthly_irr))

    return InstallmentIrrResult(
        principal=_quantize_cent(dec_principal),
        periods=periods,
        fee_rate_per_period=dec_fee_rate,
        payment_per_period=_quantize_cent(exact_payment),
        total_fee=_quantize_cent(exact_total_fee),
        total_repayment=_quantize_cent(exact_total_repayment),
        monthly_irr=monthly_irr,
        effective_annual_rate=effective_annual_rate,
    )

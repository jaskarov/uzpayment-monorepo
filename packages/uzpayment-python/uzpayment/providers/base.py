from abc import ABC, abstractmethod
from decimal import Decimal, InvalidOperation
from typing import Dict, Any, Optional, Set
from ..exceptions import InvalidAmountError
from ..models import PaymentStatus


def normalize_headers(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    if not headers or not isinstance(headers, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def validate_positive_int(amount: Any, name: str = "amount") -> int:
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise InvalidAmountError(f"{name} must be a positive integer")
    return amount


def parse_decimal_amount(raw_amount: Any, positive: bool = True, name: str = "amount") -> Decimal:
    if isinstance(raw_amount, bool) or raw_amount is None:
        raise InvalidAmountError(f"{name} must be a valid number")
    if isinstance(raw_amount, Decimal):
        val = raw_amount
    elif isinstance(raw_amount, int):
        val = Decimal(raw_amount)
    elif isinstance(raw_amount, float):
        val = Decimal(str(raw_amount))
    elif isinstance(raw_amount, str):
        text = raw_amount.strip()
        if not text:
            raise InvalidAmountError(f"{name} must be a valid number")
        try:
            val = Decimal(text)
        except InvalidOperation as exc:
            raise InvalidAmountError(f"{name} must be a valid number") from exc
    else:
        raise InvalidAmountError(f"{name} must be a valid number")

    if not val.is_finite():
        raise InvalidAmountError(f"{name} must be a finite number")
    if positive and val <= 0:
        raise InvalidAmountError(f"{name} must be greater than zero")
    if not positive and val < 0:
        raise InvalidAmountError(f"{name} must be non-negative")
    return val


def convert_amount_to_tiyn(amount: Any, unit: str = "uzs") -> int:
    """Converts a strictly positive integer amount to tiyn using explicit unit."""
    if unit not in ("uzs", "tiyn"):
        raise ValueError(f"Unsupported amount unit: {unit!r}. Expected 'uzs' or 'tiyn'.")
    int_amount = validate_positive_int(amount, "amount")
    return int_amount * 100 if unit == "uzs" else int_amount


def convert_amount_to_uzs_decimal(amount: Any, unit: str = "uzs") -> Decimal:
    """Converts a positive amount to UZS Decimal using explicit unit."""
    if unit not in ("uzs", "tiyn"):
        raise ValueError(f"Unsupported amount unit: {unit!r}. Expected 'uzs' or 'tiyn'.")
    if unit == "tiyn":
        tiyn = validate_positive_int(amount, "amount")
        return Decimal(tiyn) / Decimal(100)
    val = parse_decimal_amount(amount, positive=True, name="amount")
    if val.normalize().as_tuple().exponent < -2:
        raise InvalidAmountError("amount in UZS cannot have more than 2 decimal places")
    return val


def validate_no_reserved_params(additional_params: Optional[Dict[str, Any]], reserved: Set[str]) -> Dict[str, Any]:
    if not additional_params:
        return {}
    if not isinstance(additional_params, dict):
        raise ValueError("additional_params must be a dictionary")
    clean: Dict[str, Any] = {}
    for k, v in additional_params.items():
        key = str(k)
        if key in reserved:
            raise ValueError(f"additional_params cannot override reserved key: {key!r}")
        clean[key] = v
    return clean


def is_completed_state(status_res: Any) -> bool:
    if not isinstance(status_res, dict):
        return False
    if status_res.get("state") == 2:
        return True
    status = str(status_res.get("status", "")).lower()
    return status in (PaymentStatus.SUCCESS.value, "paid", "completed")


def is_cancelled_state(status_res: Any) -> bool:
    if not isinstance(status_res, dict):
        return False
    if status_res.get("state") in (-1, -2):
        return True
    status = str(status_res.get("status", "")).lower()
    return status in (PaymentStatus.CANCELLED.value, PaymentStatus.FAILED.value)


class BasePaymentProvider(ABC):
    @abstractmethod
    def generate_payment_link(
        self,
        amount: int,
        order_id: str,
        return_url: Optional[str] = None,
        additional_params: Optional[Dict[str, Any]] = None,
        unit: str = "uzs"
    ) -> str:
        """Generates a direct checkout URL for the client"""
        pass

    @abstractmethod
    def handle_webhook(
        self,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        on_verify: Any,
        on_create: Any,
        on_success: Any,
        on_cancel: Any,
        on_get_status: Any
    ) -> Dict[str, Any]:
        """Processes incoming provider webhook and invokes application callbacks"""
        pass

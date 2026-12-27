import re
import urllib.parse
from decimal import Decimal
from typing import Dict, Any, Optional, Callable
from .base import (
    BasePaymentProvider,
    convert_amount_to_uzs_decimal,
    is_cancelled_state,
    is_completed_state,
    parse_decimal_amount,
    validate_no_reserved_params,
)
from ..config import ClickConfig
from ..exceptions import InvalidAmountError, UzPaymentError
from ..models import AccountVerificationResult, PaymentProviderType
from ..security.signature import SignatureValidator

_CLICK_RESERVED_KEYS = {"service_id", "merchant_id", "amount", "transaction_param", "return_url"}
_INT_PATTERN = re.compile(r"^-?\d+$")


def _parse_click_error_code(raw_error: Any) -> int:
    if raw_error is None:
        return 0
    if isinstance(raw_error, bool):
        raise ValueError("Invalid error code")
    if isinstance(raw_error, int):
        return raw_error
    if isinstance(raw_error, str):
        text = raw_error.strip()
        if _INT_PATTERN.match(text):
            return int(text)
    raise ValueError("Invalid error code")


def _format_uzs_decimal(val: Decimal) -> str:
    if val == val.to_integral_value():
        return str(int(val))
    return f"{val:.2f}"


class ClickProvider(BasePaymentProvider):
    def __init__(self, config: ClickConfig):
        self.config = config

    def generate_payment_link(
        self,
        amount: int,
        order_id: str,
        return_url: Optional[str] = None,
        additional_params: Optional[Dict[str, Any]] = None,
        unit: str = "uzs"
    ) -> str:
        """
        Generates Click Merchant Checkout URL.
        Click receives amount in UZS (sums); `unit` defaults to 'uzs'.
        """
        amount_uzs = convert_amount_to_uzs_decimal(amount, unit=unit)
        params = {
            "service_id": self.config.service_id,
            "merchant_id": self.config.merchant_id,
            "amount": _format_uzs_decimal(amount_uzs),
            "transaction_param": str(order_id),
        }
        if return_url:
            params["return_url"] = return_url

        clean_extra = validate_no_reserved_params(additional_params, _CLICK_RESERVED_KEYS)
        params.update(clean_extra)

        query = urllib.parse.urlencode(params)
        return f"https://my.click.uz/services/pay?{query}"

    def _check_expected_amount(self, verify_res: AccountVerificationResult, amount_dec: Decimal) -> bool:
        if verify_res.expected_amount is None:
            return True
        expected = parse_decimal_amount(verify_res.expected_amount, positive=False, name="expected_amount")
        return expected == amount_dec

    def handle_webhook(
        self,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        on_verify: Callable,
        on_create: Callable,
        on_success: Callable,
        on_cancel: Optional[Callable] = None,
        on_get_status: Optional[Callable] = None
    ) -> Dict[str, Any]:
        """
        Handles Click Prepare (action=0) and Complete (action=1) requests.
        """
        if not isinstance(payload, dict):
            return {
                "click_trans_id": None,
                "merchant_trans_id": None,
                "error": -8,
                "error_note": "Error in request from click"
            }

        click_trans_id = payload.get("click_trans_id")
        merchant_trans_id = payload.get("merchant_trans_id")

        if not SignatureValidator.verify_click_sign(
            payload,
            self.config.secret_key,
            expected_service_id=self.config.service_id
        ):
            return {
                "click_trans_id": click_trans_id,
                "merchant_trans_id": merchant_trans_id,
                "error": -1,
                "error_note": "SIGN CHECK FAILED"
            }

        action = "" if payload.get("action") is None else str(payload.get("action"))
        if action not in ("0", "1"):
            return {
                "click_trans_id": click_trans_id,
                "merchant_trans_id": merchant_trans_id,
                "error": -3,
                "error_note": "Action not found"
            }

        try:
            amount_dec = parse_decimal_amount(payload.get("amount"), positive=True, name="amount")
        except InvalidAmountError:
            return {
                "click_trans_id": click_trans_id,
                "merchant_trans_id": merchant_trans_id,
                "error": -2,
                "error_note": "Incorrect parameter amount"
            }

        callback_amount: Any = int(amount_dec) if amount_dec == amount_dec.to_integral_value() else amount_dec

        try:
            # ACTION 0: PREPARE
            if action == "0":
                verify_res: AccountVerificationResult = on_verify(
                    str(merchant_trans_id), callback_amount, PaymentProviderType.CLICK
                )
                if not verify_res or not verify_res.is_valid:
                    return {
                        "click_trans_id": click_trans_id,
                        "merchant_trans_id": merchant_trans_id,
                        "error": -5,
                        "error_note": "User/Order does not exist"
                    }

                if not self._check_expected_amount(verify_res, amount_dec):
                    return {
                        "click_trans_id": click_trans_id,
                        "merchant_trans_id": merchant_trans_id,
                        "error": -2,
                        "error_note": "Incorrect parameter amount"
                    }

                create_res = on_create(
                    trans_id=str(click_trans_id),
                    order_id=str(merchant_trans_id),
                    amount=callback_amount,
                    trans_time=payload.get("sign_time")
                )
                if not isinstance(create_res, dict):
                    return {
                        "click_trans_id": click_trans_id,
                        "merchant_trans_id": merchant_trans_id,
                        "error": -8,
                        "error_note": "Failed to prepare transaction"
                    }
                merchant_prepare_id = create_res.get("merchant_prepare_id", click_trans_id)

                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "merchant_prepare_id": merchant_prepare_id,
                    "error": 0,
                    "error_note": "Success"
                }

            # ACTION 1: COMPLETE
            merchant_prepare_id = "" if payload.get("merchant_prepare_id") is None else str(payload.get("merchant_prepare_id")).strip()
            if not merchant_prepare_id:
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -1,
                    "error_note": "SIGN CHECK FAILED"
                }

            try:
                error_code = _parse_click_error_code(payload.get("error"))
            except ValueError:
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -8,
                    "error_note": "Error in request from click"
                }

            status_res = on_get_status(trans_id=str(click_trans_id)) if on_get_status else None

            if error_code < 0:
                if is_completed_state(status_res):
                    return {
                        "click_trans_id": click_trans_id,
                        "merchant_trans_id": merchant_trans_id,
                        "error": -4,
                        "error_note": "Already paid"
                    }
                if on_cancel is None:
                    return {
                        "click_trans_id": click_trans_id,
                        "merchant_trans_id": merchant_trans_id,
                        "error": -8,
                        "error_note": "Cancel handler is not configured"
                    }
                cancel_res = on_cancel(trans_id=str(click_trans_id), reason=error_code)
                if isinstance(cancel_res, dict) and (cancel_res.get("already_paid") or cancel_res.get("error") == -4):
                    return {
                        "click_trans_id": click_trans_id,
                        "merchant_trans_id": merchant_trans_id,
                        "error": -4,
                        "error_note": "Already paid"
                    }
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -9,
                    "error_note": "Transaction cancelled by Click"
                }

            if error_code > 0:
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -8,
                    "error_note": "Error in request from click"
                }

            if is_completed_state(status_res):
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -4,
                    "error_note": "Already paid"
                }
            if is_cancelled_state(status_res):
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -9,
                    "error_note": "Transaction cancelled"
                }

            verify_res = on_verify(str(merchant_trans_id), callback_amount, PaymentProviderType.CLICK)
            if not verify_res or not verify_res.is_valid:
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -5,
                    "error_note": "User/Order does not exist"
                }
            if not self._check_expected_amount(verify_res, amount_dec):
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -2,
                    "error_note": "Incorrect parameter amount"
                }

            success_res = on_success(trans_id=str(click_trans_id))
            if not isinstance(success_res, dict):
                return {
                    "click_trans_id": click_trans_id,
                    "merchant_trans_id": merchant_trans_id,
                    "error": -8,
                    "error_note": "Failed to complete transaction"
                }
            merchant_confirm_id = success_res.get("merchant_confirm_id", merchant_prepare_id)

            return {
                "click_trans_id": click_trans_id,
                "merchant_trans_id": merchant_trans_id,
                "merchant_confirm_id": merchant_confirm_id,
                "error": 0,
                "error_note": "Success"
            }
        except InvalidAmountError:
            return {
                "click_trans_id": click_trans_id,
                "merchant_trans_id": merchant_trans_id,
                "error": -2,
                "error_note": "Incorrect parameter amount"
            }
        except UzPaymentError as exc:
            return {
                "click_trans_id": click_trans_id,
                "merchant_trans_id": merchant_trans_id,
                "error": exc.code,
                "error_note": exc.message
            }
        except Exception:
            return {
                "click_trans_id": click_trans_id,
                "merchant_trans_id": merchant_trans_id,
                "error": -8,
                "error_note": "Internal error"
            }

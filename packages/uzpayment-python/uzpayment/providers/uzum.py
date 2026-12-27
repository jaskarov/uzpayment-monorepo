import urllib.parse
from typing import Dict, Any, Optional, Callable
from .base import (
    BasePaymentProvider,
    convert_amount_to_tiyn,
    is_cancelled_state,
    is_completed_state,
    normalize_headers,
    validate_no_reserved_params,
    validate_positive_int,
)
from ..config import UzumConfig
from ..exceptions import InvalidAmountError, UzPaymentError
from ..models import AccountVerificationResult, PaymentProviderType
from ..security.signature import SignatureValidator

_UZUM_RESERVED_KEYS = {"merchant_id", "order_id", "amount", "success_url"}


class UzumProvider(BasePaymentProvider):
    def __init__(self, config: UzumConfig):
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
        Generates Uzum Bank / Uzum Pay checkout link.

        Standardized with Node `createUzumInvoiceUrl`: accepts `amount` in `unit`
        (defaults to 'uzs') and sends `amount` in **tiyn** (1 UZS = 100 tiyn).
        """
        amount_tiyn = convert_amount_to_tiyn(amount, unit=unit)
        params = {
            "merchant_id": str(self.config.merchant_id),
            "order_id": str(order_id),
            "amount": str(amount_tiyn),
        }
        if return_url:
            params["success_url"] = return_url

        clean_extra = validate_no_reserved_params(additional_params, _UZUM_RESERVED_KEYS)
        params.update(clean_extra)

        query = urllib.parse.urlencode(params)
        return f"https://pay.uzumbank.uz/checkout?{query}"

    def _authenticate(
        self,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        raw_body: Optional[bytes] = None
    ) -> bool:
        if not self.config.secret_key:
            return False

        norm_headers = normalize_headers(headers)
        sig_header = (
            norm_headers.get("x-uzum-signature")
            or norm_headers.get("x-signature")
            or norm_headers.get("signature")
        )
        if sig_header is not None:
            return SignatureValidator.verify_uzum_signature(
                payload, sig_header, self.config.secret_key, raw_body=raw_body
            )

        auth_header = norm_headers.get("authorization")
        if auth_header is not None:
            return SignatureValidator.verify_basic_auth(
                auth_header, self.config.merchant_id, self.config.secret_key
            )

        return False

    def handle_webhook(
        self,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        on_verify: Callable,
        on_create: Callable,
        on_success: Callable,
        on_cancel: Optional[Callable] = None,
        on_get_status: Optional[Callable] = None,
        raw_body: Optional[bytes] = None
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            return {"status": "INVALID_REQUEST", "code": -8}

        if not self._authenticate(payload, headers, raw_body=raw_body):
            return {"status": "UNAUTHORIZED", "code": 401}

        event = payload.get("event")
        order_id = payload.get("order_id")
        trans_id = payload.get("transaction_id") or order_id

        if event not in ("PAYMENT_SUCCESS", "PAYMENT_FAILED"):
            return {"status": "UNKNOWN_EVENT", "code": -1}

        if order_id is None or not str(order_id).strip():
            return {"status": "ORDER_NOT_FOUND", "code": -5}
        if trans_id is None or not str(trans_id).strip():
            return {"status": "INVALID_REQUEST", "code": -8}

        order_id_str = str(order_id)
        trans_id_str = str(trans_id)

        try:
            amount = validate_positive_int(payload.get("amount"), "amount")
        except InvalidAmountError:
            return {"status": "INVALID_AMOUNT", "code": -2}

        try:
            status_res = on_get_status(trans_id=trans_id_str) if on_get_status else None

            if event == "PAYMENT_SUCCESS":
                verify_res: AccountVerificationResult = on_verify(
                    order_id_str, amount, PaymentProviderType.UZUM
                )
                if not verify_res or not verify_res.is_valid:
                    return {"status": "ORDER_NOT_FOUND", "code": -5}
                if verify_res.expected_amount is not None and verify_res.expected_amount != amount:
                    return {"status": "INVALID_AMOUNT", "code": -2}

                if is_completed_state(status_res):
                    return {"status": "OK", "code": 0, "idempotent": True}
                if is_cancelled_state(status_res):
                    return {"status": "INVALID_STATE", "code": -8}

                on_success(trans_id=trans_id_str)
                return {"status": "OK", "code": 0}

            # PAYMENT_FAILED
            if is_completed_state(status_res):
                return {"status": "INVALID_STATE", "code": -4}
            if on_cancel is None:
                return {"status": "ERROR", "code": -8}
            on_cancel(trans_id=trans_id_str, reason=payload.get("error_code", 1))
            return {"status": "OK", "code": 0}
        except UzPaymentError as exc:
            return {"status": "ERROR", "code": exc.code}
        except Exception:
            return {"status": "ERROR", "code": -8}

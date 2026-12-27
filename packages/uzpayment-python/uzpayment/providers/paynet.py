import urllib.parse
from typing import Dict, Any, Optional, Callable
from .base import (
    BasePaymentProvider,
    convert_amount_to_uzs_decimal,
    is_cancelled_state,
    is_completed_state,
    normalize_headers,
    validate_no_reserved_params,
    validate_positive_int,
)
from ..config import PaynetConfig
from ..exceptions import InvalidAmountError, UzPaymentError
from ..models import PaymentProviderType
from ..security.signature import SignatureValidator

_PAYNET_RESERVED_KEYS = {"service_id", "order_id", "amount", "return_url"}


class PaynetProvider(BasePaymentProvider):
    def __init__(self, config: PaynetConfig):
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
        Generates Paynet checkout URL.
        Paynet receives amount in UZS (sums); `unit` defaults to 'uzs'.
        """
        amount_uzs = convert_amount_to_uzs_decimal(amount, unit=unit)
        amount_str = str(int(amount_uzs)) if amount_uzs == amount_uzs.to_integral_value() else f"{amount_uzs:.2f}"
        params = {
            "service_id": str(self.config.service_id),
            "order_id": str(order_id),
            "amount": amount_str,
        }
        if return_url:
            params["return_url"] = return_url

        clean_extra = validate_no_reserved_params(additional_params, _PAYNET_RESERVED_KEYS)
        params.update(clean_extra)

        query = urllib.parse.urlencode(params)
        return f"https://paynet.uz/pay?{query}"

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
        norm_headers = normalize_headers(headers)
        auth = norm_headers.get("authorization", "")
        if not SignatureValidator.verify_basic_auth(auth, self.config.username, self.config.password):
            return {"status": "UNAUTHORIZED", "code": 401}

        if not isinstance(payload, dict):
            return {"status": "INVALID_REQUEST", "code": -8}

        method = payload.get("method")
        params = payload.get("params")
        if not isinstance(params, dict):
            return {"status": "INVALID_REQUEST", "code": -8}

        try:
            if method == "CheckTransaction":
                order_id = params.get("order_id")
                if order_id is None or not str(order_id).strip():
                    return {"status": "ERROR", "code": 100}
                try:
                    amount = validate_positive_int(params.get("amount"), "amount")
                except InvalidAmountError:
                    return {"status": "INVALID_AMOUNT", "code": -2}

                res = on_verify(str(order_id), amount, PaymentProviderType.PAYNET)
                if not res or not res.is_valid:
                    return {"status": "ERROR", "code": 100}
                if res.expected_amount is not None and res.expected_amount != amount:
                    return {"status": "INVALID_AMOUNT", "code": -2}
                return {"status": "OK", "code": 0}

            elif method == "PerformTransaction":
                trans_id = params.get("transaction_id")
                if trans_id is None or not str(trans_id).strip():
                    return {"status": "INVALID_REQUEST", "code": -8}
                trans_id_str = str(trans_id)

                if on_get_status:
                    status_res = on_get_status(trans_id=trans_id_str)
                    if is_completed_state(status_res):
                        return {"status": "OK", "code": 0, "idempotent": True}
                    if is_cancelled_state(status_res):
                        return {"status": "INVALID_STATE", "code": -8}

                if "order_id" in params and "amount" in params:
                    try:
                        amount = validate_positive_int(params.get("amount"), "amount")
                    except InvalidAmountError:
                        return {"status": "INVALID_AMOUNT", "code": -2}
                    res = on_verify(str(params.get("order_id")), amount, PaymentProviderType.PAYNET)
                    if not res or not res.is_valid:
                        return {"status": "ERROR", "code": 100}
                    if res.expected_amount is not None and res.expected_amount != amount:
                        return {"status": "INVALID_AMOUNT", "code": -2}

                on_success(trans_id=trans_id_str)
                return {"status": "OK", "code": 0}
        except UzPaymentError as exc:
            return {"status": "ERROR", "code": exc.code}
        except Exception:
            return {"status": "ERROR", "code": -8}

        return {"status": "NOT_FOUND", "code": 404}

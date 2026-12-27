import base64
import time
from typing import Dict, Any, Optional, Callable
from .base import (
    BasePaymentProvider,
    convert_amount_to_tiyn,
    normalize_headers,
    validate_no_reserved_params,
    validate_positive_int,
)
from ..config import PaymeConfig
from ..exceptions import (
    InvalidAmountError,
    TransactionCancelledError,
    TransactionNotFoundError,
    UzPaymentError,
)
from ..models import AccountVerificationResult, PaymentProviderType
from ..security.signature import SignatureValidator

_PAYME_RESERVED_KEYS = {"m", "a", "c", "ac.order_id"}


def _reject_payme_delimiters(value: Any, name: str, allow_equals: bool = False) -> str:
    text = str(value)
    if not text or "\r" in text or "\n" in text or ";" in text:
        raise ValueError(f"{name} contains forbidden delimiter or control characters")
    if not allow_equals and "=" in text:
        raise ValueError(f"{name} contains forbidden '=' character")
    return text


def _rpc_error(req_id: Any, code: int, uz: str, ru: str, en: str, data: Optional[Any] = None) -> Dict[str, Any]:
    error: Dict[str, Any] = {
        "code": code,
        "message": {"uz": uz, "ru": ru, "en": en},
    }
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


class PaymeProvider(BasePaymentProvider):
    def __init__(self, config: PaymeConfig):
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
        Generates Payme Checkout URL.

        Args:
            amount: Strictly positive integer amount in `unit` (defaults to 'uzs').
            order_id: Order identifier (must not contain ';', '=', CR, LF).
            return_url: Optional redirect URL (must not contain ';', CR, LF).
            additional_params: Optional non-reserved params (keys/values must not contain ';', '=', CR, LF).
            unit: Explicit unit: 'uzs' (multiplied by 100 to tiyn) or 'tiyn' (sent as-is).
        """
        amount_tiyn = convert_amount_to_tiyn(amount, unit=unit)
        merchant_id = _reject_payme_delimiters(self.config.merchant_id, "merchant_id")
        clean_order_id = _reject_payme_delimiters(order_id, "order_id")

        raw_params = f"m={merchant_id};ac.order_id={clean_order_id};a={amount_tiyn}"
        if return_url:
            clean_return = _reject_payme_delimiters(return_url, "return_url", allow_equals=True)
            raw_params += f";c={clean_return}"

        clean_extra = validate_no_reserved_params(additional_params, _PAYME_RESERVED_KEYS)
        for k, v in clean_extra.items():
            clean_k = _reject_payme_delimiters(k, "additional_params key")
            clean_v = _reject_payme_delimiters(v, f"additional_params[{clean_k}]")
            raw_params += f";{clean_k}={clean_v}"

        encoded = base64.b64encode(raw_params.encode("utf-8")).decode("utf-8")
        base_url = "https://test.paycom.uz" if self.config.test_mode else "https://checkout.paycom.uz"
        return f"{base_url}/{encoded}"

    def _is_time_fresh(self, trans_time: Any) -> bool:
        if isinstance(trans_time, bool) or not isinstance(trans_time, int) or trans_time <= 0:
            return False
        timeout_ms = self.config.transaction_timeout_ms
        if timeout_ms is None:
            return True
        now_ms = int(time.time() * 1000)
        return abs(now_ms - trans_time) <= timeout_ms

    def handle_webhook(
        self,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        on_verify: Callable,
        on_create: Callable,
        on_success: Callable,
        on_cancel: Optional[Callable] = None,
        on_get_status: Optional[Callable] = None,
        on_get_statement: Optional[Callable] = None
    ) -> Dict[str, Any]:
        """
        JSON-RPC 2.0 Payme Webhook Handler.
        """
        if not isinstance(payload, dict):
            return _rpc_error(None, -32600, "Noto'g'ri so'rov", "Неверный запрос", "Invalid request")

        req_id = payload.get("id")
        norm_headers = normalize_headers(headers)
        auth_header = norm_headers.get("authorization", "")
        if not SignatureValidator.verify_payme_auth(auth_header, self.config.secret_key, self.config.merchant_id):
            return _rpc_error(req_id, -32504, "Avtorizatsiyadan o'tilmadi", "Недостаточно привилегий", "Unauthorized")

        method = payload.get("method")
        params = payload.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _rpc_error(req_id, -32602, "Noto'g'ri parametrlar", "Неверные параметры", "Invalid params")

        try:
            if method == "CheckPerformTransaction":
                return self._handle_check_perform(req_id, params, on_verify)
            elif method == "CreateTransaction":
                return self._handle_create_transaction(req_id, params, on_verify, on_create)
            elif method == "PerformTransaction":
                return self._handle_perform_transaction(req_id, params, on_success)
            elif method == "CancelTransaction":
                return self._handle_cancel_transaction(req_id, params, on_cancel)
            elif method == "CheckTransaction":
                return self._handle_check_transaction(req_id, params, on_get_status)
            elif method == "GetStatement":
                return self._handle_get_statement(req_id, params, on_get_statement)
            else:
                return _rpc_error(req_id, -32601, "Metod topilmadi", "Метод не найден", "Method not found")
        except UzPaymentError as e:
            return _rpc_error(req_id, e.code, e.message, e.message, e.message, data=e.data)
        except Exception:
            return _rpc_error(req_id, -32400, "Ichki tizim xatoligi", "Системная ошибка", "System error")

    def _handle_check_perform(self, req_id: Any, params: Dict[str, Any], on_verify: Callable) -> Dict[str, Any]:
        account = params.get("account")
        if not isinstance(account, dict):
            return _rpc_error(req_id, -31050, "Buyurtma topilmadi", "Заказ не найден", "Order not found", data="order_id")
        order_id = str(account.get("order_id") or account.get("id") or "")
        amount = validate_positive_int(params.get("amount"), "amount")

        verify_res: AccountVerificationResult = on_verify(order_id, amount, PaymentProviderType.PAYME)
        if not verify_res or not verify_res.is_valid:
            return _rpc_error(req_id, -31050, "Buyurtma topilmadi", "Заказ не найден", "Order not found", data="order_id")

        if verify_res.expected_amount is not None and verify_res.expected_amount != amount:
            raise InvalidAmountError("Invalid amount")

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "allow": True,
                "detail": verify_res.additional_data or {}
            }
        }

    def _handle_create_transaction(self, req_id: Any, params: Dict[str, Any], on_verify: Callable, on_create: Callable) -> Dict[str, Any]:
        trans_id = params.get("id")
        if trans_id is None or not str(trans_id).strip():
            return _rpc_error(req_id, -32602, "Tranzaksiya ID topilmadi", "Не указан ID транзакции", "Missing transaction id")

        trans_time = params.get("time")
        if isinstance(trans_time, bool) or not isinstance(trans_time, int) or trans_time <= 0:
            return _rpc_error(req_id, -32602, "Noto'g'ri vaqt", "Неверное время", "Invalid time")
        if not self._is_time_fresh(trans_time):
            raise TransactionCancelledError("Transaction expired")

        amount = validate_positive_int(params.get("amount"), "amount")
        account = params.get("account")
        if not isinstance(account, dict):
            return _rpc_error(req_id, -31050, "Buyurtma topilmadi", "Заказ не найден", "Order not found", data="order_id")
        order_id = str(account.get("order_id") or account.get("id") or "")

        verify_res: AccountVerificationResult = on_verify(order_id, amount, PaymentProviderType.PAYME)
        if not verify_res or not verify_res.is_valid:
            return _rpc_error(req_id, -31050, "Buyurtma topilmadi", "Заказ не найден", "Order not found", data="order_id")

        if verify_res.expected_amount is not None and verify_res.expected_amount != amount:
            raise InvalidAmountError("Invalid amount")

        res = on_create(trans_id=str(trans_id), order_id=order_id, amount=amount, trans_time=trans_time)
        if not isinstance(res, dict):
            raise UzPaymentError("Invalid create callback result", code=-32400)
        create_time = res.get("create_time", int(time.time() * 1000))
        state = res.get("state", 1)

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "create_time": create_time,
                "transaction": str(res.get("transaction_id", trans_id)),
                "state": state
            }
        }

    def _handle_perform_transaction(self, req_id: Any, params: Dict[str, Any], on_success: Callable) -> Dict[str, Any]:
        trans_id = params.get("id")
        if trans_id is None or not str(trans_id).strip():
            return _rpc_error(req_id, -32602, "Tranzaksiya ID topilmadi", "Не указан ID транзакции", "Missing transaction id")

        res = on_success(trans_id=str(trans_id))
        if not res or not isinstance(res, dict):
            raise TransactionNotFoundError("Transaction not found")
        perform_time = res.get("perform_time", int(time.time() * 1000))
        state = res.get("state", 2)

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "transaction": str(res.get("transaction_id", trans_id)),
                "perform_time": perform_time,
                "state": state
            }
        }

    def _handle_cancel_transaction(self, req_id: Any, params: Dict[str, Any], on_cancel: Optional[Callable]) -> Dict[str, Any]:
        if on_cancel is None:
            raise UzPaymentError("Cancel handler is not configured", code=-32400)
        trans_id = params.get("id")
        if trans_id is None or not str(trans_id).strip():
            return _rpc_error(req_id, -32602, "Tranzaksiya ID topilmadi", "Не указан ID транзакции", "Missing transaction id")

        reason = params.get("reason", 1)
        res = on_cancel(trans_id=str(trans_id), reason=reason)
        if not res or not isinstance(res, dict):
            raise TransactionNotFoundError("Transaction not found")
        cancel_time = res.get("cancel_time", int(time.time() * 1000))
        state = res.get("state", -1)

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "transaction": str(res.get("transaction_id", trans_id)),
                "cancel_time": cancel_time,
                "state": state
            }
        }

    def _handle_check_transaction(self, req_id: Any, params: Dict[str, Any], on_get_status: Optional[Callable]) -> Dict[str, Any]:
        trans_id = params.get("id")
        if trans_id is None or not str(trans_id).strip():
            return _rpc_error(req_id, -32602, "Tranzaksiya ID topilmadi", "Не указан ID транзакции", "Missing transaction id")
        if on_get_status is None:
            raise TransactionNotFoundError("Transaction not found")

        res = on_get_status(trans_id=str(trans_id))
        if not res or not isinstance(res, dict):
            raise TransactionNotFoundError("Transaction not found")

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "create_time": res.get("create_time", 0),
                "perform_time": res.get("perform_time", 0),
                "cancel_time": res.get("cancel_time", 0),
                "transaction": str(res.get("transaction_id", trans_id)),
                "state": res.get("state", 1),
                "reason": res.get("reason")
            }
        }

    def _handle_get_statement(self, req_id: Any, params: Dict[str, Any], on_get_statement: Optional[Callable]) -> Dict[str, Any]:
        from_time = params.get("from")
        to_time = params.get("to")
        if from_time is not None and (isinstance(from_time, bool) or not isinstance(from_time, int)):
            return _rpc_error(req_id, -32602, "Noto'g'ri 'from' qiymat", "Неверный параметр 'from'", "Invalid 'from' param")
        if to_time is not None and (isinstance(to_time, bool) or not isinstance(to_time, int)):
            return _rpc_error(req_id, -32602, "Noto'g'ri 'to' qiymat", "Неверный параметр 'to'", "Invalid 'to' param")
        if from_time is not None and to_time is not None and from_time > to_time:
            return _rpc_error(req_id, -32602, "Noto'g'ri vaqt oralig'i", "Неверный диапазон времени", "Invalid time range")

        if on_get_statement is None:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"transactions": []}}

        transactions = on_get_statement(from_time=from_time, to_time=to_time)
        return {"jsonrpc": "2.0", "id": req_id, "result": {"transactions": list(transactions or [])}}

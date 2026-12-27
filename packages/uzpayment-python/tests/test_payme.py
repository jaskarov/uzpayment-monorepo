import base64
import time
import pytest
from uzpayment import (
    UzPayment,
    PaymeConfig,
    PaymentProviderType,
    AccountVerificationResult,
    InvalidAmountError,
    TransactionAlreadyCompletedError,
)


def _auth_header(user: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{secret}".encode("utf-8")).decode("utf-8")


def test_payme_payment_url_generation_and_units():
    config = PaymeConfig(merchant_id="TEST_MERCHANT", secret_key="TEST_SECRET", test_mode=True)
    gateway = UzPayment(payme=config)

    url = gateway.get_payment_url(
        PaymentProviderType.PAYME,
        amount=50000,
        order_id="ORD-101",
        return_url="https://mysite.uz/success?ok=1",
    )
    assert url.startswith("https://test.paycom.uz/")
    decoded = base64.b64decode(url.split("https://test.paycom.uz/")[1]).decode("utf-8")
    assert decoded == "m=TEST_MERCHANT;ac.order_id=ORD-101;a=5000000;c=https://mysite.uz/success?ok=1"

    # Regression test: >= 100000 so'm must still be converted to tiyn (100x).
    for uzs_amount in (100000, 450000, 1500000):
        high_url = gateway.get_payment_url(PaymentProviderType.PAYME, amount=uzs_amount, order_id="ORD-BIG")
        high_decoded = base64.b64decode(high_url.split("https://test.paycom.uz/")[1]).decode("utf-8")
        assert f"a={uzs_amount * 100}" in high_decoded

    tiyn_url = gateway.get_payment_url(PaymentProviderType.PAYME, amount=450000, order_id="ORD-TIYN", unit="tiyn")
    tiyn_decoded = base64.b64decode(tiyn_url.split("https://test.paycom.uz/")[1]).decode("utf-8")
    assert "a=450000" in tiyn_decoded


@pytest.mark.parametrize("bad_amount", [0, -1, -50000, True, False, 50.5, "50000", None])
def test_payme_rejects_invalid_amounts(bad_amount):
    gateway = UzPayment(payme=PaymeConfig(merchant_id="M", secret_key="S"))
    with pytest.raises(InvalidAmountError):
        gateway.get_payment_url(PaymentProviderType.PAYME, amount=bad_amount, order_id="ORD-1")


def test_payme_url_injection_guards():
    gateway = UzPayment(payme=PaymeConfig(merchant_id="M", secret_key="S"))
    with pytest.raises(ValueError):
        gateway.get_payment_url(PaymentProviderType.PAYME, amount=1000, order_id="ORD-1;a=1")
    with pytest.raises(ValueError):
        gateway.get_payment_url(PaymentProviderType.PAYME, amount=1000, order_id="ORD=1")
    with pytest.raises(ValueError):
        gateway.get_payment_url(
            PaymentProviderType.PAYME, amount=1000, order_id="ORD-1", return_url="https://x.uz;a=1"
        )
    with pytest.raises(ValueError):
        gateway.get_payment_url(
            PaymentProviderType.PAYME, amount=1000, order_id="ORD-1", additional_params={"a": "1"}
        )
    with pytest.raises(ValueError):
        gateway.get_payment_url(
            PaymentProviderType.PAYME, amount=1000, order_id="ORD-1", additional_params={"lang": "uz;a=1"}
        )


def test_payme_check_perform_transaction_and_falsy_zero():
    config = PaymeConfig(merchant_id="TEST_M", secret_key="SECRET_123")
    gateway = UzPayment(payme=config)
    headers = {"Authorization": _auth_header("Paycom", "SECRET_123")}

    payload = {
        "method": "CheckPerformTransaction",
        "params": {"amount": 5000000, "account": {"order_id": "ORD-1"}},
        "id": 100,
    }

    res = gateway.payme.handle_webhook(
        payload=payload,
        headers=headers,
        on_verify=lambda order_id, amount, provider: AccountVerificationResult(is_valid=True, order_id=order_id),
        on_create=lambda **kw: {},
        on_success=lambda **kw: {},
        on_cancel=lambda **kw: {},
    )
    assert "error" not in res
    assert res["result"]["allow"] is True

    # expected_amount=0 must NOT be treated as falsy/skip-check.
    res_zero = gateway.payme.handle_webhook(
        payload=payload,
        headers=headers,
        on_verify=lambda order_id, amount, provider: AccountVerificationResult(
            is_valid=True, order_id=order_id, expected_amount=0
        ),
        on_create=lambda **kw: {},
        on_success=lambda **kw: {},
        on_cancel=lambda **kw: {},
    )
    assert res_zero["error"]["code"] == -31001


def test_payme_create_perform_check_cancel_statement_and_errors():
    config = PaymeConfig(merchant_id="TEST_M", secret_key="SECRET_123")
    gateway = UzPayment(payme=config)
    headers = {"authorization": _auth_header("Paycom", "SECRET_123")}
    now_ms = int(time.time() * 1000)

    # CreateTransaction amount mismatch -> -31001
    res_mismatch = gateway.payme.handle_webhook(
        payload={
            "method": "CreateTransaction",
            "params": {"id": "T1", "time": now_ms, "amount": 500000, "account": {"order_id": "ORD-1"}},
            "id": 1,
        },
        headers=headers,
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o, expected_amount=900000),
        on_create=lambda **kw: {"transaction_id": "T1", "state": 1},
        on_success=lambda **kw: {},
    )
    assert res_mismatch["error"]["code"] == -31001

    # CreateTransaction expired time (> 12h) -> -31008
    stale_ms = now_ms - (13 * 60 * 60 * 1000)
    res_stale = gateway.payme.handle_webhook(
        payload={
            "method": "CreateTransaction",
            "params": {"id": "T1", "time": stale_ms, "amount": 900000, "account": {"order_id": "ORD-1"}},
            "id": 2,
        },
        headers=headers,
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o, expected_amount=900000),
        on_create=lambda **kw: {"transaction_id": "T1", "state": 1},
        on_success=lambda **kw: {},
    )
    assert res_stale["error"]["code"] == -31008

    # PerformTransaction preserves callback state instead of hardcoding 2.
    res_perform = gateway.payme.handle_webhook(
        payload={"method": "PerformTransaction", "params": {"id": "T1"}, "id": 3},
        headers=headers,
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        on_create=lambda **kw: {},
        on_success=lambda **kw: {"transaction_id": "T1", "perform_time": 12345, "state": 3},
    )
    assert res_perform["result"]["state"] == 3
    assert res_perform["result"]["perform_time"] == 12345

    # CheckTransaction returns -31003 when on_get_status is None.
    res_check_missing = gateway.payme.handle_webhook(
        payload={"method": "CheckTransaction", "params": {"id": "T1"}, "id": 4},
        headers=headers,
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        on_create=lambda **kw: {},
        on_success=lambda **kw: {},
        on_get_status=None,
    )
    assert res_check_missing["error"]["code"] == -31003

    # CancelTransaction fails when on_cancel is None.
    res_cancel_missing = gateway.payme.handle_webhook(
        payload={"method": "CancelTransaction", "params": {"id": "T1", "reason": 1}, "id": 5},
        headers=headers,
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        on_create=lambda **kw: {},
        on_success=lambda **kw: {},
        on_cancel=None,
    )
    assert res_cancel_missing["error"]["code"] == -32400

    # GetStatement invokes on_get_statement callback.
    txs = [{"id": "T1", "amount": 900000, "state": 2}]
    res_stmt = gateway.payme.handle_webhook(
        payload={"method": "GetStatement", "params": {"from": 100, "to": 200}, "id": 6},
        headers=headers,
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        on_create=lambda **kw: {},
        on_success=lambda **kw: {},
        on_get_statement=lambda from_time, to_time: txs if (from_time, to_time) == (100, 200) else [],
    )
    assert res_stmt["result"]["transactions"] == txs

    # UzPaymentError maps to official code.
    def raise_completed(**kw):
        raise TransactionAlreadyCompletedError("Already done")

    res_uz_err = gateway.payme.handle_webhook(
        payload={"method": "PerformTransaction", "params": {"id": "T1"}, "id": 7},
        headers=headers,
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        on_create=lambda **kw: {},
        on_success=raise_completed,
    )
    assert res_uz_err["error"]["code"] == -31007

    # Unexpected exception does NOT leak raw message.
    def raise_secret(**kw):
        raise RuntimeError("SUPER_SECRET_DB_PASSWORD")

    res_sys_err = gateway.payme.handle_webhook(
        payload={"method": "PerformTransaction", "params": {"id": "T1"}, "id": 8},
        headers=headers,
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        on_create=lambda **kw: {},
        on_success=raise_secret,
    )
    assert res_sys_err["error"]["code"] == -32400
    assert "SUPER_SECRET_DB_PASSWORD" not in str(res_sys_err)

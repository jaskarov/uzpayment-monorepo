import pytest
from urllib.parse import parse_qs, urlparse
from uzpayment import UzPayment, ClickConfig, PaymentProviderType, AccountVerificationResult
from uzpayment.security.signature import SignatureValidator


def _sign(secret, click_trans_id, service_id, order_id, amount, action, sign_time, prepare_id=""):
    return SignatureValidator.generate_click_sign(
        click_trans_id=click_trans_id,
        service_id=service_id,
        secret_key=secret,
        merchant_trans_id=order_id,
        amount=amount,
        action=action,
        sign_time=sign_time,
        merchant_prepare_id=prepare_id,
    )


def test_click_payment_url_generation_and_guards():
    config = ClickConfig(service_id="12345", merchant_id="67890", secret_key="SECRET_KEY")
    gateway = UzPayment(click=config)

    url = gateway.get_payment_url(
        PaymentProviderType.CLICK, amount=50000, order_id="ORD-55&x=1", return_url="https://site.uz/cb?ok=1"
    )
    assert url.startswith("https://my.click.uz/services/pay?")
    qs = parse_qs(urlparse(url).query)
    assert qs["service_id"] == ["12345"]
    assert qs["merchant_id"] == ["67890"]
    assert qs["amount"] == ["50000"]
    assert qs["transaction_param"] == ["ORD-55&x=1"]
    assert qs["return_url"] == ["https://site.uz/cb?ok=1"]

    with pytest.raises(ValueError):
        gateway.get_payment_url(
            PaymentProviderType.CLICK, amount=50000, order_id="ORD-55", additional_params={"amount": "1"}
        )


def test_click_prepare_complete_and_security():
    secret = "CLICK_SECRET"
    gateway = UzPayment(click=ClickConfig(service_id="100", merchant_id="200", secret_key=secret))
    ts = "2026-09-05 12:00:00"

    # 1. Prepare success
    prep_payload = {
        "click_trans_id": "111",
        "service_id": "100",
        "merchant_trans_id": "ORD-1",
        "amount": "50000",
        "action": "0",
        "sign_time": ts,
        "sign_string": _sign(secret, "111", "100", "ORD-1", "50000", "0", ts),
    }
    res_prep = gateway.click.handle_webhook(
        payload=prep_payload,
        headers={},
        on_verify=lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o, expected_amount=50000),
        on_create=lambda **kw: {"merchant_prepare_id": "PREP-1"},
        on_success=lambda **kw: {"merchant_confirm_id": "CONF-1"},
    )
    assert res_prep["error"] == 0
    assert res_prep["merchant_prepare_id"] == "PREP-1"

    # 2. Wrong service_id rejected on Prepare
    bad_svc = dict(prep_payload, service_id="999", sign_string=_sign(secret, "111", "999", "ORD-1", "50000", "0", ts))
    res_bad_svc = gateway.click.handle_webhook(
        bad_svc, {}, lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o), lambda **kw: {}, lambda **kw: {}
    )
    assert res_bad_svc["error"] == -1

    # 3. Fractional Decimal amount mismatch rejected (-2), not truncated to int!
    frac_payload = {
        "click_trans_id": "112",
        "service_id": "100",
        "merchant_trans_id": "ORD-1",
        "amount": "50000.50",
        "action": "0",
        "sign_time": ts,
        "sign_string": _sign(secret, "112", "100", "ORD-1", "50000.50", "0", ts),
    }
    res_frac = gateway.click.handle_webhook(
        frac_payload,
        {},
        lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o, expected_amount=50000),
        lambda **kw: {"merchant_prepare_id": "PREP-2"},
        lambda **kw: {},
    )
    assert res_frac["error"] == -2

    # 4. Invalid amounts (0, -10, NaN, Infinity, non-numeric) rejected (-2).
    for bad_amt in ("0", "-10", "NaN", "Infinity", "abc"):
        p = {
            "click_trans_id": "113",
            "service_id": "100",
            "merchant_trans_id": "ORD-1",
            "amount": bad_amt,
            "action": "0",
            "sign_time": ts,
            "sign_string": _sign(secret, "113", "100", "ORD-1", bad_amt, "0", ts),
        }
        r = gateway.click.handle_webhook(
            p, {}, lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o), lambda **kw: {}, lambda **kw: {}
        )
        assert r["error"] == -2

    # 5. Complete success (action=1 with merchant_prepare_id).
    comp_payload = {
        "click_trans_id": "111",
        "service_id": "100",
        "merchant_trans_id": "ORD-1",
        "merchant_prepare_id": "PREP-1",
        "amount": "50000",
        "action": "1",
        "error": "0",
        "sign_time": ts,
        "sign_string": _sign(secret, "111", "100", "ORD-1", "50000", "1", ts, "PREP-1"),
    }
    res_comp = gateway.click.handle_webhook(
        comp_payload,
        {},
        lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o, expected_amount=50000),
        lambda **kw: {},
        lambda **kw: {"merchant_confirm_id": "CONF-1"},
    )
    assert res_comp["error"] == 0
    assert res_comp["merchant_confirm_id"] == "CONF-1"

    # 6. Complete missing merchant_prepare_id -> -1.
    comp_no_prep = dict(comp_payload)
    comp_no_prep.pop("merchant_prepare_id")
    res_no_prep = gateway.click.handle_webhook(
        comp_no_prep, {}, lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o), lambda **kw: {}, lambda **kw: {}
    )
    assert res_no_prep["error"] == -1

    # 7. Complete with invalid error field -> -8.
    res_bad_err = gateway.click.handle_webhook(
        dict(comp_payload, error="not_an_int"),
        {},
        lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        lambda **kw: {},
        lambda **kw: {},
    )
    assert res_bad_err["error"] == -8

    # 8. Negative error does NOT clobber completed order (-4).
    cancelled = []
    res_cancel_paid = gateway.click.handle_webhook(
        dict(comp_payload, error="-5017"),
        {},
        lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        lambda **kw: {},
        lambda **kw: {},
        on_cancel=lambda **kw: cancelled.append(kw),
        on_get_status=lambda **kw: {"state": 2},
    )
    assert res_cancel_paid["error"] == -4
    assert cancelled == []

    # 9. Negative error cancels pending order (-9) and fails if on_cancel missing (-8).
    res_cancel_ok = gateway.click.handle_webhook(
        dict(comp_payload, error="-5017"),
        {},
        lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        lambda **kw: {},
        lambda **kw: {},
        on_cancel=lambda **kw: cancelled.append(kw),
        on_get_status=lambda **kw: {"state": 1},
    )
    assert res_cancel_ok["error"] == -9
    assert len(cancelled) == 1

    res_cancel_missing = gateway.click.handle_webhook(
        dict(comp_payload, error="-5017"),
        {},
        lambda o, a, p: AccountVerificationResult(is_valid=True, order_id=o),
        lambda **kw: {},
        lambda **kw: {},
        on_cancel=None,
    )
    assert res_cancel_missing["error"] == -8

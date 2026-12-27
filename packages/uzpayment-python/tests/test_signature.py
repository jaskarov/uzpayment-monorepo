import base64
import pytest
from uzpayment.security.signature import SignatureValidator


def _basic(raw: str) -> str:
    return "Basic " + base64.b64encode(raw.encode("utf-8")).decode("utf-8")


def test_payme_auth_validation_strict():
    secret = "my_secure:secret:123"
    assert SignatureValidator.verify_payme_auth(_basic(f"Paycom:{secret}"), secret) is True
    assert SignatureValidator.verify_payme_auth(_basic(f"M-99:{secret}"), secret, merchant_id="M-99") is True
    assert SignatureValidator.verify_payme_auth(_basic(f"attacker:{secret}"), secret) is False
    assert SignatureValidator.verify_payme_auth(_basic("Paycom:wrong_secret"), secret) is False
    assert SignatureValidator.verify_payme_auth(_basic("Paycom:"), "") is False
    assert SignatureValidator.verify_payme_auth(_basic("Paycom"), secret) is False
    assert SignatureValidator.verify_payme_auth("Basic !!!notbase64!!!", secret) is False
    assert SignatureValidator.verify_payme_auth("Bearer 123", secret) is False
    assert SignatureValidator.verify_payme_auth("", secret) is False


def test_basic_auth_validation():
    assert SignatureValidator.verify_basic_auth(_basic("user:pa:ss"), "user", "pa:ss") is True
    assert SignatureValidator.verify_basic_auth(_basic("other:pa:ss"), "user", "pa:ss") is False
    assert SignatureValidator.verify_basic_auth(_basic("user:pass"), "", "pass") is False
    assert SignatureValidator.verify_basic_auth(_basic("user:pass"), "user", "") is False
    assert SignatureValidator.verify_basic_auth("Bearer abc", "user", "pass") is False


def test_click_sign_validation_prepare_and_complete():
    secret = "test_key"
    prepare_sign = SignatureValidator.generate_click_sign(
        click_trans_id="999",
        service_id="10",
        secret_key=secret,
        merchant_trans_id="INV-001",
        amount="1000",
        action="0",
        sign_time="2026-09-05"
    )
    prepare_params = {
        "click_trans_id": "999",
        "service_id": "10",
        "merchant_trans_id": "INV-001",
        "amount": "1000",
        "action": "0",
        "sign_time": "2026-09-05",
        "sign_string": prepare_sign,
    }
    assert SignatureValidator.verify_click_sign(prepare_params, secret, expected_service_id="10") is True
    assert SignatureValidator.verify_click_sign(prepare_params, secret, expected_service_id="99") is False
    assert SignatureValidator.verify_click_sign(prepare_params, "") is False

    # action=1 MUST require merchant_prepare_id.
    with pytest.raises(ValueError):
        SignatureValidator.generate_click_sign("999", "10", secret, "INV-001", "1000", "1", "2026-09-05")

    complete_sign = SignatureValidator.generate_click_sign(
        click_trans_id="999",
        service_id="10",
        secret_key=secret,
        merchant_trans_id="INV-001",
        amount="1000",
        action="1",
        sign_time="2026-09-05",
        merchant_prepare_id="PREP-77",
    )
    complete_params = {
        "click_trans_id": "999",
        "service_id": "10",
        "merchant_trans_id": "INV-001",
        "merchant_prepare_id": "PREP-77",
        "amount": "1000",
        "action": "1",
        "sign_time": "2026-09-05",
        "sign_string": complete_sign,
    }
    assert SignatureValidator.verify_click_sign(complete_params, secret, expected_service_id="10") is True

    # Missing merchant_prepare_id on Complete must fail even if sign matches Prepare formula.
    forged = dict(prepare_params, action="1", sign_string=SignatureValidator.generate_click_sign(
        "999", "10", secret, "INV-001", "1000", "0", "2026-09-05"
    ))
    assert SignatureValidator.verify_click_sign(forged, secret) is False


def test_uzum_hmac_signature_validation():
    payload = {"event": "PAYMENT_SUCCESS", "order_id": "ORD-1", "amount": 5000000}
    secret = "uzum_secret"
    sig = SignatureValidator.generate_uzum_signature(payload, secret)
    assert SignatureValidator.verify_uzum_signature(payload, sig, secret) is True
    assert SignatureValidator.verify_uzum_signature(payload, f"sha256={sig}", secret) is True
    assert SignatureValidator.verify_uzum_signature(payload, "deadbeef", secret) is False
    assert SignatureValidator.verify_uzum_signature(payload, sig, "") is False

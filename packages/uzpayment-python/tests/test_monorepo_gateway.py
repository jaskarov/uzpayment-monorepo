import base64
import pytest
from urllib.parse import parse_qs, urlparse
from uzpayment import UzPayment, ClickConfig, PaymeConfig, UzumConfig, PaynetConfig, PaymentProviderType


def test_uzpayment_initialization():
    payme_cfg = PaymeConfig(merchant_id="test_merchant", secret_key="test_secret")
    click_cfg = ClickConfig(service_id="test_service", merchant_id="test_merchant", secret_key="test_secret")

    manager = UzPayment(payme=payme_cfg, click=click_cfg)
    assert manager.payme is not None
    assert manager.click is not None


def test_uzpayment_generate_click_url():
    click_cfg = ClickConfig(service_id="12345", merchant_id="67890", secret_key="sec")
    manager = UzPayment(click=click_cfg)

    url = manager.get_payment_url(
        provider=PaymentProviderType.CLICK,
        amount=500000,
        order_id="ord_test_01"
    )
    assert "my.click.uz" in url
    qs = parse_qs(urlparse(url).query)
    assert qs["service_id"] == ["12345"]
    assert qs["amount"] == ["500000"]


def test_uzpayment_generate_payme_url_exact_tiyn():
    payme_cfg = PaymeConfig(merchant_id="merchant_99", secret_key="sec")
    manager = UzPayment(payme=payme_cfg)

    url = manager.get_payment_url(
        provider=PaymentProviderType.PAYME,
        amount=450000,
        order_id="ord_test_02"
    )
    assert url.startswith("https://checkout.paycom.uz/")
    decoded = base64.b64decode(url.removeprefix("https://checkout.paycom.uz/")).decode("utf-8")
    assert decoded == "m=merchant_99;ac.order_id=ord_test_02;a=45000000"

    tiyn_url = manager.get_payment_url(
        provider=PaymentProviderType.PAYME,
        amount=450000,
        order_id="ord_test_02",
        unit="tiyn"
    )
    tiyn_decoded = base64.b64decode(tiyn_url.removeprefix("https://checkout.paycom.uz/")).decode("utf-8")
    assert tiyn_decoded == "m=merchant_99;ac.order_id=ord_test_02;a=450000"


def test_uzpayment_uzum_and_paynet_units_and_validation():
    manager = UzPayment(
        uzum=UzumConfig(merchant_id="uz_m1", secret_key="uz_sec"),
        paynet=PaynetConfig(service_id="pn_s1", username="u1", password="p1"),
    )

    uzum_url = manager.get_payment_url(PaymentProviderType.UZUM, amount=450000, order_id="ORD-UZ")
    uzum_qs = parse_qs(urlparse(uzum_url).query)
    assert uzum_qs["amount"] == ["45000000"]

    uzum_tiyn_url = manager.get_payment_url(PaymentProviderType.UZUM, amount=450000, order_id="ORD-UZ", unit="tiyn")
    assert parse_qs(urlparse(uzum_tiyn_url).query)["amount"] == ["450000"]

    paynet_url = manager.get_payment_url(PaymentProviderType.PAYNET, amount=25000, order_id="ORD 1&x=2")
    paynet_qs = parse_qs(urlparse(paynet_url).query)
    assert paynet_qs["amount"] == ["25000"]
    assert paynet_qs["order_id"] == ["ORD 1&x=2"]

    with pytest.raises(ValueError):
        manager.get_payment_url(PaymentProviderType.UZUM, amount=1000, order_id="ORD-1", unit="usd")

import pytest
from decimal import Decimal, ROUND_HALF_UP
from uzpayment.ofd import OfdItem, OfdFiscalReceipt


def test_ofd_receipt_calculation():
    item1 = OfdItem(
        name="Stomatologik tozalash (Air-Flow)",
        spic="08623001001000000",
        package_code="796",
        price=45000000,  # 450,000 UZS in Tiyns
        amount=45000000,
        count=1,
        vat_percent=12,
    )

    item2 = OfdItem(
        name="Tish pastasi va cho'tka to'plami",
        spic="03314002001000000",
        package_code="796",
        price=5000000,  # 50,000 UZS in Tiyns
        amount=5000000,
        count=1,
        vat_percent=12,
    )

    receipt = OfdFiscalReceipt(
        order_id="ORD-99812",
        items=[item1, item2],
        received_card=50000000,
        client_phone="+998901234567",
    )

    assert receipt.calculate_total() == 50000000

    # Decimal ROUND_HALF_UP per item:
    # 45000000 * 12 / 112 = 4821428.571... -> 4821429
    #  5000000 * 12 / 112 =  535714.285... ->  535714
    # Sum = 5357143 (NOT float-truncated 5357142).
    expected_vat = int((Decimal(45000000) * 12 / 112).quantize(Decimal("1"), ROUND_HALF_UP)) + int(
        (Decimal(5000000) * 12 / 112).quantize(Decimal("1"), ROUND_HALF_UP)
    )
    assert receipt.calculate_total_vat() == expected_vat == 5357143

    payme_payload = receipt.to_payme_fiscal_detail()
    assert payme_payload["receipt_type"] == 0
    assert len(payme_payload["items"]) == 2
    assert payme_payload["items"][0]["code"] == "08623001001000000"
    assert payme_payload["items"][0]["vat"] == 4821429

    click_payload = receipt.to_click_ofd_payload()
    assert click_payload["order_id"] == "ORD-99812"
    assert click_payload["total_amount"] == 50000000
    assert click_payload["vat_amount"] == 5357143


def test_ofd_zero_vat_and_validation():
    zero_vat_item = OfdItem(
        name="Imtiyozli xizmat",
        spic="08623001001000000",
        package_code="796",
        price=100000,
        amount=100000,
        count=1,
        vat_percent=0,
    )
    receipt = OfdFiscalReceipt(order_id="ORD-0", items=[zero_vat_item])
    assert receipt.calculate_total_vat() == 0
    assert receipt.to_payme_fiscal_detail()["items"][0]["vat_percent"] == 0
    assert receipt.to_payme_fiscal_detail()["items"][0]["vat"] == 0

    with pytest.raises(ValueError):
        OfdItem("Bad SPIC", "12345", "796", 100, 100)
    with pytest.raises(ValueError):
        OfdItem("Non-digit SPIC", "0862300100100000A", "796", 100, 100)
    with pytest.raises(ValueError):
        OfdItem("Bad pkg", "08623001001000000", "pcs", 100, 100)
    with pytest.raises(ValueError):
        OfdItem("Bad count", "08623001001000000", "796", 100, 100, count=0)
    with pytest.raises(ValueError):
        OfdItem("Bool count", "08623001001000000", "796", 100, 100, count=True)
    with pytest.raises(ValueError):
        OfdItem("Neg price", "08623001001000000", "796", -100, -100)
    with pytest.raises(ValueError):
        OfdItem("Amount mismatch", "08623001001000000", "796", 100, 250, count=2)
    with pytest.raises(ValueError):
        OfdFiscalReceipt(order_id="ORD-BAD", items=[zero_vat_item], received_card=50000)

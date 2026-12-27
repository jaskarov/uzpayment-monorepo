"""
UzPayment OFD (Fiscal Receipt) Automation Module v2.0
Implements Uzbekistan Soliq (State Tax Committee) OFD Fiscalization standard
including MXIK (IKPU) Commodity Codes, VAT (QQS 12%), Package Codes, and Commission receipts.
"""

from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from typing import List, Optional, Dict, Any


def _calc_vat_tiyn(amount: int, vat_percent: int) -> int:
    if vat_percent <= 0 or amount <= 0:
        return 0
    vat = (Decimal(amount) * Decimal(vat_percent)) / (Decimal(100) + Decimal(vat_percent))
    return int(vat.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


@dataclass
class OfdItem:
    name: str                           # Tovar yoki xizmat nomi
    spic: str                           # MXIK (IKPU) 17 raqamli identifikatsiya kodi
    package_code: str                   # O'lchov birligi kodi (masalan, '796' - dona)
    price: int                          # Tiyinlarda (1 so'm = 100 tiyin)
    amount: int                         # Jami summa tiyinlarda (price * count)
    count: int = 1                      # Soni
    vat_percent: int = 12               # QQS stavkasi (12% yoki 0%)
    commission_tin: Optional[str] = None # Komitent STIR (marketpleyslar uchun)

    def __post_init__(self) -> None:
        if not isinstance(self.spic, str) or len(self.spic) != 17 or not self.spic.isascii() or not self.spic.isdigit():
            raise ValueError("spic (MXIK/IKPU) must be exactly 17 digits")
        if not isinstance(self.package_code, str) or not self.package_code.isascii() or not self.package_code.isdigit():
            raise ValueError("package_code must be a non-empty numeric string")
        if isinstance(self.count, bool) or not isinstance(self.count, int) or self.count <= 0:
            raise ValueError("count must be a positive integer")
        if isinstance(self.price, bool) or not isinstance(self.price, int) or self.price < 0:
            raise ValueError("price must be a non-negative integer (tiyn)")
        if isinstance(self.amount, bool) or not isinstance(self.amount, int) or self.amount < 0:
            raise ValueError("amount must be a non-negative integer (tiyn)")
        if self.amount != self.price * self.count:
            raise ValueError("amount must equal price * count")
        if isinstance(self.vat_percent, bool) or not isinstance(self.vat_percent, int) or not (0 <= self.vat_percent <= 100):
            raise ValueError("vat_percent must be an integer between 0 and 100")


@dataclass
class OfdFiscalReceipt:
    order_id: str
    items: List[OfdItem]
    received_cash: int = 0              # Naqd tiyinda
    received_card: int = 0              # Karta tiyinda
    client_phone: Optional[str] = None

    def __post_init__(self) -> None:
        if isinstance(self.received_cash, bool) or not isinstance(self.received_cash, int) or self.received_cash < 0:
            raise ValueError("received_cash must be a non-negative integer (tiyn)")
        if isinstance(self.received_card, bool) or not isinstance(self.received_card, int) or self.received_card < 0:
            raise ValueError("received_card must be a non-negative integer (tiyn)")
        if self.received_cash > 0 or self.received_card > 0:
            if self.received_cash + self.received_card != self.calculate_total():
                raise ValueError("received_cash + received_card must equal total receipt amount")

    def calculate_total(self) -> int:
        return sum(item.amount for item in self.items)

    def calculate_total_vat(self) -> int:
        """Calculates total VAT in Tiyns using Decimal ROUND_HALF_UP."""
        return sum(_calc_vat_tiyn(item.amount, item.vat_percent) for item in self.items)

    def to_payme_fiscal_detail(self) -> Dict[str, Any]:
        """
        Formats receipt into Payme JSON-RPC 'detail' structure for automated Soliq fiscalization.
        """
        receipt_items = []
        for item in self.items:
            vat_val = _calc_vat_tiyn(item.amount, item.vat_percent)
            receipt_items.append({
                "title": item.name,
                "price": item.price,
                "count": item.count,
                "code": item.spic,
                "units": int(item.package_code),
                "vat_percent": item.vat_percent,
                "package_code": item.package_code,
                "vat": vat_val
            })

        return {
            "receipt_type": 0, # Sotuv cheki
            "items": receipt_items
        }

    def to_click_ofd_payload(self) -> Dict[str, Any]:
        """
        Formats receipt into Click OFD API v2 structure.
        """
        return {
            "order_id": self.order_id,
            "total_amount": self.calculate_total(),
            "vat_amount": self.calculate_total_vat(),
            "items": [
                {
                    "name": item.name,
                    "ikpu": item.spic,
                    "package_code": item.package_code,
                    "price": item.price,
                    "quantity": item.count,
                    "vat_rate": item.vat_percent
                }
                for item in self.items
            ]
        }

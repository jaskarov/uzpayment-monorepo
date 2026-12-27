import ast
import base64
import json
import sys
import types
from pathlib import Path
import pytest

from uzpayment import (
    UzPayment,
    UzumConfig,
    PaynetConfig,
    PaymeConfig,
    ClickConfig,
    AccountVerificationResult,
)
from uzpayment.cli.mock_server import _redact_headers
from uzpayment.security.signature import SignatureValidator


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("utf-8")


def test_uzum_webhook_auth_verify_and_idempotency():
    cfg = UzumConfig(merchant_id="uz_merchant", secret_key="uz_secret")
    gateway = UzPayment(uzum=cfg)
    payload = {"event": "PAYMENT_SUCCESS", "order_id": "ORD-1", "transaction_id": "TX-1", "amount": 5000000}
    valid_sig = SignatureValidator.generate_uzum_signature(payload, cfg.secret_key)

    # Missing header -> 401
    assert gateway.uzum.handle_webhook(
        payload, {}, lambda o, a, p: AccountVerificationResult(True, o, 5000000), lambda **kw: {}, lambda **kw: {}
    )["code"] == 401

    # Invalid signature -> 401 (does not fall back to valid Basic header)
    assert gateway.uzum.handle_webhook(
        payload,
        {"X-Signature": "bad", "Authorization": _basic(cfg.merchant_id, cfg.secret_key)},
        lambda o, a, p: AccountVerificationResult(True, o, 5000000),
        lambda **kw: {},
        lambda **kw: {},
    )["code"] == 401

    # Empty secret -> 401
    empty_gw = UzPayment(uzum=UzumConfig(merchant_id="uz_merchant", secret_key=""))
    assert empty_gw.uzum.handle_webhook(
        payload,
        {"Authorization": _basic("uz_merchant", "")},
        lambda o, a, p: AccountVerificationResult(True, o, 5000000),
        lambda **kw: {},
        lambda **kw: {},
    )["code"] == 401

    # Invalid order -> -5
    assert gateway.uzum.handle_webhook(
        payload,
        {"X-Uzum-Signature": valid_sig},
        lambda o, a, p: AccountVerificationResult(False, o),
        lambda **kw: {},
        lambda **kw: {},
    )["code"] == -5

    # Amount mismatch -> -2
    assert gateway.uzum.handle_webhook(
        payload,
        {"X-Uzum-Signature": valid_sig},
        lambda o, a, p: AccountVerificationResult(True, o, 9999999),
        lambda **kw: {},
        lambda **kw: {},
    )["code"] == -2

    # Valid HMAC -> calls on_success once; repeated completed state is idempotent.
    calls = []
    res_ok = gateway.uzum.handle_webhook(
        payload,
        {"x-signature": f"sha256={valid_sig}"},
        lambda o, a, p: AccountVerificationResult(True, o, 5000000),
        lambda **kw: {},
        lambda **kw: calls.append(kw),
        on_get_status=lambda **kw: {"state": 1},
    )
    assert res_ok == {"status": "OK", "code": 0}
    assert len(calls) == 1

    res_dup = gateway.uzum.handle_webhook(
        payload,
        {"Authorization": _basic(cfg.merchant_id, cfg.secret_key)},
        lambda o, a, p: AccountVerificationResult(True, o, 5000000),
        lambda **kw: {},
        lambda **kw: calls.append(kw),
        on_get_status=lambda **kw: {"state": 2},
    )
    assert res_dup == {"status": "OK", "code": 0, "idempotent": True}
    assert len(calls) == 1

    # PAYMENT_FAILED does not clobber completed order and rejects missing on_cancel.
    fail_payload = dict(payload, event="PAYMENT_FAILED")
    fail_sig = SignatureValidator.generate_uzum_signature(fail_payload, cfg.secret_key)
    assert gateway.uzum.handle_webhook(
        fail_payload,
        {"X-Signature": fail_sig},
        lambda o, a, p: AccountVerificationResult(True, o, 5000000),
        lambda **kw: {},
        lambda **kw: {},
        on_cancel=lambda **kw: pytest.fail("must not cancel completed order"),
        on_get_status=lambda **kw: {"state": 2},
    )["code"] == -4

    assert gateway.uzum.handle_webhook(
        fail_payload,
        {"X-Signature": fail_sig},
        lambda o, a, p: AccountVerificationResult(True, o, 5000000),
        lambda **kw: {},
        lambda **kw: {},
        on_cancel=None,
    )["code"] == -8

    # Reserved key override rejected.
    with pytest.raises(ValueError):
        gateway.uzum.generate_payment_link(1000, "ORD-1", additional_params={"amount": "1"})


def test_paynet_fail_closed_basic_auth_and_validation():
    cfg = PaynetConfig(service_id="svc", username="paynet_u", password="p:a:s:s")
    gateway = UzPayment(paynet=cfg)
    payload = {"method": "CheckTransaction", "params": {"order_id": "ORD-1", "amount": 50000}}

    for bad_headers in ({}, {"Authorization": "Bearer tok"}, {"Authorization": "Basic !!!"}, {"Authorization": _basic("wrong", "p:a:s:s")}):
        res = gateway.paynet.handle_webhook(
            payload, bad_headers, lambda o, a, p: AccountVerificationResult(True, o, 50000), lambda **kw: {}, lambda **kw: {}
        )
        assert res == {"status": "UNAUTHORIZED", "code": 401}

    # Case-insensitive header + colon in password succeeds.
    ok_res = gateway.paynet.handle_webhook(
        payload,
        {"AuThOrIzAtIoN": _basic("paynet_u", "p:a:s:s")},
        lambda o, a, p: AccountVerificationResult(True, o, 50000),
        lambda **kw: {},
        lambda **kw: {},
    )
    assert ok_res == {"status": "OK", "code": 0}

    # Amount mismatch -> -2
    bad_amt = gateway.paynet.handle_webhook(
        payload,
        {"authorization": _basic("paynet_u", "p:a:s:s")},
        lambda o, a, p: AccountVerificationResult(True, o, 12345),
        lambda **kw: {},
        lambda **kw: {},
    )
    assert bad_amt == {"status": "INVALID_AMOUNT", "code": -2}

    with pytest.raises(ValueError):
        gateway.paynet.generate_payment_link(1000, "ORD-1", additional_params={"service_id": "evil"})


def test_mock_server_redacts_sensitive_headers():
    redacted = _redact_headers({
        "Authorization": "Basic secret",
        "x-signature": "abc123",
        "Cookie": "sid=xyz",
        "Content-Type": "application/json",
    })
    assert redacted["Authorization"] == "<REDACTED>"
    assert redacted["x-signature"] == "<REDACTED>"
    assert redacted["Cookie"] == "<REDACTED>"
    assert redacted["Content-Type"] == "application/json"


def test_django_views_querydict_and_unconfigured_guard(monkeypatch):
    # Provide minimal fake Django modules so test runs offline without Django installed.
    class FakeJsonResponse:
        def __init__(self, data, status=200):
            self.data = data
            self.status_code = status

    class FakeView:
        def dispatch(self, request, *args, **kwargs):
            return self.post(request, *args, **kwargs)

    class FakeQueryDict(dict):
        def __init__(self, pairs):
            super().__init__({k: [v] for k, v in pairs.items()})
            self._flat = dict(pairs)

        def dict(self):
            return dict(self._flat)

    django_mod = types.ModuleType("django")
    http_mod = types.ModuleType("django.http")
    http_mod.JsonResponse = FakeJsonResponse
    views_mod = types.ModuleType("django.views")
    views_mod.View = FakeView
    dec_mod = types.ModuleType("django.views.decorators")
    csrf_mod = types.ModuleType("django.views.decorators.csrf")
    csrf_mod.csrf_exempt = lambda fn: fn
    utils_mod = types.ModuleType("django.utils")
    udec_mod = types.ModuleType("django.utils.decorators")
    udec_mod.method_decorator = lambda dec: (lambda fn: fn)

    monkeypatch.setitem(sys.modules, "django", django_mod)
    monkeypatch.setitem(sys.modules, "django.http", http_mod)
    monkeypatch.setitem(sys.modules, "django.views", views_mod)
    monkeypatch.setitem(sys.modules, "django.views.decorators", dec_mod)
    monkeypatch.setitem(sys.modules, "django.views.decorators.csrf", csrf_mod)
    monkeypatch.setitem(sys.modules, "django.utils", utils_mod)
    monkeypatch.setitem(sys.modules, "django.utils.decorators", udec_mod)

    from uzpayment.integrations.django_views import create_django_views

    # Unconfigured gateway returns 503 cleanly.
    empty_gw = UzPayment()
    PaymeView, ClickView = create_django_views(empty_gw, lambda *a: None, lambda **kw: {}, lambda **kw: {})
    req_empty = types.SimpleNamespace(body=b"{}", POST={}, headers={})
    assert PaymeView().post(req_empty).status_code == 503
    assert ClickView().post(req_empty).status_code == 503

    # Configured gateway uses POST.dict() (flat strings, not list-wrapped values!).
    secret = "CLICK_SEC"
    gw = UzPayment(
        payme=PaymeConfig(merchant_id="M", secret_key="PSEC"),
        click=ClickConfig(service_id="10", merchant_id="20", secret_key=secret),
    )
    ts = "2026-09-05 12:00:00"
    sig = SignatureValidator.generate_click_sign("1", "10", secret, "ORD-1", "5000", "0", ts)
    qd = FakeQueryDict({
        "click_trans_id": "1",
        "service_id": "10",
        "merchant_trans_id": "ORD-1",
        "amount": "5000",
        "action": "0",
        "sign_time": ts,
        "sign_string": sig,
    })
    PaymeView, ClickView = create_django_views(
        gw,
        lambda o, a, p: AccountVerificationResult(True, o, 5000),
        lambda **kw: {"merchant_prepare_id": "P-1"},
        lambda **kw: {},
    )
    click_res = ClickView().post(types.SimpleNamespace(body=b"", POST=qd, headers={}))
    assert click_res.data["error"] == 0
    assert click_res.data["merchant_prepare_id"] == "P-1"

    bad_json_res = PaymeView().post(types.SimpleNamespace(body=b"{bad", POST={}, headers={}))
    assert bad_json_res.data["error"]["code"] == -32700


def test_fastapi_integration_malformed_json_and_missing_on_cancel(monkeypatch):
    routes = {}

    class FakeAPIRouter:
        def __init__(self, prefix="", tags=None):
            self.prefix = prefix

        def post(self, path):
            def decorator(fn):
                routes[self.prefix + path] = fn
                return fn
            return decorator

    class FakeJSONResponse:
        def __init__(self, content, status_code=200):
            self.content = content
            self.status_code = status_code

    fastapi_mod = types.ModuleType("fastapi")
    fastapi_mod.APIRouter = FakeAPIRouter
    fastapi_mod.Request = object
    resp_mod = types.ModuleType("fastapi.responses")
    resp_mod.JSONResponse = FakeJSONResponse
    monkeypatch.setitem(sys.modules, "fastapi", fastapi_mod)
    monkeypatch.setitem(sys.modules, "fastapi.responses", resp_mod)

    from uzpayment.integrations.fastapi import create_payment_router
    import asyncio

    gw = UzPayment(payme=PaymeConfig(merchant_id="M", secret_key="PSEC"))
    create_payment_router(
        gateway=gw,
        on_verify=lambda o, a, p: AccountVerificationResult(True, o),
        on_create=lambda **kw: {},
        on_success=lambda **kw: {},
        on_cancel=None,
    )
    handler = routes["/payments/payme"]

    class BadJsonReq:
        headers = {}
        async def json(self):
            raise json.JSONDecodeError("bad", "", 0)

    res_bad = asyncio.run(handler(BadJsonReq()))
    assert res_bad.content["error"]["code"] == -32700

    class CancelReq:
        headers = {"authorization": _basic("Paycom", "PSEC")}
        async def json(self):
            return {"method": "CancelTransaction", "params": {"id": "T1", "reason": 1}, "id": 9}

    res_cancel = asyncio.run(handler(CancelReq()))
    assert res_cancel.content["error"]["code"] == -32400


def test_fastapi_example_defines_any_import():
    example_path = Path(__file__).resolve().parents[1] / "examples" / "fastapi_example.py"
    source = example_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_names = {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert "Any" in imported_names

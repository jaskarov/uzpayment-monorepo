from typing import Callable, Optional
from ..models import AccountVerificationResult, PaymentProviderType
from .. import UzPayment


def create_payment_router(
    gateway: UzPayment,
    on_verify: Callable[[str, int, PaymentProviderType], AccountVerificationResult],
    on_create: Callable,
    on_success: Callable,
    on_cancel: Optional[Callable] = None,
    on_get_status: Optional[Callable] = None,
    on_get_statement: Optional[Callable] = None
):
    """
    Creates ready-to-mount FastAPI APIRouter with Payme and Click webhook endpoints.
    """
    try:
        from fastapi import APIRouter, Request
        from fastapi.responses import JSONResponse
    except ImportError:
        raise ImportError("FastAPI is required for this integration: pip install fastapi")

    router = APIRouter(prefix="/payments", tags=["UzPayment Gateways"])

    if gateway.payme:
        @router.post("/payme")
        async def handle_payme_webhook(request: Request):
            try:
                payload = await request.json()
            except Exception:
                return JSONResponse(
                    content={
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32700,
                            "message": {
                                "uz": "JSON xatoligi",
                                "ru": "Ошибка разбора JSON",
                                "en": "Parse error",
                            },
                        },
                    }
                )
            headers = dict(request.headers)
            res = gateway.payme.handle_webhook(
                payload=payload,
                headers=headers,
                on_verify=on_verify,
                on_create=on_create,
                on_success=on_success,
                on_cancel=on_cancel,
                on_get_status=on_get_status,
                on_get_statement=on_get_statement,
            )
            return JSONResponse(content=res)

    if gateway.click:
        @router.post("/click/prepare")
        @router.post("/click/complete")
        @router.post("/click")
        async def handle_click_webhook(request: Request):
            content_type = request.headers.get("content-type", "")
            if "application/x-www-form-urlencoded" in content_type:
                form = await request.form()
                payload = dict(form)
            else:
                try:
                    payload = await request.json()
                except Exception:
                    try:
                        form = await request.form()
                        payload = dict(form)
                    except Exception:
                        return JSONResponse(
                            content={"error": -8, "error_note": "Invalid request payload"}
                        )

            headers = dict(request.headers)
            res = gateway.click.handle_webhook(
                payload=payload,
                headers=headers,
                on_verify=on_verify,
                on_create=on_create,
                on_success=on_success,
                on_cancel=on_cancel,
                on_get_status=on_get_status,
            )
            return JSONResponse(content=res)

    return router

import json
from typing import Callable, Optional
from .. import UzPayment


def create_django_views(
    gateway: UzPayment,
    on_verify: Callable,
    on_create: Callable,
    on_success: Callable,
    on_cancel: Optional[Callable] = None,
    on_get_status: Optional[Callable] = None,
    on_get_statement: Optional[Callable] = None
):
    try:
        from django.http import JsonResponse
        from django.views import View
        from django.views.decorators.csrf import csrf_exempt
        from django.utils.decorators import method_decorator
    except ImportError:
        raise ImportError("Django is required: pip install django")

    class PaymeWebhookView(View):
        @method_decorator(csrf_exempt)
        def dispatch(self, *args, **kwargs):
            return super().dispatch(*args, **kwargs)

        def post(self, request, *args, **kwargs):
            if not gateway.payme:
                return JsonResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32400,
                            "message": {
                                "uz": "Payme provayderi sozlanmagan",
                                "ru": "Провайдер Payme не настроен",
                                "en": "Payme provider is not configured",
                            },
                        },
                    },
                    status=503,
                )
            try:
                payload = json.loads(request.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                return JsonResponse(
                    {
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
            headers = {k.lower(): v for k, v in request.headers.items()}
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
            return JsonResponse(res)

    class ClickWebhookView(View):
        @method_decorator(csrf_exempt)
        def dispatch(self, *args, **kwargs):
            return super().dispatch(*args, **kwargs)

        def post(self, request, *args, **kwargs):
            if not gateway.click:
                return JsonResponse(
                    {"error": -8, "error_note": "Click provider is not configured"},
                    status=503,
                )
            payload = request.POST.dict() if request.POST else {}
            if not payload:
                try:
                    payload = json.loads(request.body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    return JsonResponse(
                        {"error": -8, "error_note": "Invalid JSON payload"}
                    )
            headers = {k.lower(): v for k, v in request.headers.items()}
            res = gateway.click.handle_webhook(
                payload=payload,
                headers=headers,
                on_verify=on_verify,
                on_create=on_create,
                on_success=on_success,
                on_cancel=on_cancel,
                on_get_status=on_get_status,
            )
            return JsonResponse(res)

    return PaymeWebhookView, ClickWebhookView

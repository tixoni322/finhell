"""HTTP API монетизации: каталог, заказы, ЮKassa, демо-оплата, реклама."""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request

from . import auth as auth_service, security
from . import billing
from .models import (
    BillingCatalog,
    BillingOrder,
    BillingStatus,
    CheckoutRequest,
    DemoCompleteRequest,
    MonetizationResponse,
)

router = APIRouter(prefix="/api/v2", tags=["Монетизация"])

logger = logging.getLogger(__name__)


def _billing_http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, billing.ProductNotFound):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, billing.OrderNotFound):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, billing.DemoTokenError):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, billing.PaymentVerificationError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, billing.PaymentProviderError):
        # Детали ответа провайдера не отдаём клиенту: они могут содержать
        # служебную информацию. Пишем их только в серверный лог.
        logger.warning("Payment provider error: %s", exc)
        return HTTPException(
            status_code=502,
            detail="Платёжный провайдер недоступен. Попробуйте позже.",
        )
    if isinstance(exc, billing.TooManyOrders):
        return HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": "60"},
        )
    return HTTPException(status_code=400, detail=str(exc))


@router.get(
    "/billing/catalog",
    response_model=BillingCatalog,
    summary="Тарифы: пакеты токенов и Premium",
)
def billing_catalog() -> Dict[str, Any]:
    return billing.catalog_payload()


@router.get(
    "/billing/status",
    response_model=BillingStatus,
    summary="Premium, баланс и последние заказы",
)
def billing_status(
    user: Dict[str, Any] = Depends(auth_service.current_user),
) -> Dict[str, Any]:
    tokens = auth_service.token_status(user["id"])
    orders = billing.list_orders(user["id"])
    return {
        "tokens": tokens["tokens"],
        "premium": tokens["premium"],
        "premium_until": tokens["premium_until"],
        "premium_days_left": tokens["premium_days_left"],
        "calculation_cost": tokens["calculation_cost"],
        "effective_calculation_cost": tokens["effective_calculation_cost"],
        "orders": orders,
    }


@router.post(
    "/billing/checkout",
    response_model=BillingOrder,
    summary="Создать платёж и получить ссылку на оплату",
)
def billing_checkout(
    request: CheckoutRequest,
    user: Dict[str, Any] = Depends(auth_service.current_user),
) -> Dict[str, Any]:
    security.enforce(
        security.CHECKOUT_USER,
        security.user_key("checkout", user["id"]),
    )
    try:
        return billing.create_checkout(
            user["id"],
            request.product_id,
            request.return_path,
        )
    except Exception as exc:
        raise _billing_http_error(exc) from exc


@router.get(
    "/billing/orders",
    response_model=List[BillingOrder],
    summary="История заказов",
)
def billing_orders(
    user: Dict[str, Any] = Depends(auth_service.current_user),
) -> List[Dict[str, Any]]:
    return billing.list_orders(user["id"])


@router.get(
    "/billing/orders/{order_id}",
    response_model=BillingOrder,
    summary="Статус заказа",
)
def billing_order(
    order_id: str,
    user: Dict[str, Any] = Depends(auth_service.current_user),
) -> Dict[str, Any]:
    try:
        return billing.get_order(user["id"], order_id)
    except Exception as exc:
        raise _billing_http_error(exc) from exc


@router.get(
    "/billing/demo/{order_id}/info",
    response_model=BillingOrder,
    summary="Данные заказа для страницы демо-оплаты",
)
def billing_demo_info(
    order_id: str,
    http_request: Request,
    token: str = "",
) -> Dict[str, Any]:
    security.enforce(
        security.DEMO_IP,
        security.ip_key("demo", http_request),
    )
    try:
        return billing.demo_order_info(order_id, token)
    except Exception as exc:
        raise _billing_http_error(exc) from exc


@router.post(
    "/billing/demo/{order_id}/complete",
    response_model=BillingOrder,
    summary="Подтвердить демо-оплату",
)
def billing_demo_complete(
    order_id: str,
    request: DemoCompleteRequest,
    http_request: Request,
) -> Dict[str, Any]:
    security.enforce(
        security.DEMO_IP,
        security.ip_key("demo", http_request),
    )
    try:
        return billing.complete_demo_order(order_id, request.token)
    except Exception as exc:
        raise _billing_http_error(exc) from exc


@router.post(
    "/billing/webhook/yookassa",
    summary="Уведомление ЮKassa",
    include_in_schema=True,
)
async def billing_yookassa_webhook(request: Request) -> Dict[str, Any]:
    security.enforce(
        security.WEBHOOK_IP,
        security.ip_key("webhook", request),
    )
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Некорректный JSON.") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Некорректное уведомление.")
    try:
        return billing.handle_yookassa_webhook(payload)
    except billing.OrderNotFound:
        # Заказ мог быть создан в другой базе или уже удалён. Отвечаем 200,
        # чтобы ЮKassa не повторяла уведомление бесконечно.
        return {"status": "ignored", "reason": "order_not_found"}
    except Exception as exc:
        raise _billing_http_error(exc) from exc


@router.get(
    "/monetization",
    response_model=MonetizationResponse,
    summary="Рекламные слоты и партнёрские предложения",
)
def monetization() -> Dict[str, Any]:
    return billing.monetization_payload()

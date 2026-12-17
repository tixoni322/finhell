"""Монетизация ФинХелл: пакеты токенов, Premium и платёжные провайдеры.

Поддерживаются два режима:

* ``yookassa`` — реальные платежи через ЮKassa. Нужны переменные окружения
  ``FINHELL_YOOKASSA_SHOP_ID`` и ``FINHELL_YOOKASSA_SECRET_KEY``.
* ``demo`` — полностью рабочая эмуляция оплаты для локальной проверки и
  демонстрации. Провайдер включается автоматически, если ключи ЮKassa не
  заданы.

Переменные окружения:
    FINHELL_PAYMENT_PROVIDER       auto | yookassa | demo (по умолчанию auto)
    FINHELL_PUBLIC_URL             публичный адрес сайта (http://127.0.0.1:8002)
    FINHELL_YOOKASSA_SHOP_ID       shopId из личного кабинета ЮKassa
    FINHELL_YOOKASSA_SECRET_KEY    секретный ключ ЮKassa
    FINHELL_ADS_ENABLED            1/0 — показывать рекламные слоты (1)
    FINHELL_ADSENSE_CLIENT         client-id Google AdSense (необязательно)
    FINHELL_ADSENSE_SLOT_TOP       id слота сверху (необязательно)
    FINHELL_ADSENSE_SLOT_BOTTOM    id слота снизу (необязательно)
    FINHELL_PARTNER_OFFERS_JSON    JSON-массив партнёрских предложений
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import closing
from typing import Any, Dict, Iterable, List, Optional

from . import auth

CURRENCY = "RUB"
YOOKASSA_API = "https://api.yookassa.ru/v3"
ALLOWED_RETURN_PATHS = {"/optimizer", "/calculators"}
PAYMENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

# Цены хранятся в копейках, чтобы не зависеть от плавающей точки.
TOKEN_PACKS: tuple[Dict[str, Any], ...] = (
    {
        "id": "tokens_50",
        "kind": "tokens",
        "title": "50 токенов",
        "subtitle": "На 50 расчётов",
        "description": "Для коротких сессий и проверки гипотез.",
        "price_kopecks": 14900,
        "tokens": 50,
        "badge": "",
        "features": [
            "50 расчётов оптимизатора",
            "AI-объяснение в стоимости",
            "Без подписки",
        ],
    },
    {
        "id": "tokens_150",
        "kind": "tokens",
        "title": "150 токенов",
        "subtitle": "На 150 расчётов",
        "description": "Оптимальный пакет для регулярных расчётов.",
        "price_kopecks": 34900,
        "tokens": 150,
        "badge": "Выгодно",
        "features": [
            "150 расчётов оптимизатора",
            "AI-объяснение в стоимости",
            "Не сгорают",
        ],
    },
    {
        "id": "tokens_500",
        "kind": "tokens",
        "title": "500 токенов",
        "subtitle": "На 500 расчётов",
        "description": "Максимальный пакет для семьи и сравнения сценариев.",
        "price_kopecks": 99000,
        "tokens": 500,
        "badge": "Лучшая цена",
        "features": [
            "500 расчётов оптимизатора",
            "AI-объяснение в стоимости",
            "Не сгорают",
        ],
    },
)

PREMIUM_PLANS: tuple[Dict[str, Any], ...] = (
    {
        "id": "premium_1m",
        "kind": "premium",
        "title": "Premium на месяц",
        "subtitle": "30 дней без лимитов",
        "description": "Все расчёты без токенов и без рекламы.",
        "price_kopecks": 39900,
        "days": 30,
        "badge": "",
        "features": [
            "Расчёты без токенов",
            "Без рекламы и партнёрских блоков",
            "AI-объяснения включены",
        ],
    },
    {
        "id": "premium_12m",
        "kind": "premium",
        "title": "Premium на год",
        "subtitle": "365 дней, выгоднее на 37%",
        "description": "Годовая подписка для тех, кто планирует вдолгую.",
        "price_kopecks": 299000,
        "days": 365,
        "badge": "Выгодно",
        "features": [
            "Расчёты без токенов весь год",
            "Без рекламы и партнёрских блоков",
            "AI-объяснения включены",
            "Экономия 1 798 ₽ против месячной",
        ],
    },
)

PRODUCTS: Dict[str, Dict[str, Any]] = {
    product["id"]: product for product in (*TOKEN_PACKS, *PREMIUM_PLANS)
}

PREMIUM_BENEFITS = [
    "Неограниченные расчёты без токенов",
    "Никакой рекламы и партнёрских блоков",
    "AI-объяснение и чат включены",
    "Поддержка независимого проекта",
]

DEFAULT_OFFERS: tuple[Dict[str, Any], ...] = (
    {
        "id": "sber_deposits",
        "tag": "Вклады",
        "title": "Сбербанк",
        "subtitle": "Вклады и накопительные счета",
        "url": "https://www.sberbank.ru/ru/person/contributions",
        "affiliate": False,
    },
    {
        "id": "vtb_mortgage",
        "tag": "Ипотека",
        "title": "ВТБ",
        "subtitle": "Ипотечные программы и ставки",
        "url": "https://www.vtb.ru/personal/ipoteka/",
        "affiliate": False,
    },
    {
        "id": "tinkoff_invest",
        "tag": "Инвестиции",
        "title": "Т-Инвестиции",
        "subtitle": "Брокерский счёт и ОФЗ",
        "url": "https://www.tinkoff.ru/invest/",
        "affiliate": False,
    },
)


class BillingError(Exception):
    """Базовая ошибка монетизации."""


class ProductNotFound(BillingError):
    pass


class OrderNotFound(BillingError):
    pass


class DemoTokenError(BillingError):
    pass


class PaymentProviderError(BillingError):
    pass


class PaymentVerificationError(BillingError):
    pass


class TooManyOrders(BillingError):
    """У пользователя слишком много незавершённых заказов."""


# ---------------------------------------------------------------------------
# Конфигурация
# ---------------------------------------------------------------------------

def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def payment_provider() -> str:
    raw = _env("FINHELL_PAYMENT_PROVIDER", "auto").lower()
    if raw in {"demo", "yookassa"}:
        return raw
    return "yookassa" if yookassa_configured() else "demo"


def yookassa_configured() -> bool:
    return bool(_env("FINHELL_YOOKASSA_SHOP_ID")) and bool(
        _env("FINHELL_YOOKASSA_SECRET_KEY")
    )


def public_url() -> str:
    return (_env("FINHELL_PUBLIC_URL", "http://127.0.0.1:8002")).rstrip("/")


def _money(kopecks: int) -> float:
    return round(max(0, int(kopecks)) / 100, 2)


def _price_label(kopecks: int) -> str:
    rubles = max(0, int(kopecks)) / 100
    if rubles == int(rubles):
        return f"{int(rubles):,}".replace(",", "\u00a0") + " ₽"
    return f"{rubles:.2f}".replace(".", ",") + " ₽"


def _product_payload(product: Dict[str, Any]) -> Dict[str, Any]:
    payload = dict(product)
    payload["price"] = _money(product["price_kopecks"])
    payload["currency"] = CURRENCY
    payload["price_label"] = _price_label(product["price_kopecks"])
    return payload


def catalog_payload() -> Dict[str, Any]:
    provider = payment_provider()
    return {
        "provider": provider,
        "demo": provider == "demo",
        "currency": CURRENCY,
        "products": [_product_payload(product) for product in PRODUCTS.values()],
        "premium_benefits": list(PREMIUM_BENEFITS),
        "premium_from_label": _price_label(PREMIUM_PLANS[0]["price_kopecks"]),
    }


# ---------------------------------------------------------------------------
# Схема
# ---------------------------------------------------------------------------

def _ensure_schema() -> None:
    auth._ensure_schema()
    with closing(auth._connect()) as connection, connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS billing_orders (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                product_id TEXT NOT NULL,
                product_kind TEXT NOT NULL,
                title TEXT NOT NULL,
                amount INTEGER NOT NULL,
                currency TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                provider TEXT NOT NULL,
                provider_payment_id TEXT,
                confirmation_url TEXT,
                demo_token_hash TEXT,
                return_path TEXT NOT NULL DEFAULT '/optimizer',
                created_at TEXT NOT NULL,
                paid_at TEXT,
                credited_at TEXT,
                meta TEXT NOT NULL DEFAULT ''
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_billing_orders_user
            ON billing_orders (user_id, created_at)
            """
        )
        connection.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_billing_provider_payment
            ON billing_orders (provider, provider_payment_id)
            WHERE provider_payment_id IS NOT NULL
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS billing_events (
                id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                event TEXT NOT NULL,
                payload TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_billing_events_order
            ON billing_events (order_id, created_at)
            """
        )


def _order_payload(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "product_id": row["product_id"],
        "product_kind": row["product_kind"],
        "title": row["title"],
        "amount": _money(row["amount"]),
        "amount_kopecks": int(row["amount"]),
        "price_label": _price_label(row["amount"]),
        "currency": row["currency"],
        "status": row["status"],
        "provider": row["provider"],
        "demo": row["provider"] == "demo",
        "return_path": row["return_path"],
        "created_at": row["created_at"],
        "paid_at": row["paid_at"],
        "credited_at": row["credited_at"],
    }


def _log_event(
    connection: sqlite3.Connection,
    order_id: str,
    provider: str,
    event: str,
    payload: Optional[Dict[str, Any]] = None,
) -> None:
    connection.execute(
        """
        INSERT INTO billing_events (id, order_id, provider, event, payload, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            f"bev_{uuid.uuid4().hex}",
            order_id,
            provider,
            event,
            json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":")),
            auth._now_iso(),
        ),
    )


# ---------------------------------------------------------------------------
# Заказы
# ---------------------------------------------------------------------------

def create_checkout(
    user_id: str,
    product_id: str,
    return_path: str = "/optimizer",
) -> Dict[str, Any]:
    _ensure_schema()
    product = PRODUCTS.get(product_id)
    if product is None:
        raise ProductNotFound("Такого тарифа нет.")
    if return_path not in ALLOWED_RETURN_PATHS:
        return_path = "/optimizer"

    provider = payment_provider()
    order_id = f"ord_{uuid.uuid4().hex}"
    created_at = auth._now_iso()
    demo_token = secrets.token_urlsafe(24) if provider == "demo" else None
    demo_hash = (
        hashlib.sha256(demo_token.encode("utf-8")).hexdigest()
        if demo_token
        else None
    )
    confirmation_url = (
        f"{public_url()}/billing/demo/{order_id}"
        f"?token={urllib.parse.quote(demo_token, safe='')}"
        if demo_token
        else None
    )

    pending_limit = 20
    try:
        pending_limit = max(1, int(_env("FINHELL_MAX_PENDING_ORDERS", "20")))
    except ValueError:
        pass

    with closing(auth._connect()) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            pending = int(
                connection.execute(
                    """
                    SELECT COUNT(*) AS total FROM billing_orders
                    WHERE user_id = ? AND status = 'pending'
                    """,
                    (user_id,),
                ).fetchone()["total"]
            )
            if pending >= pending_limit:
                raise TooManyOrders(
                    "Слишком много незавершённых заказов. "
                    "Оплатите или дождитесь отмены предыдущих."
                )
            connection.execute(
                """
                INSERT INTO billing_orders
                    (id, user_id, product_id, product_kind, title, amount, currency,
                     status, provider, demo_token_hash, confirmation_url, return_path,
                     created_at, meta)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)
                """,
                (
                    order_id,
                    user_id,
                    product["id"],
                    product["kind"],
                    product["title"],
                    int(product["price_kopecks"]),
                    CURRENCY,
                    provider,
                    demo_hash,
                    confirmation_url,
                    return_path,
                    created_at,
                    "",
                ),
            )
            _log_event(
                connection,
                order_id,
                provider,
                "created",
                {"product_id": product_id},
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    if provider == "yookassa":
        try:
            payment = _create_yookassa_payment(
                order_id=order_id,
                user_id=user_id,
                product=product,
                return_path=return_path,
            )
        except Exception as exc:
            with closing(auth._connect()) as connection, connection:
                connection.execute(
                    "UPDATE billing_orders SET status = 'failed', meta = ? WHERE id = ?",
                    (str(exc)[:300], order_id),
                )
                _log_event(
                    connection,
                    order_id,
                    provider,
                    "provider_error",
                    {"message": str(exc)[:300]},
                )
            if isinstance(exc, BillingError):
                raise
            raise PaymentProviderError(
                "Не удалось создать платёж в ЮKassa. Попробуйте позже."
            ) from exc

        confirmation_url = (
            (payment.get("confirmation") or {}).get("confirmation_url") or ""
        )
        payment_id = str(payment.get("id") or "")
        if not payment_id or not confirmation_url:
            raise PaymentProviderError(
                "ЮKassa не вернула ссылку на подтверждение платежа."
            )
        with closing(auth._connect()) as connection, connection:
            connection.execute(
                """
                UPDATE billing_orders
                SET provider_payment_id = ?, confirmation_url = ?
                WHERE id = ?
                """,
                (payment_id, confirmation_url, order_id),
            )
            _log_event(
                connection,
                order_id,
                provider,
                "payment_created",
                {"payment_id": payment_id},
            )

    with closing(auth._connect()) as connection:
        row = connection.execute(
            "SELECT * FROM billing_orders WHERE id = ?",
            (order_id,),
        ).fetchone()
    if row is None:
        raise OrderNotFound("Заказ не найден.")
    payload = _order_payload(row)
    payload["confirmation_url"] = confirmation_url
    payload["demo_token"] = demo_token
    payload["demo"] = provider == "demo"
    return payload


def get_order(user_id: str, order_id: str) -> Dict[str, Any]:
    _ensure_schema()
    with closing(auth._connect()) as connection:
        row = connection.execute(
            "SELECT * FROM billing_orders WHERE id = ? AND user_id = ?",
            (order_id, user_id),
        ).fetchone()
    if row is None:
        raise OrderNotFound("Заказ не найден.")
    payload = _order_payload(row)
    payload.update(auth.premium_status(user_id))
    payload["tokens"] = auth.token_balance(user_id)
    return payload


def list_orders(user_id: str, limit: int = 25) -> List[Dict[str, Any]]:
    _ensure_schema()
    limit = max(1, min(100, int(limit)))
    with closing(auth._connect()) as connection:
        rows = connection.execute(
            """
            SELECT * FROM billing_orders
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (user_id, limit),
        ).fetchall()
    return [_order_payload(row) for row in rows]


def incomplete_orders(user_id: str, limit: int = 5) -> List[Dict[str, Any]]:
    _ensure_schema()
    with closing(auth._connect()) as connection:
        rows = connection.execute(
            """
            SELECT * FROM billing_orders
            WHERE user_id = ? AND status = 'pending'
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (user_id, max(1, min(20, int(limit)))),
        ).fetchall()
    return [_order_payload(row) for row in rows]


def _fulfill_order(
    order_id: str,
    provider_payment_id: Optional[str] = None,
    source: str = "demo",
    provider_payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Атомарно помечает заказ оплаченным и начисляет продукт.

    Идемпотентно: повторный вызов для уже оплаченного заказа ничего не
    начисляет и возвращает текущее состояние.
    """

    _ensure_schema()
    with closing(auth._connect()) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            row = connection.execute(
                "SELECT * FROM billing_orders WHERE id = ?",
                (order_id,),
            ).fetchone()
            if row is None:
                raise OrderNotFound("Заказ не найден.")
            if row["status"] == "succeeded":
                connection.commit()
                payload = _order_payload(row)
                payload.update(auth.premium_status(row["user_id"]))
                payload["tokens"] = auth.token_balance(row["user_id"])
                payload["already_credited"] = True
                return payload
            if row["status"] != "pending":
                raise BillingError(
                    f"Заказ уже в статусе {row['status']} и не может быть оплачен."
                )

            if provider_payload is not None:
                amount = (provider_payload.get("amount") or {})
                try:
                    paid_value = round(float(amount.get("value", "0")) * 100)
                except (TypeError, ValueError) as exc:
                    raise PaymentVerificationError(
                        "ЮKassa вернула некорректную сумму."
                    ) from exc
                if paid_value != int(row["amount"]):
                    raise PaymentVerificationError(
                        "Сумма платежа не совпадает с заказом."
                    )
                if str(amount.get("currency") or "").upper() != row["currency"]:
                    raise PaymentVerificationError(
                        "Валюта платежа не совпадает с заказом."
                    )

            now_iso = auth._now_iso()
            connection.execute(
                """
                UPDATE billing_orders
                SET status = 'succeeded',
                    paid_at = COALESCE(paid_at, ?),
                    credited_at = ?,
                    provider_payment_id = COALESCE(provider_payment_id, ?)
                WHERE id = ?
                """,
                (now_iso, now_iso, provider_payment_id, order_id),
            )

            user_id = row["user_id"]
            now = time.time()
            if row["product_kind"] == "tokens":
                product = PRODUCTS.get(row["product_id"], {})
                tokens = max(0, int(product.get("tokens", 0)))
                connection.execute(
                    "UPDATE users SET tokens = tokens + ? WHERE id = ?",
                    (tokens, user_id),
                )
                balance_row = connection.execute(
                    "SELECT tokens FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if balance_row is None:
                    raise OrderNotFound("Пользователь заказа не найден.")
                auth._log_transaction(
                    connection,
                    user_id,
                    tokens,
                    int(balance_row["tokens"]),
                    "purchase",
                    f"order:{order_id}",
                )
            elif row["product_kind"] == "premium":
                product = PRODUCTS.get(row["product_id"], {})
                days = max(0, int(product.get("days", 0)))
                user_row = connection.execute(
                    "SELECT premium_until FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if user_row is None:
                    raise OrderNotFound("Пользователь заказа не найден.")
                base = max(now, float(user_row["premium_until"] or 0.0))
                until = base + days * 24 * 60 * 60
                connection.execute(
                    "UPDATE users SET premium_until = ? WHERE id = ?",
                    (until, user_id),
                )
            else:
                raise BillingError("Неизвестный тип продукта.")

            _log_event(
                connection,
                order_id,
                row["provider"],
                f"paid:{source}",
                {"payment_id": provider_payment_id},
            )
            connection.commit()
        except sqlite3.IntegrityError as exc:
            connection.rollback()
            raise PaymentVerificationError(
                "Этот платёж уже привязан к другому заказу."
            ) from exc
        except Exception:
            connection.rollback()
            raise

    with closing(auth._connect()) as connection:
        row = connection.execute(
            "SELECT * FROM billing_orders WHERE id = ?",
            (order_id,),
        ).fetchone()
    if row is None:
        raise OrderNotFound("Заказ не найден.")
    payload = _order_payload(row)
    payload.update(auth.premium_status(row["user_id"]))
    payload["tokens"] = auth.token_balance(row["user_id"])
    payload["already_credited"] = False
    return payload


def complete_demo_order(order_id: str, demo_token: str) -> Dict[str, Any]:
    _ensure_schema()
    if payment_provider() != "demo":
        raise DemoTokenError("Демо-оплата отключена.")
    with closing(auth._connect()) as connection:
        row = connection.execute(
            "SELECT * FROM billing_orders WHERE id = ?",
            (order_id,),
        ).fetchone()
    if row is None:
        raise OrderNotFound("Заказ не найден.")
    if row["provider"] != "demo":
        raise DemoTokenError("Заказ создан не в демо-режиме.")
    expected = row["demo_token_hash"] or ""
    actual = hashlib.sha256((demo_token or "").encode("utf-8")).hexdigest()
    if not expected or not hmac.compare_digest(expected, actual):
        raise DemoTokenError("Ссылка на демо-оплату недействительна.")
    return _fulfill_order(order_id, source="demo")


def demo_order_info(order_id: str, demo_token: str) -> Dict[str, Any]:
    """Публичные данные заказа для страницы демо-оплаты."""

    _ensure_schema()
    if payment_provider() != "demo":
        raise DemoTokenError("Демо-оплата отключена.")
    with closing(auth._connect()) as connection:
        row = connection.execute(
            "SELECT * FROM billing_orders WHERE id = ?",
            (order_id,),
        ).fetchone()
    if row is None:
        raise OrderNotFound("Заказ не найден.")
    if row["provider"] != "demo":
        raise DemoTokenError("Заказ создан не в демо-режиме.")
    expected = row["demo_token_hash"] or ""
    actual = hashlib.sha256((demo_token or "").encode("utf-8")).hexdigest()
    if not expected or not hmac.compare_digest(expected, actual):
        raise DemoTokenError("Ссылка на демо-оплату недействительна.")
    return _order_payload(row)


def _mark_canceled(order_id: str, source: str) -> None:
    _ensure_schema()
    with closing(auth._connect()) as connection, connection:
        row = connection.execute(
            "SELECT status FROM billing_orders WHERE id = ?",
            (order_id,),
        ).fetchone()
        if row is None:
            raise OrderNotFound("Заказ не найден.")
        if row["status"] == "pending":
            connection.execute(
                "UPDATE billing_orders SET status = 'canceled' WHERE id = ?",
                (order_id,),
            )
            _log_event(connection, order_id, source, "canceled", {})


# ---------------------------------------------------------------------------
# ЮKassa
# ---------------------------------------------------------------------------

def _yookassa_auth_header() -> str:
    raw = f"{_env('FINHELL_YOOKASSA_SHOP_ID')}:{_env('FINHELL_YOOKASSA_SECRET_KEY')}"
    return "Basic " + base64.b64encode(raw.encode("utf-8")).decode("ascii")


def _yookassa_request(
    method: str,
    path: str,
    payload: Optional[Dict[str, Any]] = None,
    idempotence_key: Optional[str] = None,
) -> Dict[str, Any]:
    if not yookassa_configured():
        raise PaymentProviderError("ЮKassa не настроена.")
    data = (
        json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if payload is not None
        else None
    )
    headers = {
        "Authorization": _yookassa_auth_header(),
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if idempotence_key:
        headers["Idempotence-Key"] = idempotence_key
    request = urllib.request.Request(
        f"{YOOKASSA_API}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        raise PaymentProviderError(
            f"ЮKassa ответила HTTP {exc.code}: {body[:300]}"
        ) from exc
    except urllib.error.URLError as exc:
        raise PaymentProviderError(
            "Не удалось связаться с ЮKassa. Проверьте сеть и ключи."
        ) from exc
    try:
        parsed = json.loads(body)
    except ValueError as exc:
        raise PaymentProviderError("ЮKassa вернула некорректный ответ.") from exc
    if not isinstance(parsed, dict):
        raise PaymentProviderError("ЮKassa вернула некорректный ответ.")
    return parsed


def _create_yookassa_payment(
    order_id: str,
    user_id: str,
    product: Dict[str, Any],
    return_path: str,
) -> Dict[str, Any]:
    amount_value = f"{int(product['price_kopecks']) / 100:.2f}"
    return_url = (
        f"{public_url()}{return_path}"
        f"?billing=success&order={urllib.parse.quote(order_id)}"
    )
    payload = {
        "amount": {"value": amount_value, "currency": CURRENCY},
        "confirmation": {"type": "redirect", "return_url": return_url},
        "capture": True,
        "description": f"ФинХелл: {product['title']}"[:128],
        "metadata": {
            "order_id": order_id,
            "user_id": user_id,
            "product_id": product["id"],
            "product_kind": product["kind"],
        },
    }
    return _yookassa_request(
        "POST",
        "/payments",
        payload,
        idempotence_key=order_id,
    )


def fetch_yookassa_payment(payment_id: str) -> Dict[str, Any]:
    value = str(payment_id or "")
    if not PAYMENT_ID_RE.fullmatch(value):
        raise PaymentVerificationError("Некорректный id платежа ЮKassa.")
    return _yookassa_request(
        "GET",
        f"/payments/{urllib.parse.quote(value, safe='')}",
    )


def handle_yookassa_webhook(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Обрабатывает уведомление ЮKassa.

    ЮKassa не подписывает вебхуки, поэтому статус и сумма перепроверяются
    отдельным запросом к API. Это защищает от подделки уведомления.
    """

    if payment_provider() != "yookassa":
        raise PaymentProviderError("ЮKassa не настроена.")
    event = str(payload.get("event") or "")
    obj = payload.get("object") or {}
    if not isinstance(obj, dict):
        raise PaymentVerificationError("Некорректное уведомление ЮKassa.")
    payment_id = str(obj.get("id") or "")
    metadata = obj.get("metadata") or {}
    order_id = str(metadata.get("order_id") or "") if isinstance(metadata, dict) else ""
    if not PAYMENT_ID_RE.fullmatch(payment_id):
        raise PaymentVerificationError("В уведомлении нет корректного id платежа.")

    if event not in {"payment.succeeded", "payment.canceled"}:
        return {"status": "ignored", "event": event}

    if not order_id:
        raise PaymentVerificationError("В платеже нет order_id.")
    # Статус и метаданные перепроверяются через API ЮKassa и для отмены:
    # поддельное уведомление не должно отменять чужой заказ.
    payment = fetch_yookassa_payment(payment_id)
    if str(payment.get("id") or "") != payment_id:
        raise PaymentVerificationError("ЮKassa вернула другой платёж.")
    payment_metadata = payment.get("metadata") or {}
    if not isinstance(payment_metadata, dict) or str(
        payment_metadata.get("order_id") or ""
    ) != order_id:
        raise PaymentVerificationError("order_id не совпадает с платежом.")

    if event == "payment.canceled":
        if str(payment.get("status") or "") != "canceled":
            raise PaymentVerificationError("Платёж не отменён в ЮKassa.")
        _mark_canceled(order_id, "yookassa")
        return {"status": "ok", "event": event}

    if str(payment.get("status") or "") != "succeeded" or not payment.get("paid"):
        raise PaymentVerificationError("Платёж ещё не подтверждён ЮKassa.")
    result = _fulfill_order(
        order_id,
        provider_payment_id=payment_id,
        source="yookassa",
        provider_payload=payment,
    )
    return {"status": "ok", "event": event, "order": result}


# ---------------------------------------------------------------------------
# Реклама и партнёрские предложения
# ---------------------------------------------------------------------------

def _offers() -> List[Dict[str, Any]]:
    raw = _env("FINHELL_PARTNER_OFFERS_JSON")
    if raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if isinstance(parsed, list):
            offers: List[Dict[str, Any]] = []
            for index, item in enumerate(parsed[:12]):
                if not isinstance(item, dict):
                    continue
                url = str(item.get("url") or "").strip()
                if not url.startswith(("http://", "https://")):
                    continue
                offers.append(
                    {
                        "id": str(item.get("id") or f"offer_{index}")[:80],
                        "tag": str(item.get("tag") or "Предложение")[:40],
                        "title": str(item.get("title") or "Партнёр")[:120],
                        "subtitle": str(item.get("subtitle") or "")[:200],
                        "url": url[:1000],
                        "affiliate": bool(item.get("affiliate", True)),
                    }
                )
            return offers
    return [dict(item) for item in DEFAULT_OFFERS]


def monetization_payload() -> Dict[str, Any]:
    ads_enabled = _env("FINHELL_ADS_ENABLED", "1") not in {"0", "false", "no"}
    client = _env("FINHELL_ADSENSE_CLIENT")
    offers = _offers()
    return {
        "ads": {
            "enabled": ads_enabled,
            "mode": "adsense" if client else "placeholder",
            "adsense_client": client,
            "slots": {
                "top": _env("FINHELL_ADSENSE_SLOT_TOP"),
                "bottom": _env("FINHELL_ADSENSE_SLOT_BOTTOM"),
            },
        },
        "offers": offers,
        "disclosure": (
            "Партнёрские ссылки: мы можем получать вознаграждение за переходы "
            "и оформление продуктов. Это не влияет на расчёты."
            if any(offer.get("affiliate") for offer in offers)
            else "Ссылки ведут на официальные сайты банков и брокеров."
        ),
        "premium_benefits": list(PREMIUM_BENEFITS),
    }

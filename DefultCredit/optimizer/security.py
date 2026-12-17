"""Средства защиты HTTP-слоя ФинХелл.

Модуль не хранит пользовательских данных и не зависит от бизнес-логики:

* ограничение частоты запросов (in-memory, по IP и по пользователю);
* ограничение размера тела запроса;
* защитные HTTP-заголовки и Content-Security-Policy;
* определение реального IP клиента за локальным прокси.

Все лимиты можно отключить переменной ``FINHELL_RATE_LIMIT_ENABLED=0``
(используется тестами). Значения лимитов читаются из окружения при импорте.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import os
import threading
import time
from collections import deque
from typing import Deque, Dict, List, Optional

from fastapi import HTTPException, Request

_CSP_HTML_BASE = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

CSP_HTML = _CSP_HTML_BASE

# Если на веб-страницах включён Google AdSense (FINHELL_ADSENSE_CLIENT),
# разрешаем только его домены; по умолчанию политика остаётся строгой.
_CSP_HTML_ADSENSE = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://pagead2.googlesyndication.com "
    "https://googleads.g.doubleclick.net https://tpc.googlesyndication.com "
    "https://www.googletagservices.com; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: https://pagead2.googlesyndication.com "
    "https://googleads.g.doubleclick.net https://tpc.googlesyndication.com; "
    "font-src 'self'; "
    "connect-src 'self' https://pagead2.googlesyndication.com "
    "https://googleads.g.doubleclick.net https://tpc.googlesyndication.com; "
    "frame-src https://googleads.g.doubleclick.net "
    "https://tpc.googlesyndication.com; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def html_csp() -> str:
    if os.getenv("FINHELL_ADSENSE_CLIENT", "").strip():
        return _CSP_HTML_ADSENSE
    return _CSP_HTML_BASE

# Swagger UI и ReDoc подгружают скрипты/стили с CDN. Отдельная политика
# нужна только для страниц документации, чтобы не ослаблять CSP приложения.
CSP_DOCS = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://cdn.jsdelivr.net https://fastapi.tiangolo.com; "
    "font-src 'self' data: https://cdn.jsdelivr.net; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

BASE_SECURITY_HEADERS = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (
        b"permissions-policy",
        b"geolocation=(), microphone=(), camera=(), payment=()",
    ),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"x-permitted-cross-domain-policies", b"none"),
)


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw not in {"0", "false", "no", "off"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    try:
        value = int(raw) if raw else int(default)
    except ValueError:
        value = int(default)
    return max(minimum, value)


def rate_limits_enabled() -> bool:
    """Лимиты включены по умолчанию; тесты выключают их через окружение."""

    return _env_flag("FINHELL_RATE_LIMIT_ENABLED", True)


def trust_proxy() -> bool:
    """Доверять ли ``X-Forwarded-For`` от локального прокси.

    Заголовок принимается только если TCP-соединение пришло с loopback,
    поэтому клиенты локальной сети не могут подделать свой IP.
    """

    return _env_flag("FINHELL_TRUST_PROXY", True)


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    if _is_loopback(peer) and trust_proxy():
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            first = forwarded.split(",", 1)[0].strip()
            if first:
                return first[:64]
    return peer


class RateLimiter:
    """Скользящее окно запросов в памяти процесса.

    Ключи ограничены по количеству, чтобы поток уникальных IP не мог
    бесконечно расходовать память. При переполнении самые старые окна
    удаляются.
    """

    MAX_KEYS = 20_000

    def __init__(self, name: str, limit: int, window_seconds: float) -> None:
        self.name = name
        self.limit = max(1, int(limit))
        self.window = max(1.0, float(window_seconds))
        self._events: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()
        self._hits = 0

    def _prune_locked(self, key: str, now: float) -> Deque[float]:
        events = self._events.get(key)
        if events is None:
            events = deque()
            self._events[key] = events
        cutoff = now - self.window
        while events and events[0] <= cutoff:
            events.popleft()
        return events

    def _cleanup_locked(self, now: float) -> None:
        if self._hits % 2048:
            return
        cutoff = now - self.window
        empty: List[str] = []
        for key, events in self._events.items():
            while events and events[0] <= cutoff:
                events.popleft()
            if not events:
                empty.append(key)
        for key in empty:
            self._events.pop(key, None)
        overflow = len(self._events) - self.MAX_KEYS
        if overflow > 0:
            for key in list(self._events.keys())[:overflow]:
                self._events.pop(key, None)

    def retry_after(self, key: str) -> int:
        """Сколько секунд ждать, не увеличивая счётчик (0 — можно)."""

        now = time.monotonic()
        with self._lock:
            events = self._prune_locked(key, now)
            if len(events) < self.limit:
                if not events:
                    self._events.pop(key, None)
                return 0
            return max(1, math.ceil(events[0] + self.window - now))

    def hit(self, key: str, cost: int = 1) -> int:
        """Учитывает запрос. Возвращает Retry-After или 0, если можно."""

        cost = max(1, int(cost))
        now = time.monotonic()
        with self._lock:
            self._hits += 1
            self._cleanup_locked(now)
            events = self._prune_locked(key, now)
            if len(events) + cost > self.limit:
                retry = (
                    max(1, math.ceil(events[0] + self.window - now))
                    if events
                    else 1
                )
                if not events:
                    self._events.pop(key, None)
                return retry
            events.extend([now] * cost)
            return 0

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)

    def reset_all(self) -> None:
        with self._lock:
            self._events.clear()
            self._hits = 0

    def size(self) -> int:
        with self._lock:
            return len(self._events)


# Лимиты подобраны так, чтобы обычный клиент их не замечал, но скриптовый
# перебор и спам упирались в 429.
REGISTER_IP = RateLimiter(
    "register-ip",
    _env_int("FINHELL_RATE_LIMIT_REGISTER_PER_HOUR", 10),
    3600,
)
LOGIN_IP = RateLimiter(
    "login-ip",
    _env_int("FINHELL_RATE_LIMIT_LOGIN_PER_15MIN", 30),
    900,
)
LOGIN_ACCOUNT = RateLimiter(
    "login-account",
    _env_int("FINHELL_RATE_LIMIT_LOGIN_FAILURES", 8),
    900,
)
AD_USER = RateLimiter("ad-user", 60, 60)
CHECKOUT_USER = RateLimiter(
    "checkout-user",
    _env_int("FINHELL_RATE_LIMIT_CHECKOUT_PER_MIN", 10),
    60,
)
DEMO_IP = RateLimiter("demo-ip", 30, 60)
OPTIMIZE_USER = RateLimiter(
    "optimize-user",
    _env_int("FINHELL_RATE_LIMIT_OPTIMIZE_PER_MIN", 30),
    60,
)
ASYNC_USER = RateLimiter(
    "async-user",
    _env_int("FINHELL_RATE_LIMIT_ASYNC_PER_MIN", 10),
    60,
)
AI_USER = RateLimiter(
    "ai-user",
    _env_int("FINHELL_RATE_LIMIT_AI_PER_MIN", 30),
    60,
)
PUBLIC_IP = RateLimiter("public-ip", 120, 60)
MACRO_IP = RateLimiter("macro-ip", 60, 60)
MACRO_REFRESH_IP = RateLimiter(
    "macro-refresh-ip",
    _env_int("FINHELL_RATE_LIMIT_REFRESH_PER_MIN", 6),
    60,
)
WEBHOOK_IP = RateLimiter("webhook-ip", 120, 60)

_ALL_LIMITERS = (
    REGISTER_IP,
    LOGIN_IP,
    LOGIN_ACCOUNT,
    AD_USER,
    CHECKOUT_USER,
    DEMO_IP,
    OPTIMIZE_USER,
    ASYNC_USER,
    AI_USER,
    PUBLIC_IP,
    MACRO_IP,
    MACRO_REFRESH_IP,
    WEBHOOK_IP,
)


def reset_rate_limits() -> None:
    """Сбрасывает все окна (тесты и ручная диагностика)."""

    for limiter in _ALL_LIMITERS:
        limiter.reset_all()


def _rate_limit_error(retry_after: int) -> HTTPException:
    seconds = max(1, int(retry_after))
    return HTTPException(
        status_code=429,
        detail={
            "code": "rate_limited",
            "message": "Слишком много запросов. Попробуйте немного позже.",
            "retry_after_seconds": seconds,
        },
        headers={"Retry-After": str(seconds)},
    )


def enforce(limiter: RateLimiter, key: str, cost: int = 1) -> None:
    """Учитывает запрос и бросает 429, если лимит исчерпан."""

    if not rate_limits_enabled():
        return
    retry = limiter.hit(key, cost=cost)
    if retry:
        raise _rate_limit_error(retry)


def ensure_not_limited(limiter: RateLimiter, key: str) -> None:
    """Проверяет лимит, не увеличивая счётчик."""

    if not rate_limits_enabled():
        return
    retry = limiter.retry_after(key)
    if retry:
        raise _rate_limit_error(retry)


def hit(limiter: RateLimiter, key: str) -> None:
    """Учитывает событие (например, неудачный вход), но не проверяет лимит."""

    if not rate_limits_enabled():
        return
    limiter.hit(key)


def reset(limiter: RateLimiter, key: str) -> None:
    limiter.reset(key)


def register_ip_key(request: Request) -> str:
    return f"register:{client_ip(request)}"


def login_ip_key(request: Request) -> str:
    return f"login:{client_ip(request)}"


def login_account_key(request: Request, email: str) -> str:
    normalized = (email or "").strip().lower()[:254]
    return f"login-account:{client_ip(request)}:{normalized}"


def user_key(scope: str, user_id: str) -> str:
    return f"{scope}:{user_id}"


def ip_key(scope: str, request: Request) -> str:
    return f"{scope}:{client_ip(request)}"


class SecurityHeadersMiddleware:
    """Добавляет защитные заголовки и убирает ``Server`` из ответов."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        hsts = _env_flag("FINHELL_HSTS", False)

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = [
                    (name, value)
                    for name, value in message.get("headers", [])
                    if name.lower() != b"server"
                ]
                existing = {name.lower() for name, _value in headers}
                content_type = b""
                for name, value in headers:
                    if name.lower() == b"content-type":
                        content_type = value.lower()
                        break

                def add(name: bytes, value: bytes) -> None:
                    if name not in existing:
                        headers.append((name, value))
                        existing.add(name)

                for name, value in BASE_SECURITY_HEADERS:
                    add(name, value)
                if b"text/html" in content_type:
                    is_docs = path == "/redoc" or path.startswith("/docs")
                    csp = CSP_DOCS if is_docs else html_csp()
                    add(b"content-security-policy", csp.encode("ascii"))
                if hsts:
                    add(
                        b"strict-transport-security",
                        b"max-age=31536000; includeSubDomains",
                    )
                if path.startswith("/api/"):
                    # Токены, баланс, заказы и результаты расчётов не должны
                    # попадать в кеш браузера или промежуточного прокси.
                    add(b"cache-control", b"no-store")
                    add(b"pragma", b"no-cache")
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


class _BodyTooLarge(HTTPException):
    """Сигнал превышения размера тела при чтении chunked-запроса.

    Наследуется от HTTPException: FastAPI пробрасывает такие исключения из
    ``receive`` без подмены на общий 400, поэтому клиент получает 413.
    """

    def __init__(self, max_bytes: int) -> None:
        super().__init__(
            status_code=413,
            detail={
                "code": "request_too_large",
                "message": "Слишком большое тело запроса.",
                "max_bytes": int(max_bytes),
            },
        )


class BodySizeLimitMiddleware:
    """Отклоняет запросы больше ``FINHELL_MAX_BODY_BYTES`` (1 МиБ)."""

    # Небольшой перебор по размеру дочитываем перед ответом 413, иначе
    # ранний разрыв соединения может оборвать отправку ответа клиенту.
    DRAIN_FACTOR = 8
    DRAIN_TIMEOUT_SECONDS = 5.0

    def __init__(self, app, max_bytes: Optional[int] = None) -> None:
        self.app = app
        self.max_bytes = int(
            max_bytes
            if max_bytes is not None
            else _env_int("FINHELL_MAX_BODY_BYTES", 1024 * 1024, minimum=1)
        )

    async def _drain(self, receive, length: int) -> None:
        remaining = max(0, int(length))
        while remaining > 0:
            try:
                message = await asyncio.wait_for(
                    receive(), timeout=self.DRAIN_TIMEOUT_SECONDS
                )
            except Exception:  # noqa: BLE001 — таймаут или обрыв клиента
                return
            if message["type"] != "http.request":
                return
            remaining -= len(message.get("body", b""))
            if not message.get("more_body", False):
                return

    async def _reject(self, send) -> None:
        body = json.dumps(
            {
                "detail": {
                    "code": "request_too_large",
                    "message": "Слишком большое тело запроса.",
                    "max_bytes": self.max_bytes,
                }
            },
            ensure_ascii=False,
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for name, value in scope.get("headers", []):
            if name.lower() != b"content-length":
                continue
            try:
                length = int(value)
            except ValueError:
                await self._reject(send)
                return
            if length > self.max_bytes:
                if length <= self.max_bytes * self.DRAIN_FACTOR:
                    await self._drain(receive, length)
                await self._reject(send)
                return
            break

        received = 0
        response_started = False

        async def send_wrapper(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        async def receive_wrapper():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _BodyTooLarge(self.max_bytes)
            return message

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except _BodyTooLarge:
            if response_started:
                raise
            await self._reject(send)

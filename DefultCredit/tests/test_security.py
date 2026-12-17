"""Тесты защиты HTTP-слоя: лимиты, заголовки, отзыв токенов, вебхуки."""

from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
import uuid
from unittest import mock

if "FINHELL_DB_PATH" not in os.environ:
    _TEMP_DIR = tempfile.TemporaryDirectory()
    os.environ["FINHELL_DB_PATH"] = os.path.join(_TEMP_DIR.name, "security-test.db")
    os.environ["FINHELL_AUTH_SECRET"] = "finhell-test-secret-0123456789abcdef"
    os.environ["FINHELL_PBKDF2_ITERATIONS"] = "1000"
os.environ.setdefault("FINHELL_RATE_LIMIT_ENABLED", "0")

from fastapi import FastAPI  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.requests import Request  # noqa: E402

from DefultCredit.optimizer import ai  # noqa: E402
from DefultCredit.optimizer import auth as auth_service  # noqa: E402
from DefultCredit.optimizer import billing  # noqa: E402
from DefultCredit.optimizer import jobs as jobs_module  # noqa: E402
from DefultCredit.optimizer import security  # noqa: E402
from DefultCredit.optimizer.models import OptimizeRequest  # noqa: E402
from DefultCredit.optimizer.security import (  # noqa: E402
    BodySizeLimitMiddleware,
    RateLimiter,
    SecurityHeadersMiddleware,
)
from DefultCredit.simulator import app  # noqa: E402


def unique_email() -> str:
    return f"security-{uuid.uuid4().hex[:12]}@example.com"


class SecurityHeadersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = TestClient(app)

    def test_health_has_security_headers(self) -> None:
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["x-frame-options"], "DENY")
        self.assertEqual(response.headers["referrer-policy"], "no-referrer")
        self.assertIn("geolocation=()", response.headers["permissions-policy"])
        self.assertEqual(
            response.headers["cross-origin-opener-policy"], "same-origin"
        )
        self.assertNotIn("server", response.headers)

    def test_api_responses_are_not_cached(self) -> None:
        response = self.client.get("/api/v2/health")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertIn("no-cache", response.headers["pragma"])

    def test_html_pages_get_csp(self) -> None:
        response = self.client.get("/optimizer")
        self.assertEqual(response.status_code, 200, response.text)
        csp = response.headers.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertNotIn("googlesyndication", csp)

    def test_html_csp_allows_adsense_only_when_configured(self) -> None:
        with mock.patch.dict(
            os.environ, {"FINHELL_ADSENSE_CLIENT": "ca-pub-123"}, clear=False
        ):
            response = self.client.get("/optimizer")
        self.assertEqual(response.status_code, 200, response.text)
        csp = response.headers["content-security-policy"]
        self.assertIn("https://pagead2.googlesyndication.com", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertNotIn("default-src *", csp)

    def test_docs_csp_allows_only_docs_cdn(self) -> None:
        response = self.client.get("/docs")
        self.assertEqual(response.status_code, 200, response.text)
        csp = response.headers.get("content-security-policy", "")
        self.assertIn("https://cdn.jsdelivr.net", csp)
        self.assertIn("frame-ancestors 'none'", csp)

    def test_server_header_is_removed(self) -> None:
        mini = FastAPI()

        @mini.get("/")
        def root():
            return JSONResponse({"ok": True}, headers={"Server": "leaky"})

        mini.add_middleware(SecurityHeadersMiddleware)
        response = TestClient(mini).get("/")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("server", response.headers)


class BodySizeLimitTests(unittest.TestCase):
    def setUp(self) -> None:
        mini = FastAPI()

        @mini.post("/echo")
        async def echo(payload: dict):
            return payload

        mini.add_middleware(BodySizeLimitMiddleware, max_bytes=128)
        self.client = TestClient(mini)

    def test_small_body_is_allowed(self) -> None:
        response = self.client.post("/echo", json={"ok": True})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"ok": True})

    def test_large_content_length_is_rejected(self) -> None:
        response = self.client.post(
            "/echo",
            content=b'{"value":"' + b"x" * 300 + b'"}',
            headers={"content-type": "application/json"},
        )
        self.assertEqual(response.status_code, 413, response.text)
        self.assertEqual(
            response.json()["detail"]["code"], "request_too_large"
        )

    def test_large_chunked_body_is_rejected(self) -> None:
        def chunks():
            yield b'{"value":"'
            yield b"x" * 200
            yield b'"}'

        response = self.client.post(
            "/echo",
            content=chunks(),
            headers={"content-type": "application/json"},
        )
        self.assertEqual(response.status_code, 413, response.text)
        self.assertEqual(
            response.json()["detail"]["code"], "request_too_large"
        )


class RateLimiterTests(unittest.TestCase):
    def test_sliding_window_and_reset(self) -> None:
        limiter = RateLimiter("unit", limit=2, window_seconds=60)
        self.assertEqual(limiter.hit("a"), 0)
        self.assertEqual(limiter.hit("a"), 0)
        retry = limiter.hit("a")
        self.assertGreaterEqual(retry, 1)
        self.assertGreaterEqual(limiter.retry_after("a"), 1)
        self.assertEqual(limiter.hit("b"), 0)
        limiter.reset("a")
        self.assertEqual(limiter.retry_after("a"), 0)
        self.assertEqual(limiter.hit("a"), 0)

    def test_retry_after_does_not_consume(self) -> None:
        limiter = RateLimiter("unit", limit=1, window_seconds=60)
        self.assertEqual(limiter.hit("a"), 0)
        self.assertGreater(limiter.retry_after("a"), 0)
        self.assertGreater(limiter.retry_after("a"), 0)
        limiter.reset("a")
        self.assertEqual(limiter.hit("a"), 0)

    def test_client_ip_only_trusts_forwarded_from_loopback(self) -> None:
        def make_request(peer: str, forwarded: str | None = None) -> Request:
            headers = []
            if forwarded is not None:
                headers.append((b"x-forwarded-for", forwarded.encode("ascii")))
            scope = {
                "type": "http",
                "client": (peer, 12345),
                "headers": headers,
                "method": "GET",
                "path": "/",
                "query_string": b"",
                "server": ("test", 80),
                "scheme": "http",
                "http_version": "1.1",
                "root_path": "",
            }
            return Request(scope)

        with mock.patch.dict(os.environ, {"FINHELL_TRUST_PROXY": "1"}):
            self.assertEqual(
                security.client_ip(
                    make_request("127.0.0.1", "203.0.113.7, 127.0.0.1")
                ),
                "203.0.113.7",
            )
            self.assertEqual(
                security.client_ip(
                    make_request("192.168.1.50", "203.0.113.7")
                ),
                "192.168.1.50",
            )
        with mock.patch.dict(os.environ, {"FINHELL_TRUST_PROXY": "0"}):
            self.assertEqual(
                security.client_ip(
                    make_request("127.0.0.1", "203.0.113.7")
                ),
                "127.0.0.1",
            )


class AuthHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = TestClient(app)

    def register(self) -> tuple[dict, str]:
        email = unique_email()
        response = self.client.post(
            "/api/v2/auth/register",
            json={"email": email, "password": "password123", "name": "Тест"},
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response.json(), email

    def auth_headers(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def test_short_secret_is_rejected(self) -> None:
        auth_service.reset_cache()
        try:
            with mock.patch.dict(
                os.environ, {"FINHELL_AUTH_SECRET": "too-short"}, clear=False
            ):
                with self.assertRaises(RuntimeError) as context:
                    auth_service._secret()
                self.assertIn("слишком короткий", str(context.exception))
        finally:
            auth_service.reset_cache()

    def test_oversized_token_is_rejected(self) -> None:
        response = self.client.get(
            "/api/v2/auth/me",
            headers={"Authorization": "Bearer " + "a" * 5000},
        )
        self.assertEqual(response.status_code, 401, response.text)

    def test_logout_revokes_existing_token(self) -> None:
        payload, email = self.register()
        token = payload["token"]
        self.assertEqual(
            self.client.get(
                "/api/v2/auth/me", headers=self.auth_headers(token)
            ).status_code,
            200,
        )
        logout = self.client.post(
            "/api/v2/auth/logout",
            headers=self.auth_headers(token),
        )
        self.assertEqual(logout.status_code, 200, logout.text)
        self.assertEqual(logout.json()["status"], "ok")

        me = self.client.get(
            "/api/v2/auth/me", headers=self.auth_headers(token)
        )
        self.assertEqual(me.status_code, 401, me.text)
        self.assertIn("отозван", me.json()["detail"].lower())

        login = self.client.post(
            "/api/v2/auth/login",
            json={"email": email, "password": "password123"},
        )
        self.assertEqual(login.status_code, 200, login.text)
        new_token = login.json()["token"]
        self.assertNotEqual(new_token, token)
        self.assertEqual(
            self.client.get(
                "/api/v2/auth/me", headers=self.auth_headers(new_token)
            ).status_code,
            200,
        )

    def test_login_failures_are_rate_limited(self) -> None:
        _payload, email = self.register()
        previous = security.LOGIN_ACCOUNT.limit
        security.LOGIN_ACCOUNT.limit = 2
        security.reset_rate_limits()
        try:
            with mock.patch.dict(
                os.environ, {"FINHELL_RATE_LIMIT_ENABLED": "1"}, clear=False
            ):
                for _ in range(2):
                    wrong = self.client.post(
                        "/api/v2/auth/login",
                        json={"email": email, "password": "wrong-password"},
                    )
                    self.assertEqual(wrong.status_code, 401, wrong.text)
                blocked = self.client.post(
                    "/api/v2/auth/login",
                    json={"email": email, "password": "wrong-password"},
                )
                self.assertEqual(blocked.status_code, 429, blocked.text)
                self.assertEqual(
                    blocked.json()["detail"]["code"], "rate_limited"
                )
                self.assertGreaterEqual(int(blocked.headers["retry-after"]), 1)
        finally:
            security.LOGIN_ACCOUNT.limit = previous
            security.reset_rate_limits()

    def test_successful_login_clears_account_failures(self) -> None:
        _payload, email = self.register()
        previous = security.LOGIN_ACCOUNT.limit
        security.LOGIN_ACCOUNT.limit = 2
        security.reset_rate_limits()
        try:
            with mock.patch.dict(
                os.environ, {"FINHELL_RATE_LIMIT_ENABLED": "1"}, clear=False
            ):
                wrong = self.client.post(
                    "/api/v2/auth/login",
                    json={"email": email, "password": "wrong-password"},
                )
                self.assertEqual(wrong.status_code, 401)
                good = self.client.post(
                    "/api/v2/auth/login",
                    json={"email": email, "password": "password123"},
                )
                self.assertEqual(good.status_code, 200, good.text)
                for _ in range(2):
                    wrong = self.client.post(
                        "/api/v2/auth/login",
                        json={"email": email, "password": "wrong-password"},
                    )
                    self.assertEqual(wrong.status_code, 401)
        finally:
            security.LOGIN_ACCOUNT.limit = previous
            security.reset_rate_limits()

    def test_register_is_rate_limited(self) -> None:
        previous = security.REGISTER_IP.limit
        security.REGISTER_IP.limit = 1
        security.reset_rate_limits()
        try:
            with mock.patch.dict(
                os.environ, {"FINHELL_RATE_LIMIT_ENABLED": "1"}, clear=False
            ):
                first = self.client.post(
                    "/api/v2/auth/register",
                    json={"email": unique_email(), "password": "password123"},
                )
                self.assertEqual(first.status_code, 201, first.text)
                second = self.client.post(
                    "/api/v2/auth/register",
                    json={"email": unique_email(), "password": "password123"},
                )
                self.assertEqual(second.status_code, 429, second.text)
                self.assertEqual(
                    second.json()["detail"]["code"], "rate_limited"
                )
        finally:
            security.REGISTER_IP.limit = previous
            security.reset_rate_limits()


class BillingSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = TestClient(app)

    def register(self) -> tuple[dict, str]:
        email = unique_email()
        response = self.client.post(
            "/api/v2/auth/register",
            json={"email": email, "password": "password123", "name": "Тест"},
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response.json(), email

    def checkout(self, token: str) -> dict:
        response = self.client.post(
            "/api/v2/billing/checkout",
            json={"product_id": "tokens_50", "return_path": "/optimizer"},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_forged_cancel_requires_provider_verification(self) -> None:
        payload, _email = self.register()
        order = self.checkout(payload["token"])
        env = {
            "FINHELL_PAYMENT_PROVIDER": "yookassa",
            "FINHELL_YOOKASSA_SHOP_ID": "test-shop",
            "FINHELL_YOOKASSA_SECRET_KEY": "test-key",
        }
        notification = {
            "type": "notification",
            "event": "payment.canceled",
            "object": {
                "id": "pay_cancel_1",
                "metadata": {"order_id": order["id"]},
            },
        }
        forged_payment = {
            "id": "pay_cancel_1",
            "status": "canceled",
            "paid": False,
            "metadata": {"order_id": "ord_other"},
        }
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            billing,
            "fetch_yookassa_payment",
            return_value=forged_payment,
        ):
            forged = self.client.post(
                "/api/v2/billing/webhook/yookassa",
                json=notification,
            )
        self.assertEqual(forged.status_code, 400, forged.text)
        self.assertEqual(
            billing.get_order(payload["user"]["id"], order["id"])["status"],
            "pending",
        )

        valid_payment = {
            "id": "pay_cancel_1",
            "status": "canceled",
            "paid": False,
            "metadata": {"order_id": order["id"]},
        }
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            billing,
            "fetch_yookassa_payment",
            return_value=valid_payment,
        ):
            valid = self.client.post(
                "/api/v2/billing/webhook/yookassa",
                json=notification,
            )
        self.assertEqual(valid.status_code, 200, valid.text)
        self.assertEqual(valid.json()["status"], "ok")
        self.assertEqual(
            billing.get_order(payload["user"]["id"], order["id"])["status"],
            "canceled",
        )

    def test_pending_order_limit(self) -> None:
        payload, _email = self.register()
        with mock.patch.dict(
            os.environ, {"FINHELL_MAX_PENDING_ORDERS": "2"}, clear=False
        ):
            self.checkout(payload["token"])
            self.checkout(payload["token"])
            blocked = self.client.post(
                "/api/v2/billing/checkout",
                json={"product_id": "tokens_50"},
                headers={"Authorization": f"Bearer {payload['token']}"},
            )
        self.assertEqual(blocked.status_code, 429, blocked.text)
        self.assertEqual(blocked.headers.get("retry-after"), "60")


class ErrorLeakTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = TestClient(app)

    def test_payment_provider_error_is_generic(self) -> None:
        response = self.client.post(
            "/api/v2/auth/register",
            json={
                "email": unique_email(),
                "password": "password123",
                "name": "Тест",
            },
        )
        self.assertEqual(response.status_code, 201, response.text)
        token = response.json()["token"]
        with mock.patch.object(
            billing,
            "create_checkout",
            side_effect=billing.PaymentProviderError("secret provider detail"),
        ):
            checkout = self.client.post(
                "/api/v2/billing/checkout",
                json={"product_id": "tokens_50"},
                headers={"Authorization": f"Bearer {token}"},
            )
        self.assertEqual(checkout.status_code, 502, checkout.text)
        self.assertNotIn("secret provider detail", checkout.text)
        self.assertIn("Платёжный провайдер недоступен", checkout.text)

    def test_ai_stream_errors_are_sanitized(self) -> None:
        with mock.patch.object(
            ai, "explain", side_effect=RuntimeError("secret detail")
        ):
            joined = "\n".join(ai.stream_explanation(context_id="ctx_missing"))
        self.assertNotIn("secret detail", joined)
        self.assertIn("Внутренняя ошибка AI-сервиса", joined)

        with mock.patch.object(
            ai, "explain", side_effect=ValueError("Контекст не найден.")
        ):
            joined = "\n".join(ai.stream_explanation(context_id="ctx_missing"))
        self.assertIn("Контекст не найден.", joined)


class JobQueueSecurityTests(unittest.TestCase):
    def test_job_error_is_sanitized(self) -> None:
        manager = jobs_module.JobManager(max_workers=1)
        with mock.patch.object(
            jobs_module,
            "run_optimization",
            side_effect=RuntimeError("secret internal detail"),
        ), mock.patch.object(jobs_module.auth_service, "refund_tokens") as refund:
            job_id = manager.submit(
                OptimizeRequest(), user_id="usr_err", charged_tokens=1
            )
            status = None
            for _ in range(200):
                status = manager.get(job_id, user_id="usr_err")
                if status is not None and status.status == "error":
                    break
                time.sleep(0.01)
        manager._executor.shutdown(wait=True)
        self.assertIsNotNone(status)
        self.assertEqual(status.status, "error")
        self.assertEqual(status.message, "Ошибка расчёта")
        self.assertNotIn("secret internal detail", status.error or "")
        self.assertIn("Внутренняя ошибка расчёта", status.error or "")
        refund.assert_called_once()

    def test_active_jobs_per_user_are_capped(self) -> None:
        release = threading.Event()

        def fake_run(_request, progress_callback=None):
            release.wait(timeout=5)
            return None

        manager = jobs_module.JobManager(max_workers=2)
        manager.max_active_per_user = 1
        request = OptimizeRequest()
        with mock.patch.object(
            jobs_module, "run_optimization", side_effect=fake_run
        ):
            first = manager.submit(request, user_id="usr_1", charged_tokens=1)
            self.assertTrue(first)
            with self.assertRaises(jobs_module.JobLimitError):
                manager.submit(request, user_id="usr_1", charged_tokens=1)
            other = manager.submit(request, user_id="usr_2", charged_tokens=1)
            self.assertTrue(other)
        release.set()
        manager._executor.shutdown(wait=True)


if __name__ == "__main__":
    unittest.main()

"""Тесты монетизации: каталог, демо-оплата, Premium и вебхук ЮKassa."""

from __future__ import annotations

import os
import tempfile
import unittest
import uuid
from unittest import mock

if "FINHELL_DB_PATH" not in os.environ:
    _TEMP_DIR = tempfile.TemporaryDirectory()
    os.environ["FINHELL_DB_PATH"] = os.path.join(_TEMP_DIR.name, "billing-test.db")
    os.environ["FINHELL_AUTH_SECRET"] = "finhell-test-secret-0123456789abcdef"
    os.environ["FINHELL_RATE_LIMIT_ENABLED"] = "0"
    os.environ["FINHELL_PBKDF2_ITERATIONS"] = "1000"

os.environ["FINHELL_PAYMENT_PROVIDER"] = "demo"
os.environ["FINHELL_PUBLIC_URL"] = "http://testserver"
os.environ["FINHELL_ADS_ENABLED"] = "1"

from fastapi.testclient import TestClient  # noqa: E402

from DefultCredit.optimizer import auth as auth_service  # noqa: E402
from DefultCredit.optimizer import billing  # noqa: E402
from DefultCredit.simulator import app  # noqa: E402


def unique_email() -> str:
    return f"billing-{uuid.uuid4().hex[:12]}@example.com"


class BillingApiTests(unittest.TestCase):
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

    def headers(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def buy(self, token: str, product_id: str, return_path: str = "/calculators"):
        checkout = self.client.post(
            "/api/v2/billing/checkout",
            json={"product_id": product_id, "return_path": return_path},
            headers=self.headers(token),
        )
        self.assertEqual(checkout.status_code, 200, checkout.text)
        order = checkout.json()
        self.assertTrue(order["demo"])
        self.assertIn("/billing/demo/", order["confirmation_url"])
        demo_token = order["demo_token"]
        completed = self.client.post(
            f"/api/v2/billing/demo/{order['id']}/complete",
            json={"token": demo_token},
        )
        self.assertEqual(completed.status_code, 200, completed.text)
        return order, completed.json()

    def test_catalog_is_public(self) -> None:
        response = self.client.get("/api/v2/billing/catalog")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["provider"], "demo")
        self.assertTrue(body["demo"])
        self.assertEqual(
            {product["kind"] for product in body["products"]},
            {"tokens", "premium"},
        )
        self.assertEqual(len(body["products"]), 5)
        self.assertTrue(body["premium_benefits"])

    def test_checkout_requires_auth(self) -> None:
        response = self.client.post(
            "/api/v2/billing/checkout",
            json={"product_id": "tokens_50"},
        )
        self.assertEqual(response.status_code, 401)

    def test_unknown_product(self) -> None:
        payload, _email = self.register()
        response = self.client.post(
            "/api/v2/billing/checkout",
            json={"product_id": "does_not_exist"},
            headers=self.headers(payload["token"]),
        )
        self.assertEqual(response.status_code, 404, response.text)

    def test_demo_token_pack_flow_is_idempotent(self) -> None:
        payload, _email = self.register()
        token = payload["token"]
        order, completed = self.buy(token, "tokens_50")
        self.assertEqual(completed["status"], "succeeded")
        self.assertEqual(completed["tokens"], 50)
        self.assertFalse(completed["already_credited"])

        info = self.client.get(
            f"/api/v2/billing/demo/{order['id']}/info",
            params={"token": order["demo_token"]},
        )
        self.assertEqual(info.status_code, 200, info.text)
        self.assertEqual(info.json()["amount"], 149.0)
        self.assertEqual(info.json()["title"], "50 токенов")

        repeated = self.client.post(
            f"/api/v2/billing/demo/{order['id']}/complete",
            json={"token": order["demo_token"]},
        )
        self.assertEqual(repeated.status_code, 200, repeated.text)
        self.assertEqual(repeated.json()["tokens"], 50)
        self.assertTrue(repeated.json()["already_credited"])

        status = self.client.get(
            "/api/v2/tokens",
            headers=self.headers(token),
        )
        self.assertEqual(status.status_code, 200, status.text)
        self.assertEqual(status.json()["tokens"], 50)
        self.assertFalse(status.json()["premium"])

        orders = self.client.get(
            "/api/v2/billing/orders",
            headers=self.headers(token),
        )
        self.assertEqual(orders.status_code, 200, orders.text)
        self.assertEqual(len(orders.json()), 1)
        self.assertEqual(orders.json()[0]["status"], "succeeded")

    def test_wrong_demo_token_is_rejected(self) -> None:
        payload, _email = self.register()
        checkout = self.client.post(
            "/api/v2/billing/checkout",
            json={"product_id": "tokens_50"},
            headers=self.headers(payload["token"]),
        )
        self.assertEqual(checkout.status_code, 200, checkout.text)
        order = checkout.json()
        response = self.client.post(
            f"/api/v2/billing/demo/{order['id']}/complete",
            json={"token": "x" * 32},
        )
        self.assertEqual(response.status_code, 403, response.text)

    def test_premium_makes_calculations_free(self) -> None:
        payload, _email = self.register()
        token = payload["token"]
        _order, completed = self.buy(token, "premium_1m", "/optimizer")
        self.assertTrue(completed["premium"])
        self.assertGreaterEqual(completed["premium_days_left"], 29)

        status = self.client.get(
            "/api/v2/tokens",
            headers=self.headers(token),
        )
        self.assertEqual(status.status_code, 200, status.text)
        body = status.json()
        self.assertTrue(body["premium"])
        self.assertEqual(body["effective_calculation_cost"], 0)
        self.assertEqual(body["tokens"], 0)

        request = {
            "profile": {
                "capital": 500_000,
                "monthly": 20_000,
                "horizon_months": 12,
            },
            "options": {"monte_carlo_paths": 100, "max_scenarios": 10},
        }
        response = self.client.post(
            "/api/v2/optimize",
            json=request,
            headers=self.headers(token),
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("risk_profiles", response.json())

        balance = auth_service.token_balance(payload["user"]["id"])
        self.assertEqual(balance, 0)

    def test_yookassa_webhook_verifies_payment(self) -> None:
        payload, _email = self.register()
        checkout = self.client.post(
            "/api/v2/billing/checkout",
            json={"product_id": "tokens_50"},
            headers=self.headers(payload["token"]),
        )
        order = checkout.json()
        payment = {
            "id": "pay_test_123",
            "status": "succeeded",
            "paid": True,
            "amount": {"value": "149.00", "currency": "RUB"},
            "metadata": {"order_id": order["id"]},
        }
        env = {
            "FINHELL_PAYMENT_PROVIDER": "yookassa",
            "FINHELL_YOOKASSA_SHOP_ID": "test-shop",
            "FINHELL_YOOKASSA_SECRET_KEY": "test-key",
        }
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            billing, "fetch_yookassa_payment", return_value=payment
        ):
            response = self.client.post(
                "/api/v2/billing/webhook/yookassa",
                json={
                    "type": "notification",
                    "event": "payment.succeeded",
                    "object": {
                        "id": "pay_test_123",
                        "status": "succeeded",
                        "metadata": {"order_id": order["id"]},
                    },
                },
            )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "ok")

        status = self.client.get(
            "/api/v2/tokens",
            headers=self.headers(payload["token"]),
        )
        self.assertEqual(status.status_code, 200, status.text)
        self.assertEqual(status.json()["tokens"], 50)

    def test_monetization_config(self) -> None:
        response = self.client.get("/api/v2/monetization")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertTrue(body["ads"]["enabled"])
        self.assertEqual(body["ads"]["mode"], "placeholder")
        self.assertGreaterEqual(len(body["offers"]), 3)
        self.assertTrue(body["disclosure"])


if __name__ == "__main__":
    unittest.main()

from base64 import b64encode
from pathlib import Path
from subprocess import PIPE, run
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from app import create_app
from demo import EXCEPTION
from test_demo_api import valid_extract


CASE = f"/api/cases/{EXCEPTION}"
PAY = CASE + "/inspection"
NOTIFY = "/api/payments/alipay/notify"


def provider_fields(order_id, **overrides):
    return {"app_id": "SIM-CHAINSHIFT-APP", "platform_pid": "SIM-CHAINSHIFT-PLATFORM",
            "notify_id": "SIM-NOTICE-1", "out_trade_no": order_id,
            "prepay_id": "SIM-PREPAY-" + order_id, "trade_no": "SIM-TRADE-" + order_id,
            "total_fee": "990.00", "trade_status": "TRADE_SUCCESS", "trade_action": "PAY",
            "notify_type": "trade_status_sync", "sign_type": "RSA2", "charset": "UTF-8",
            "gmt_create": "2026-11-24 15:00:00", "gmt_payment": "2026-11-24 15:01:00",
            "notify_time": "2026-11-24 15:01:01", "notify_action_type": "payByAccountAction",
            "version": "1.0", **overrides}


def generate_provider_key(folder):
    private = folder / "provider.key"
    public = folder / "provider.pub"
    run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private)],
        capture_output=True, check=True, timeout=10)
    run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
        capture_output=True, check=True, timeout=10)
    return private, public


def signed_form(fields, private):
    message = "&".join(f"{key}={fields[key]}" for key in sorted(fields) if key not in ("sign", "sign_type"))
    signature = run(["openssl", "dgst", "-sha256", "-sign", str(private)], input=message.encode("utf-8"),
                    stdout=PIPE, check=True, timeout=10).stdout
    return urlencode({**fields, "sign": b64encode(signature).decode()})


class PaymentNoticeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        holder = TemporaryDirectory()
        cls.addClassCleanup(holder.cleanup)
        cls.private, cls.public = generate_provider_key(Path(holder.name))

    def setUp(self):
        holder = TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)

    def client(self, *, enabled=True):
        options = {"payment_notice_pubkey": self.public} if enabled else {}
        return TestClient(create_app(self.root, "qwen3:8b", valid_extract, **options), base_url="http://127.0.0.1")

    def submitted_order(self, client, *, skip_charge=False, alternate=False):
        draft = client.post(CASE + "/demo/extract", json={}).json()["intake"][0]
        self.assertEqual(client.post(CASE + "/demo/issue", json={"candidate_id": draft["candidate_id"]}).status_code, 200)
        self.assertEqual(client.post(CASE + "/demo/release", json={}).status_code, 409)
        view = client.get(PAY).json()
        quote = view["discovery"]["offers"][1] if alternate else view["quote"]
        self.assertEqual(client.post(PAY + "/authorize",
                                    json={key: quote[key] for key in ("quote_id", "amount_minor")}).status_code, 200)
        gateway = client.app.state.inspection.gateway
        if skip_charge:
            with patch.object(gateway, "charge", return_value=None):
                result = client.post(PAY + "/execute", json={})
        else:
            result = client.post(PAY + "/execute", json={})
        self.assertEqual(result.json()["order"]["status"], "payment_unknown")
        return result.json()["order"]["order_id"]

    @staticmethod
    def notify(client, body):
        return client.post(NOTIFY, content=body, headers={"Content-Type": "application/x-www-form-urlencoded"})

    def test_verified_callback_is_inbox_only_and_replayed_once(self):
        with self.client() as client:
            order = self.submitted_order(client, alternate=True)
            fields = provider_fields(order, total_fee="790.00")
            body = signed_form(fields, self.private)
            self.assertEqual(self.notify(client, body.replace("790.00", "990.00")).status_code, 422)
            self.assertEqual(self.notify(client, body + "&notify_id=SECOND").status_code, 422)
            self.assertEqual(self.notify(client, signed_form(provider_fields(order), self.private))
                             .json()["code"], "NOTICE_SCOPE_MISMATCH")
            first = self.notify(client, body)
            self.assertEqual((first.status_code, first.text), (200, "success"))
            self.assertEqual(self.notify(client, "&".join(reversed(body.split("&")))).text, "success")
            changed = signed_form({**fields, "notify_time": "2026-11-24 15:01:04"}, self.private)
            self.assertEqual(self.notify(client, changed).json()["code"], "NOTICE_ID_CONFLICT")
            saved = client.get(PAY).json()["order"]
            self.assertEqual(saved["status"], "payment_unknown")
            self.assertIsNone(saved["report"])
            self.assertEqual(saved["payment_notice"]["count"], 1)
        with self.client(enabled=False) as reopened:
            self.assertEqual(self.notify(reopened, body).status_code, 404)
            delivered = reopened.post(PAY + "/reconcile", json={}).json()["order"]
            self.assertEqual(delivered["status"], "delivered")
            self.assertEqual(delivered["receipt"]["amount_minor"], 79_000)
            self.assertEqual(delivered["payment_notice"]["count"], 1)

    def test_signed_but_disagreeing_notice_refuses_delivery(self):
        with self.client() as client:
            order = self.submitted_order(client)
            notice = provider_fields(order, trade_no="SIM-TRADE-CONFLICT")
            self.assertEqual(self.notify(client, signed_form(notice, self.private)).status_code, 200)
            result = client.post(PAY + "/reconcile", json={})
            self.assertEqual((result.status_code, result.json()["code"]), (409, "NOTICE_QUERY_CONFLICT"))
            self.assertEqual(client.get(PAY).json()["order"]["status"], "payment_unknown")

    def test_notice_with_absent_query_never_retries_charge(self):
        with self.client() as client:
            order = self.submitted_order(client, skip_charge=True)
            self.assertEqual(self.notify(client, signed_form(provider_fields(order), self.private)).text, "success")
            gateway = client.app.state.inspection.gateway
            with patch.object(gateway, "charge", wraps=gateway.charge) as charge:
                view = client.post(PAY + "/reconcile", json={}).json()["order"]
                charge.assert_not_called()
            self.assertEqual(view["status"], "payment_unknown")
            self.assertIsNone(gateway.query(order))

    def test_independent_query_cannot_clear_two_competing_trusted_claims(self):
        with self.client() as client:
            order = self.submitted_order(client)
            for fields in (provider_fields(order),
                           provider_fields(order, notify_id="SIM-NOTICE-2", trade_no="SIM-OTHER-TRADE")):
                self.assertEqual(self.notify(client, signed_form(fields, self.private)).text, "success")
            result = client.post(PAY + "/reconcile", json={})
            self.assertEqual(result.json()["code"], "NOTICE_QUERY_CONFLICT")
            notice = client.get(PAY).json()["order"]["payment_notice"]
            self.assertEqual(notice, {"count": 2, "trade_no": None, "conflicting_claims": True})

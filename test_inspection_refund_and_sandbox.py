"""Tests for ChainShift-next inspection partial/full refunds, role enforcement, and Alipay RSA2 sandbox status."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from fastapi.testclient import TestClient

from app import create_app
from demo import EXCEPTION


def valid_extract(*_):
    return (
        dict(
            source_ref="warehouse-reinspection.pdf",
            line=4,
            receipt_id="GRN-9202",
            batch="WX7-24B",
            quantity=40,
        ),
        6,
    )


class InspectionRefundAndSandboxTest(unittest.TestCase):
    def _advance_to_delivered_inspection(self, client: TestClient):
        extracted = client.post(f"/api/cases/{EXCEPTION}/demo/extract", json={})
        self.assertEqual(extracted.status_code, 200, extracted.text)
        draft_id = extracted.json()["intake"][0]["candidate_id"]
        issued = client.post(f"/api/cases/{EXCEPTION}/demo/issue", json={"candidate_id": draft_id})
        self.assertEqual(issued.status_code, 200, issued.text)
        blocked = client.post(f"/api/cases/{EXCEPTION}/demo/release", json={})
        self.assertEqual(blocked.status_code, 409)

        quote = client.get(f"/api/cases/{EXCEPTION}/inspection").json()["quote"]
        auth = client.post(
            f"/api/cases/{EXCEPTION}/inspection/authorize",
            json={"quote_id": quote["quote_id"], "amount_minor": quote["amount_minor"]},
        )
        self.assertEqual(auth.status_code, 200, auth.text)
        exe = client.post(f"/api/cases/{EXCEPTION}/inspection/execute", json={})
        self.assertEqual(exe.status_code, 200, exe.text)
        rec = client.post(f"/api/cases/{EXCEPTION}/inspection/reconcile", json={})
        self.assertEqual(rec.status_code, 200, rec.text)
        self.assertEqual(rec.json()["order"]["status"], "delivered")
        return quote

    def test_partial_and_full_refund_idempotency_and_cold_restart(self):
        with tempfile.TemporaryDirectory(prefix="cs-refund-") as tmp:
            app = create_app(data=Path(tmp), extractor=valid_extract, roles=False)
            with TestClient(app, base_url="http://127.0.0.1:8876") as client:
                quote = self._advance_to_delivered_inspection(client)
                total = quote["amount_minor"]

                part = client.post(
                    f"/api/cases/{EXCEPTION}/inspection/refund",
                    json={"request_id": "RF-PART-1", "amount_minor": 30000},
                )
                self.assertEqual(part.status_code, 200, part.text)
                order = part.json()["order"]
                self.assertEqual(order["status"], "delivered")
                self.assertEqual(order["refunded_amount_minor"], 30000)

                retry = client.post(
                    f"/api/cases/{EXCEPTION}/inspection/refund",
                    json={"request_id": "RF-PART-1", "amount_minor": 30000},
                )
                self.assertEqual(retry.status_code, 200)
                self.assertEqual(retry.json()["order"]["refunded_amount_minor"], 30000)

                conflict = client.post(
                    f"/api/cases/{EXCEPTION}/inspection/refund",
                    json={"request_id": "RF-PART-1", "amount_minor": 20000},
                )
                self.assertEqual(conflict.status_code, 409)

                over = client.post(
                    f"/api/cases/{EXCEPTION}/inspection/refund",
                    json={"request_id": "RF-OVER", "amount_minor": total},
                )
                self.assertEqual(over.status_code, 409)

                remaining = total - 30000
                full = client.post(
                    f"/api/cases/{EXCEPTION}/inspection/refund",
                    json={"request_id": "RF-REST-2", "amount_minor": remaining},
                )
                self.assertEqual(full.status_code, 200, full.text)
                self.assertEqual(full.json()["order"]["status"], "refunded")
                self.assertEqual(full.json()["order"]["refunded_amount_minor"], total)
                self.assertTrue(full.json()["order"]["entitlement_revoked"])

                dl = client.get(f"/api/cases/{EXCEPTION}/inspection/report")
                self.assertEqual(dl.status_code, 409)
                self.assertEqual(dl.json()["code"], "LAB_REPORT_REVOKED")

            app2 = create_app(data=Path(tmp), extractor=valid_extract, roles=False)
            with TestClient(app2, base_url="http://127.0.0.1:8876") as client2:
                read = client2.get(f"/api/cases/{EXCEPTION}/inspection").json()["order"]
                self.assertEqual(read["status"], "refunded")
                self.assertEqual(read["refunded_amount_minor"], total)

    def test_alipay_sandbox_status_reports_installed_sdk_and_methods(self):
        with tempfile.TemporaryDirectory(prefix="cs-sandbox-") as tmp:
            app = create_app(data=Path(tmp), extractor=valid_extract, roles=False)
            with TestClient(app, base_url="http://127.0.0.1:8876") as client:
                resp = client.get("/api/payments/alipay/sandbox-status")
                self.assertEqual(resp.status_code, 200)
                data = resp.json()
                self.assertTrue(data["alipay_sdk_installed"])
                self.assertEqual(data["alipay_sdk_version"], "4.14.0")
                self.assertEqual(data["sign_type"], "RSA2")
                self.assertEqual(data["supported_methods"]["pay"], "alipay.trade.agent.delegation.pay")
                self.assertEqual(data["supported_methods"]["refund_query"], "alipay.trade.fastpay.refund.query")


if __name__ == "__main__":
    unittest.main(verbosity=2)

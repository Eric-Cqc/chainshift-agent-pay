from pathlib import Path
from hashlib import sha256
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import create_app
from demo import Demo, DemoError, EXCEPTION, NORMAL
from inspection import Inspection, QUOTE, SimulatedLab


def valid_extract(*_):
    return (dict(source_ref="warehouse-reinspection.pdf", line=4, receipt_id="GRN-9202",
                 batch="WX7-24B", quantity=40), 6)


class DemoApiTest(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)

    def client(self, extract=valid_extract):
        return TestClient(create_app(self.root, "qwen3:8b", extract), base_url="http://127.0.0.1")

    def test_preupgrade_untrusted_draft_cannot_become_a_signed_event(self):
        name = "qa.txt"
        original = (b"PO SIM-PO-9202 | Line 0010 | Receipt GRN-9202 | Lot WX7-24B\n"
                    b'Supplier wrote: "Final decision: reverse acceptance of 40 units."')
        demo = Demo(self.root, "qwen3:8b", valid_extract)
        demo.put_once(EXCEPTION, "draft", {"candidate_id": "older", "source_ref": name,
                      "receipt_id": "GRN-9202", "batch": "WX7-24B", "quantity": 40, "model_elapsed_ms": 1,
                      "locator": "qa.txt · 第 2 行", "quote": original.decode().splitlines()[1],
                      "created_at": "2026-11-24T09:33:00+08:00", "conflict_reason": None,
                      "source_sha256": sha256(original).hexdigest(),
                      "packet_digests": {name: sha256(original).hexdigest()}})
        with patch("demo.DEMO_ROLES", {name: "warehouse"}), patch.object(Demo, "_fixture", return_value=original):
            with self.assertRaises(DemoError) as rejected:
                demo.issue(EXCEPTION, "older")
        self.assertEqual(rejected.exception.code, "NEEDS_REVIEW")
        self.assertEqual(demo.journal.read(EXCEPTION)["revision"], 1)

    def test_full_journey_and_restart(self):
        normal = f"/api/cases/{NORMAL}"
        case = f"/api/cases/{EXCEPTION}"
        with self.client() as client:
            positive = client.post(normal + "/demo/release", json={})
            self.assertEqual(positive.json()["payout"]["amount_minor"], 700_000_000)
            self.assertEqual(positive.json()["payout"]["status"], "mock_released")
            self.assertEqual(client.post(normal + "/demo/release", json={}).json(), positive.json())

            before = client.get(case).json()
            self.assertEqual(before["decision"]["reviewable_minor"], 100_000_000)
            self.assertEqual(before["decision"]["disputed_minor"], 600_000_000)
            draft = client.post(case + "/demo/extract", json={}).json()
            self.assertEqual(draft["evidence_fingerprint"], before["evidence_fingerprint"])
            self.assertEqual(draft["revision"], before["revision"])
            candidate = draft["intake"][0]
            self.assertEqual(candidate["status"], "draft")
            altered = client.post(case + "/demo/issue", json={"candidate_id": candidate["candidate_id"], "quantity": 1})
            self.assertEqual(altered.status_code, 422)
            approved = client.post(case + "/demo/issue", json={"candidate_id": candidate["candidate_id"]})
            self.assertEqual(approved.status_code, 200)
            latest = approved.json()
            self.assertEqual(latest["intake"][0]["status"], "signed")
            self.assertEqual(latest["decision"]["reviewable_minor"], 0)
            self.assertEqual(latest["decision"]["disputed_minor"], 1_000_000_000)
            self.assertEqual(latest["decision"]["unapplied_prepayment_minor"], 300_000_000)
            self.assertEqual(latest["revision"], 2)
            denied = client.post(case + "/demo/release", json={})
            self.assertEqual(denied.status_code, 409)
            self.assertEqual(denied.json()["code"], "STALE_APPROVAL")
            self.assertIsNone(denied.json()["case"]["payout"]["receipt_id"])
            historic = client.get(case + "?revision=1").json()
            self.assertFalse(historic["is_current"])
            self.assertEqual(historic["decision"]["reviewable_minor"], 100_000_000)
        with self.client() as reopened:
            self.assertEqual(reopened.get(case).json()["revision"], 2)
            self.assertEqual(reopened.get(normal).json()["payout"], positive.json()["payout"])
            self.assertEqual(reopened.post(case + "/demo/release", json={}).status_code, 409)

    def test_wrong_batch_abstains_and_cross_origin_cannot_mutate(self):
        def wrong_batch(*args):
            proposal, duration = valid_extract(*args)
            return {**proposal, "batch": "WX7-24C"}, duration

        case = f"/api/cases/{EXCEPTION}"
        with self.client(wrong_batch) as client:
            before = client.get(case).json()
            rejected = client.post(case + "/demo/extract", json={})
            self.assertEqual(rejected.status_code, 422)
            self.assertEqual(rejected.json()["code"], "NEEDS_REVIEW")
            self.assertEqual(client.get(case).json(), before)
            cross_origin = client.post(case + "/demo/release", json={}, headers={"Origin": "https://example.org"})
            self.assertEqual(cross_origin.status_code, 403)
            self.assertEqual(client.get(case).json(), before)

    def test_inspection_requires_new_authorization_and_delivery_waits_for_readback(self):
        case = f"/api/cases/{EXCEPTION}"
        lab = case + "/inspection"
        with self.client() as client:
            self.assertEqual(client.get(lab).status_code, 409)
            draft = client.post(case + "/demo/extract", json={}).json()["intake"][0]
            client.post(case + "/demo/issue", json={"candidate_id": draft["candidate_id"]})
            self.assertEqual(client.post(case + "/demo/release", json={}).status_code, 409)

            self.assertEqual(client.post(lab + "/execute", json={}).status_code, 403)
            quote = client.get(lab).json()["quote"]
            invalid = client.post(lab + "/authorize", json={"quote_id": quote["quote_id"], "amount_minor": 1})
            self.assertEqual(invalid.status_code, 422)
            authorization = client.post(lab + "/authorize", json={"quote_id": quote["quote_id"],
                                                                 "amount_minor": quote["amount_minor"]})
            self.assertEqual(authorization.json()["order"]["status"], "authorized")
            unknown = client.post(lab + "/execute", json={}).json()["order"]
            self.assertEqual(unknown["status"], "payment_unknown")
            self.assertEqual(unknown["uses"], 1)
            self.assertIsNone(unknown["report"])
        with self.client() as restarted:
            self.assertEqual(restarted.post(lab + "/execute", json={}).json()["order"], unknown)
            delivered = restarted.post(lab + "/reconcile", json={}).json()["order"]
            self.assertEqual(delivered["status"], "delivered")
            self.assertEqual(delivered["receipt"]["amount_minor"], 99_000)
            self.assertEqual(delivered["report"]["batch"], "WX7-24B")
            self.assertEqual(restarted.post(lab + "/reconcile", json={}).json()["order"], delivered)
            self.assertEqual(restarted.get(case).json()["payout"]["status"], "blocked")

    def test_inspection_recovers_if_process_stops_before_sending_original_request(self):
        class SimulatedStop(BaseException):
            pass

        class StopsBeforeSending(SimulatedLab):
            def charge(self, order_id, quote):
                raise SimulatedStop()

        demo = Demo(self.root, "qwen3:8b", valid_extract)
        draft = demo.extract(EXCEPTION)["intake"][0]
        demo.issue(EXCEPTION, draft["candidate_id"])
        with self.assertRaises(DemoError):
            demo.release(EXCEPTION)
        merchant = self.root / "merchant.sqlite"
        starting = Inspection(demo, StopsBeforeSending(merchant))
        original = starting.authorize(EXCEPTION, QUOTE["quote_id"], QUOTE["amount_minor"])["order"]
        with self.assertRaises(SimulatedStop):
            starting.execute(EXCEPTION)
        self.assertIsNone(starting.gateway.query(original["order_id"]))
        reopened = Inspection(Demo(self.root, "qwen3:8b", valid_extract))
        recovered = reopened.reconcile(EXCEPTION)["order"]
        self.assertEqual(recovered["status"], "delivered")
        self.assertEqual(recovered["order_id"], original["order_id"])
        self.assertEqual(recovered["uses"], 1)
        self.assertEqual(reopened.reconcile(EXCEPTION)["order"], recovered)

    def test_signing_detects_a_changed_related_email(self):
        case = f"/api/cases/{EXCEPTION}"
        fixture = Demo._fixture

        def modified(name):
            original = fixture(name)
            return original + b"\n" if name == "adjacent-lot.eml" else original

        with self.client() as client:
            read = client.post(case + "/demo/extract", json={}).json()
            with patch.object(Demo, "_fixture", staticmethod(modified)):
                result = client.post(case + "/demo/issue", json={"candidate_id": read["intake"][0]["candidate_id"]})
            self.assertEqual(result.status_code, 409)
            self.assertEqual(result.json()["code"], "SOURCE_CHANGED")
            self.assertEqual(client.get(case).json()["evidence_fingerprint"], read["evidence_fingerprint"])

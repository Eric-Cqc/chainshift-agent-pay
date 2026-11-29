from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from threading import Event

from demo import Demo, DemoError, EXCEPTION, evidence
from inspection import Inspection, QUOTE, SimulatedLab
from primitives import transaction
from test_demo_api import valid_extract


class InspectionDiscoveryTest(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.demo = Demo(self.root, "qwen3:8b", valid_extract)
        draft = self.demo.extract(EXCEPTION)["intake"][0]
        self.demo.issue(EXCEPTION, draft["candidate_id"])
        with self.assertRaises(DemoError):
            self.demo.release(EXCEPTION)
        self.gateway = SimulatedLab(self.root / "merchant.sqlite", defer_delivery=True)
        self.inspection = Inspection(self.demo, self.gateway)

    def test_non_default_offer_stays_bound_until_independent_delivery(self):
        discovery = self.inspection.read(EXCEPTION)["discovery"]
        first, alternative = discovery["offers"]
        self.assertEqual(discovery["recommended_quote_id"], first["quote_id"])
        self.assertGreater(first["amount_minor"], alternative["amount_minor"])
        self.assertLess(first["eta_hours"], alternative["eta_hours"])
        self.assertTrue(any("CAPABILITY_MISMATCH" in item["reason_codes"] for item in discovery["excluded"]))

        with self.assertRaises(DemoError) as wrong_amount:
            self.inspection.authorize(EXCEPTION, alternative["quote_id"], first["amount_minor"])
        self.assertEqual(wrong_amount.exception.code, "QUOTE_MISMATCH")
        accepted = self.inspection.authorize(EXCEPTION, alternative["quote_id"], alternative["amount_minor"])
        original = accepted["order"]
        self.assertEqual(accepted["quote"], alternative)
        with self.assertRaises(DemoError) as changed:
            self.inspection.authorize(EXCEPTION, first["quote_id"], first["amount_minor"])
        self.assertEqual(changed.exception.code, "INSPECTION_QUOTE_LOCKED")

        self.inspection.execute(EXCEPTION)
        waiting = self.inspection.reconcile(EXCEPTION)["order"]
        self.assertEqual(waiting["status"], "paid_awaiting_delivery")
        self.assertEqual(waiting["receipt"]["merchant_id"], alternative["merchant_id"])
        self.assertEqual(waiting["receipt"]["amount_minor"], alternative["amount_minor"])
        restored = Inspection(Demo(self.root, "qwen3:8b", valid_extract),
                              SimulatedLab(self.root / "merchant.sqlite", defer_delivery=True))
        with patch("service_catalog.PROVIDERS", ()):
            self.assertEqual(restored.read(EXCEPTION)["discovery"]["offers"], [])
            self.assertEqual(restored.read(EXCEPTION)["quote"], alternative)
            delivered = restored.reconcile(EXCEPTION)["order"]
        self.assertEqual(delivered["order_id"], original["order_id"])
        self.assertEqual(delivered["report"]["merchant_id"], alternative["merchant_id"])
        self.assertEqual(delivered["fulfillment"]["linked_trade_no"], waiting["receipt"]["provider_trade_no"])

    def test_evidence_committed_after_initial_read_blocks_simulated_charge(self):
        offer = self.inspection.read(EXCEPTION)["discovery"]["offers"][0]
        self.inspection.authorize(EXCEPTION, offer["quote_id"], offer["amount_minor"])
        snapshot_taken, resume = Event(), Event()
        original_current = self.inspection._current

        def pause_after_snapshot(case):
            snapshot = original_current(case)
            snapshot_taken.set()
            if not resume.wait(5):
                raise TimeoutError("test did not release payment thread")
            return snapshot

        correction = evidence("REV-9202", "receipt_reversal", 35, quantity=40, reverses="GRN-9202")
        updated = self.demo.packet(EXCEPTION, correction)
        new_receipt = evidence("GRN-NEW", "accepted_receipt", 45, quantity=1)
        updated["events"].append(self.demo.signers.sign(EXCEPTION, new_receipt))
        updated["as_of"] = "2026-11-24T09:50:00+08:00"

        with patch.object(self.inspection, "_current", side_effect=pause_after_snapshot):
            with ThreadPoolExecutor(max_workers=1) as pool:
                attempt = pool.submit(self.inspection.execute, EXCEPTION)
                self.assertTrue(snapshot_taken.wait(5))
                try:
                    self.demo.journal.record_signed(updated, expected_revision=2)
                finally:
                    resume.set()
                with self.assertRaises(DemoError) as stale:
                    attempt.result(timeout=10)
        self.assertEqual(stale.exception.code, "STALE_INSPECTION_AUTHORIZATION")
        self.assertIsNone(self.gateway.query(self.inspection.read(EXCEPTION)["order"]["order_id"]))

    def test_quote_expires_before_authorization_and_retry_remains_idempotent(self):
        start = datetime(2026, 11, 24, 12, 4, tzinfo=timezone.utc)
        with patch("inspection.quote_now", return_value=start):
            offer = self.inspection.read(EXCEPTION)["discovery"]["offers"][1]
        with patch("inspection.quote_now", return_value=start + timedelta(minutes=5)):
            original = self.inspection.authorize(EXCEPTION, offer["quote_id"], offer["amount_minor"])["order"]
        with patch("inspection.quote_now", return_value=start + timedelta(minutes=25)):
            replay = self.inspection.authorize(EXCEPTION, offer["quote_id"], offer["amount_minor"])["order"]
            self.assertEqual(original["order_id"], replay["order_id"])
            later_offer = self.inspection.read(EXCEPTION)["discovery"]["offers"][0]
        with patch("inspection.quote_now", return_value=start + timedelta(minutes=50)):
            with self.assertRaises(DemoError) as stale:
                self.inspection.authorize(EXCEPTION, later_offer["quote_id"], later_offer["amount_minor"])
        self.assertEqual(stale.exception.code, "INSPECTION_QUOTE_LOCKED")

    def test_expired_unaccepted_quote_cannot_be_used(self):
        start = datetime(2026, 11, 24, 12, 4, tzinfo=timezone.utc)
        with patch("inspection.quote_now", return_value=start):
            offer = self.inspection.read(EXCEPTION)["discovery"]["offers"][1]
        with patch("inspection.quote_now", return_value=start + timedelta(minutes=16)):
            with self.assertRaises(DemoError) as expired:
                self.inspection.authorize(EXCEPTION, offer["quote_id"], offer["amount_minor"])
        self.assertEqual(expired.exception.code, "INSPECTION_QUOTE_EXPIRED")
        self.assertIsNone(self.inspection.read(EXCEPTION)["order"])

    def test_order_from_before_catalog_can_still_settle(self):
        booked = self.inspection.authorize(EXCEPTION, QUOTE["quote_id"], QUOTE["amount_minor"])["order"]
        with transaction(self.demo.path) as db:
            booked.pop("quote_snapshot")
            self.inspection._save(db, EXCEPTION, booked)
        self.assertEqual(self.inspection.read(EXCEPTION)["quote"], QUOTE)
        self.inspection.execute(EXCEPTION)
        self.assertEqual(self.inspection.reconcile(EXCEPTION)["order"]["receipt"]["merchant_id"], QUOTE["merchant_id"])
        self.assertEqual(self.inspection.reconcile(EXCEPTION)["order"]["status"], "delivered")

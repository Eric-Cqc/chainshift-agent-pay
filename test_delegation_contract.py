from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from delegation_contract import DelegationPlan
from demo import EXCEPTION, Demo, DemoError
from inspection import Inspection, QUOTE, SimulatedLab
from test_demo_api import valid_extract


class DelegationContractTest(unittest.TestCase):
    def test_contract_binds_same_order_and_respects_provider_daily_window(self):
        now = datetime(2026, 11, 24, 15, 59, tzinfo=timezone.utc)
        plan = DelegationPlan("SIM-ORDER-1", QUOTE, now)
        request = plan.authorization("SIM-AGENT")
        terms = request["delegation_params"]
        self.assertEqual(terms["max_total_amount"], "990.00")
        self.assertEqual(terms["times_limit"], "1")
        self.assertEqual(terms["validity_end_time"], "2026-11-24 23:59:59")
        self.assertLessEqual(plan.local_expires_at, datetime(2026, 11, 24, 16, tzinfo=timezone.utc))
        self.assertEqual(plan.merchant_prepay("SIM-CATEGORY")["out_trade_no"], "SIM-ORDER-1")
        self.assertEqual(plan.trade_query(), {"out_trade_no": "SIM-ORDER-1"})
        with self.assertRaises(ValueError):
            DelegationPlan("SIM-ORDER-2", {**QUOTE, "amount_minor": 5_000_001}, now)

    def test_paid_awaiting_fulfillment_keeps_receipt_and_cannot_charge_again(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            demo = Demo(root, "qwen3:8b", valid_extract)
            draft = demo.extract(EXCEPTION)["intake"][0]
            demo.issue(EXCEPTION, draft["candidate_id"])
            with self.assertRaises(DemoError):
                demo.release(EXCEPTION)
            gateway = SimulatedLab(root / "merchant.sqlite", defer_delivery=True)
            inspection = Inspection(demo, gateway)
            request = inspection.authorize(EXCEPTION, QUOTE["quote_id"], QUOTE["amount_minor"])["order"]
            self.assertEqual(request["status"], "authorized")
            self.assertEqual(request["provider_contract"]["status"], "NORMAL")
            self.assertEqual(inspection.execute(EXCEPTION)["order"]["status"], "payment_unknown")
            waiting = inspection.reconcile(EXCEPTION)["order"]
            self.assertEqual(waiting["status"], "paid_awaiting_delivery")
            self.assertEqual(waiting["receipt"]["amount_minor"], QUOTE["amount_minor"])
            self.assertIsNone(waiting["report"])
            reopened = Inspection(Demo(root, "qwen3:8b", valid_extract),
                                  SimulatedLab(root / "merchant.sqlite", defer_delivery=True))
            self.assertEqual(reopened.execute(EXCEPTION)["order"]["status"], "paid_awaiting_delivery")
            delivered = reopened.reconcile(EXCEPTION)["order"]
            self.assertEqual(delivered["status"], "delivered")
            self.assertEqual(delivered["receipt"], waiting["receipt"])
            self.assertEqual(delivered["uses"], 1)
            self.assertEqual(delivered["fulfillment"]["linked_trade_no"], waiting["receipt"]["provider_trade_no"])
            self.assertEqual(demo.read(EXCEPTION)["payout"]["status"], "blocked")

    def test_fulfillment_for_the_wrong_trade_cannot_release_report(self):
        class MismatchedDelivery(SimulatedLab):
            def fulfillment(self, receipt, *, first_payment_read):
                delivery = super().fulfillment(receipt, first_payment_read=first_payment_read)
                return {**delivery, "linked_trade_no": "SIM-DIFFERENT-TRADE"}

        with TemporaryDirectory() as directory:
            root = Path(directory)
            demo = Demo(root, "qwen3:8b", valid_extract)
            draft = demo.extract(EXCEPTION)["intake"][0]
            demo.issue(EXCEPTION, draft["candidate_id"])
            with self.assertRaises(DemoError):
                demo.release(EXCEPTION)
            inspection = Inspection(demo, MismatchedDelivery(root / "merchant.sqlite"))
            inspection.authorize(EXCEPTION, QUOTE["quote_id"], QUOTE["amount_minor"])
            inspection.execute(EXCEPTION)
            with self.assertRaises(DemoError) as rejection:
                inspection.reconcile(EXCEPTION)
            self.assertEqual(rejection.exception.code, "FULFILLMENT_MISMATCH")
            saved = inspection.read(EXCEPTION)["order"]
            self.assertEqual(saved["status"], "paid_awaiting_delivery")
            self.assertIsNotNone(saved["receipt"])
            self.assertIsNone(saved["report"])

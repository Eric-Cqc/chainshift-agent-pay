from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import unittest

from payable_exception import PayableAuthorizationError, PayableCaseJournal
from sandbox_signers import SandboxSigners


def evidence(event_id, kind, minute, **facts):
    stamp = f"2026-11-24T09:{minute:02}:00+08:00"
    return dict(event_id=event_id, kind=kind, occurred_at=stamp, observed_at=stamp, facts=facts)


def packet():
    return dict(case_id="SIM-PO-9202", currency="CNY", as_of="2026-11-24T09:30:00+08:00",
                events=[
                    evidence("PO", "purchase_order", 0, quantity=100, unit_price_minor=10_000_000, allow_partial=True),
                    evidence("INVOICE", "invoice", 1, quantity=100, unit_price_minor=10_000_000),
                    evidence("BANK", "verified_prepayment", 2, amount_minor=300_000_000),
                    evidence("GRN-9202", "accepted_receipt", 10, quantity=40),
                ])


class SignedJournalTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.signers = SandboxSigners(self.root / "signers")
        self.db = self.root / "decisions.sqlite"
        self.journal = PayableCaseJournal(self.db, trusted_signers=self.signers.trust_path,
                                         issuers=self.signers.issuers)

    def signed(self, unsigned):
        return {**unsigned, "events": [self.signers.sign(unsigned["case_id"], event)
                                        for event in unsigned["events"]]}

    def test_verified_correction_revokes_old_approval_and_preserves_history(self):
        first = packet()
        before = self.journal.record_signed(self.signed(first), expected_revision=0)
        decision = before["decision"]
        approval = self.journal.approve_mock_review(first["case_id"], decision["evidence_fingerprint"],
                                                     amount_minor=100_000_000)
        update = {**first, "as_of": "2026-11-24T09:36:00+08:00",
                  "events": first["events"] + [
                      evidence("REV", "receipt_reversal", 35, quantity=40, reverses="GRN-9202")]}
        after = self.journal.record_signed(self.signed(update), expected_revision=1)
        self.assertEqual(after["revision"], 2)
        self.assertEqual(after["decision"]["verified_payable_minor"], 0)
        self.assertNotEqual(decision["attestations_fingerprint"], after["decision"]["attestations_fingerprint"])
        with self.assertRaises(PayableAuthorizationError):
            self.journal.record_mock_release(first["case_id"], approval["authorization_id"], request_id="OLD")
        self.assertEqual(self.journal.read(first["case_id"], decision["evidence_fingerprint"])["revision"], 1)

    def test_unsigned_mode_does_not_downgrade_a_signed_ledger(self):
        with self.assertRaises(PayableAuthorizationError):
            self.journal.record(packet(), expected_revision=0)
        with self.assertRaises(PayableAuthorizationError):
            PayableCaseJournal(self.db)

    def test_tampered_signed_packet_cannot_advance(self):
        signed = self.signed(packet())
        signed["events"][2]["event"]["facts"]["amount_minor"] += 1
        with self.assertRaises(ValueError):
            self.journal.record_signed(signed, expected_revision=0)
        fixed = self.journal.record_signed(self.signed(packet()), expected_revision=0)
        self.assertEqual(fixed["revision"], 1)

    def test_cross_case_and_wrong_role_attestation_are_rejected(self):
        signed = self.signed(packet())
        with self.assertRaises(ValueError):
            self.journal.record_signed({**signed, "case_id": "SIM-PO-9201"}, expected_revision=0)
        signed["events"][2]["issuer"] = "sim-warehouse"
        with self.assertRaises(ValueError):
            self.journal.record_signed(signed, expected_revision=0)

    def test_competing_release_requests_record_only_one_receipt(self):
        case = packet()["case_id"]
        state = self.journal.record_signed(self.signed(packet()), expected_revision=0)
        approval = self.journal.approve_mock_review(case, state["decision"]["evidence_fingerprint"],
                                                     amount_minor=100_000_000)

        def release(request):
            try:
                return self.journal.record_mock_release(case, approval["authorization_id"], request_id=request)
            except PayableAuthorizationError:
                return None

        with ThreadPoolExecutor(2) as pool:
            results = list(filter(None, pool.map(release, ("FIRST", "SECOND"))))
        self.assertEqual(len(results), 1)
        self.assertEqual(release(results[0]["request_id"]), results[0])

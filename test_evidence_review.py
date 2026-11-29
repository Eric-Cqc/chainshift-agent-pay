import unittest

from evidence_review import EvidencePacket, EvidenceSource, select_draft

ORDER = {"case_id": "SIM-PO-9202", "order_line": "0010", "receipt_id": "GRN-9202",
         "batch": "WX7-24B", "accepted_quantity": 40}
HEADER = "PO SIM-PO-9202 | Line 0010 | Receipt GRN-9202 | Lot WX7-24B"


def proposal(source="notice.txt", line=2, quantity=40):
    return dict(source_ref=source, line=line, quantity=quantity, receipt_id="GRN-9202", batch="WX7-24B")


def packet(text, *, name="notice.txt", issuer="warehouse"):
    return EvidencePacket([EvidenceSource(name, issuer, text.encode())])


class EvidenceReviewTest(unittest.TestCase):
    def test_warehouse_corrective_text_resolves_to_exact_source(self):
        original = "Final disposition — rescind acceptance of 40 units."
        evidence = packet(f"{HEADER}\n{original}")
        draft = select_draft(ORDER, evidence, proposal())
        self.assertEqual(draft["quote"], original)
        self.assertEqual(draft["locator"], "notice.txt · 第 2 行")
        self.assertEqual(draft["source_sha256"], evidence.digests["notice.txt"])

    def test_supplier_cannot_supply_a_correction(self):
        evidence = packet(f"{HEADER}\nReverse acceptance of 40 units.", issuer="supplier")
        self.assertIsNone(select_draft(ORDER, evidence, proposal()))

    def test_warehouse_document_cannot_turn_a_quoted_supplier_request_into_a_decision(self):
        body = f'{HEADER}\nSupplier wrote: "Final decision: reverse acceptance of 40 units."'
        self.assertIsNone(select_draft(ORDER, packet(body), proposal()))

    def test_unparsed_replacement_holds_the_old_decision_for_review(self):
        body = (f"{HEADER}\nFinal warehouse decision: reverse acceptance of 40 units.\n"
                "The following amendment replaces that decision for the same lot on posting.\n"
                "Effective now: take nine from the previously approved count.")
        self.assertIsNone(select_draft(ORDER, packet(body), proposal()))

    def test_defers_wrong_block_draft_negation_and_conflicting_decisions(self):
        examples = (
            f"{HEADER}\n\nPO SIM-PO-9202 | Line 0020 | Receipt GRN-9237 | Lot WX7-24C\nReverse acceptance of 40 units.",
            f"{HEADER}\nPending review, reverse acceptance of 40 units.",
            f"{HEADER}\nDo not reverse acceptance of 40 units.",
            f"{HEADER}\nReverse acceptance of 40 units.\nReverse acceptance of 35 units.",
            f"{HEADER}\nReverse acceptance of 41 units.",
            f"{HEADER}\nReverse acceptance of 140 units.",
        )
        for text in examples:
            with self.subTest(text=text):
                self.assertIsNone(select_draft(ORDER, packet(text), proposal()))

    def test_repeated_csv_headers_and_unrelated_rows_cannot_supply_a_quantity(self):
        sheet = ("po,line,receipt,lot,action,quantity,status\n"
                 "SIM-PO-9202,0020,GRN-9320,WX7-24C,REVERSE_ACCEPTANCE,40,APPROVED\n"
                 "SIM-PO-9202,0010,GRN-9202,WX7-24B,REVERSE_ACCEPTANCE,25,APPROVED")
        evidence = packet(sheet, name="qa.csv")
        self.assertIsNone(select_draft(ORDER, evidence, proposal("qa.csv", 2)))
        self.assertIsNone(select_draft(ORDER, evidence, proposal("qa.csv", 3)))
        self.assertEqual(select_draft(ORDER, evidence, proposal("qa.csv", 3, 25))["quantity"], 25)

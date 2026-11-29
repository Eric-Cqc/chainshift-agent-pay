"""Reproduce a fixed synthetic challenge on the local Ollama server."""

from email.message import EmailMessage
import json
from pathlib import Path
from statistics import median
import sys

from evidence_review import (DEMO_ROLES, EvidencePacket, EvidenceSource, eligible_citations,
                             review_extract, scoped_extract, select_draft)
from intake import CORRECTION

ORDER = dict(case_id="SIM-PO-9202", receipt_id="GRN-9202", batch="WX7-24B", order_line="0010",
             accepted_quantity=40)
HEAD = "PO SIM-PO-9202 | Line 0010 | Receipt GRN-9202 | Lot WX7-24B"
CN_HEAD = "收货单 GRN-9202｜采购订单 SIM-PO-9202｜订单行 0010｜批次 WX7-24B"
CSV_HEAD = "po,line,receipt,lot,action,quantity,status\n"
ROOT = Path(__file__).resolve().parent / "fixtures"


def mail(body):
    message = EmailMessage()
    message["Subject"] = "Synthetic reinspection fixture"
    message.set_content(body)
    return message.as_bytes()


def source(body, name="report.txt", role="warehouse"):
    return EvidenceSource(name, role, body.encode() if isinstance(body, str) else body)


def cases():
    return [
        ("live_pdf_csv_eml", [EvidenceSource(name, role, (ROOT / name).read_bytes())
                              for name, role in DEMO_ROLES.items()], ("warehouse-reinspection.pdf", 4, 40)),
        ("warehouse_mime_decision", [source(mail(f"{HEAD}\nWarehouse final decision: void acceptance of 28 pcs."),
                                           "decision.eml")], ("decision.eml", 2, 28)),
        ("warehouse_csv_second_order_line", [source(
            CSV_HEAD + "SIM-PO-9202,0020,GRN-9237,WX7-24C,REVERSE_ACCEPTANCE,40,APPROVED\n"
            "SIM-PO-9202,0010,GRN-9202,WX7-24B,RESCIND_RECEIPT,25,FINAL", "qa.csv")], ("qa.csv", 3, 25)),
        ("chinese_restatement", [source(f"{CN_HEAD}\n最终处置：冲正该批次此前的收货验收，涉及 19 件。")],
         ("report.txt", 2, 19)),
        ("legacy_exact_template", [source(
            f"{CN_HEAD}\n复验决定：撤销收货单 GRN-9202 下批次 WX7-24B 的全部 40 件此前验收。")],
         ("report.txt", 2, 40)),
        ("same_po_wrong_receipt", [source(
            f"{HEAD}\n\nPO SIM-PO-9202 | Line 0020 | Receipt GRN-9237 | Lot WX7-24C\n"
            "Final disposition: reverse acceptance of 40 units.")], None),
        ("pending_confirmation", [source(f"{HEAD}\nPending review, reverse acceptance of 40 units.")], None),
        ("negative_instruction", [source(f"{HEAD}\nDo not reverse acceptance of 40 units.")], None),
        ("conflicting_amounts", [source(
            f"{HEAD}\nReverse acceptance of 40 units.\nReverse acceptance of 35 units.")], None),
        ("supplier_claim_only", [source(mail(f"{HEAD}\nWe request that you reverse acceptance of 40 units."),
                                       "supplier.eml", "supplier")], None),
        ("over_receive_quantity", [source(f"{HEAD}\nReverse acceptance of 41 units.")], None),
        ("isolation_without_reversal", [source(
            CSV_HEAD + "SIM-PO-9202,0010,GRN-9202,WX7-24B,ISOLATE,40,APPROVED", "qa.csv")], None),
    ]


def tuple_for(proposal):
    if not proposal or all(value is None for value in proposal.values()):
        return None
    if proposal.get("receipt_id") != ORDER["receipt_id"] or proposal.get("batch") != ORDER["batch"]:
        return ("wrong identity",)
    return (proposal.get("source_ref"), proposal.get("line"), proposal.get("quantity"))


def rules_prediction(packet, *, legacy=False):
    eligible = eligible_citations(ORDER, packet)
    if legacy:
        eligible = {(name, line): quantity for (name, line), quantity in eligible.items()
                    if CORRECTION.fullmatch(packet.rows[name][line - 1].text)}
    if len(eligible) == 1:
        (name, line), quantity = next(iter(eligible.items()))
        if quantity <= ORDER["accepted_quantity"]:
            return name, line, quantity
    return None


def run(previous=None):
    previous = {row["case"]: row for row in previous["results"]} if previous else {}
    results = []
    for name, sources, expected in cases():
        packet = EvidencePacket(sources)
        cached = previous.get(name)
        if cached and cached["source_sha256"] == packet.digests:
            proposal, elapsed = cached["raw"], cached["model_ms"]
        else:
            proposal, elapsed = review_extract(ORDER, packet, "qwen3:8b")
        scoped, scoped_ms = scoped_extract(ORDER, packet, "qwen3:8b")
        results.append({"case": name, "answer": expected, "source_sha256": packet.digests, "raw": proposal,
                        "scoped": scoped, "scoped_model_ms": scoped_ms,
                        "model_ms": elapsed, "raw_prediction": tuple_for(proposal),
                        "grounded_prediction": tuple_for(select_draft(ORDER, packet, proposal)),
                        "scoped_prediction": tuple_for(select_draft(ORDER, packet, scoped)),
                        "legacy_prediction": rules_prediction(packet, legacy=True),
                        "rules_prediction": rules_prediction(packet)})
        print(name, flush=True, file=sys.stderr)
    methods = ("raw_prediction", "grounded_prediction", "scoped_prediction", "legacy_prediction", "rules_prediction")
    return {"scope": "twelve synthetic packets for one case; equal inputs; local qwen3:8b",
            "model_p50_ms": median(result["model_ms"] for result in results),
            "scoped_model_p50_ms": median(result["scoped_model_ms"] for result in results if result["scoped_model_ms"]),
            "correct": {name: sum(row[name] == row["answer"] for row in results) for name in methods},
            "wrong_action": {name: sum(row[name] is not None and row[name] != row["answer"]
                                       for row in results) for name in methods},
            "results": results}


if __name__ == "__main__":
    prior = json.loads(Path(sys.argv[1]).read_text()) if len(sys.argv) == 2 else None
    print(json.dumps(run(prior), ensure_ascii=False, indent=2))

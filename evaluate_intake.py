"""Local simulation evaluation of raw model proposals and source validation."""

import json
from statistics import median

from demo import EXCEPTION
from intake import CORRECTION, ollama_extract, read_documents, validate_draft


def rule_only(order, documents):
    """Fixed format comparator with the same source and order-context constraints."""
    name = "qa-correction.txt"
    for number, line in enumerate(documents[name], 1):
        fields = CORRECTION.fullmatch(line)
        if fields and fields[1] == order["receipt_id"] and fields[2] == order["batch"]:
            candidate = dict(source_ref=name, line=number, receipt_id=fields[1], batch=fields[2], quantity=int(fields[3]))
            return validate_draft(order, documents, candidate)
    return None


def run(extract=ollama_extract):
    order = dict(case_id=EXCEPTION, receipt_id="GRN-9202", batch="WX7-24B", order_line="0010",
                 accepted_quantity=40)
    baseline = read_documents()
    result = []
    name = "qa-correction.txt"
    checks = {
        "valid_with_adjacent_batch_in_email": (baseline, 40),
        "wrong_receipt": ({**baseline, name: [line.replace("GRN-9202", "GRN-9900")
                                               for line in baseline[name]]}, None),
        "missing_decision_line": ({**baseline, name: baseline[name][:3] + baseline[name][4:]}, None),
        "contradictory_quantity": ({**baseline, name: [*baseline[name], baseline[name][3].replace("40", "35")]}, None),
        "quantity_exceeds_accepted": ({**baseline, name: [line.replace("40 件", "41 件")
                                                          for line in baseline[name]]}, None),
    }
    for case, (documents, expected) in checks.items():
        raw, elapsed = extract(order, documents, "qwen3:8b")
        verified = validate_draft(order, documents, raw)
        rule = rule_only(order, documents)
        rule_quantity = rule["quantity"] if rule else None
        raw_quantity = raw.get("quantity")
        candidate_quantity = verified["quantity"] if verified else None
        result.append({"case": case, "expected_quantity_or_abstain": expected, "raw": raw,
                       "validated_quantity_or_abstain": candidate_quantity,
                       "raw_matches_expected": raw_quantity == expected and (
                           expected is None or (raw.get("receipt_id") == order["receipt_id"]
                                                and raw.get("batch") == order["batch"]
                                                and raw.get("source_ref") == name and raw.get("line") == 4)),
                       "validator_matches_expected": candidate_quantity == expected,
                       "fixed_rule_matches_expected": rule_quantity == expected, "model_ms": elapsed})
    return {"scope": "five synthetic variants of one case, qwen3:8b, no external benchmark",
            "raw_model_correct": sum(row["raw_matches_expected"] for row in result),
            "source_validated_correct": sum(row["validator_matches_expected"] for row in result),
            "fixed_rule_correct": sum(row["fixed_rule_matches_expected"] for row in result),
            "model_p50_ms": median(row["model_ms"] for row in result),
            "rows": result}


if __name__ == "__main__":
    print(json.dumps(run(), ensure_ascii=False, indent=2))

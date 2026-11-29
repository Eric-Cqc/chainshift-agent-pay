"""Read the synthetic case cohort from one consistent buyer-ledger snapshot."""

from hashlib import sha256
import json

from demo import EXCEPTION, NORMAL, now
from primitives import transaction


def _receipt(db, case):
    row = db.execute("""SELECT releases.receipt FROM payable_mock_releases AS releases
        JOIN payable_mock_approvals AS approvals USING (authorization_id)
        WHERE approvals.case_id=? ORDER BY approvals.authorization_id LIMIT 1""", (case,)).fetchone()
    return json.loads(row[0]) if row else None


def _case_observation(db, case):
    revision = db.execute("SELECT MAX(revision) FROM payable_decisions WHERE case_id=?", (case,)).fetchone()[0]
    records = {name: json.loads(body) for name, body in db.execute("""SELECT name, body FROM demo_records
        WHERE case_id=? AND name IN ('denied', 'issue_timing')""", (case,))}
    approval = db.execute("""SELECT approvals.amount_minor FROM payable_mock_approvals AS approvals
        JOIN payable_decisions AS decisions ON approvals.case_id=decisions.case_id
            AND approvals.fingerprint=decisions.fingerprint
        WHERE approvals.case_id=? AND decisions.revision=1""", (case,)).fetchone()
    attempted = bool(records.get("denied") and approval)
    released = _receipt(db, case)
    order_row = db.execute("SELECT body FROM inspection_orders WHERE case_id=?", (case,)).fetchone()
    order = json.loads(order_row[0]) if order_row else {}
    report_row = db.execute("SELECT pdf, proof FROM inspection_report_originals WHERE case_id=? AND order_id=?",
                            (case, order.get("order_id"))).fetchone()
    report = order.get("report") or {}
    fulfillment = order.get("fulfillment") or {}
    payment = order.get("receipt") or {}
    trade = payment.get("provider_trade_no")
    original_matches = bool(report_row and report.get("document_sha256") == sha256(report_row[0]).hexdigest()
                            and json.loads(report_row[1])["claims"]["pdf_sha256"] == report["document_sha256"])
    signed_delivery = bool(order.get("status") == "delivered" and original_matches and trade
                           and trade == fulfillment.get("linked_trade_no"))
    timing = records.get("issue_timing") or {}
    return {
        "case_id": case, "scenario": "exception" if case == EXCEPTION else "normal",
        "revision": revision, "approval_minor": approval[0] if approval else None,
        "stale_attempt": attempted, "stale_blocked_minor": approval[0] if attempted and not released else 0,
        "release_minor": released["amount_minor"] if released else 0,
        "requires_reconciliation": bool(released and released["revision"] < revision),
        "inspection_state": order.get("status"),
        "inspection_paid_minor": payment.get("amount_minor"),
        "confirmed_trade_no": trade, "signed_pdf_delivered": signed_delivery,
        "model_ms": timing.get("model_elapsed_ms"), "signed_commit_ms": timing.get("signed_intake_to_commit_ms"),
    }


def snapshot(path, cases):
    with transaction(path) as db:
        rows = [_case_observation(db, case) for case in cases]
        snapshot_at = now()
    exceptions = [row for row in rows if row["scenario"] == "exception"]
    normal = [row for row in rows if row["case_id"] == NORMAL]
    attempted = [row for row in rows if row["stale_attempt"]]
    attempted_minor = sum(row["approval_minor"] for row in attempted)
    blocked_minor = sum(row["stale_blocked_minor"] for row in attempted)
    reconciliation = [row for row in rows if row["requires_reconciliation"]]
    payments = [row for row in rows if row["inspection_paid_minor"] is not None]
    references = [row["confirmed_trade_no"] for row in payments if row["confirmed_trade_no"]]
    return {
        "mode": "simulation", "currency": "CNY", "case_count": len(rows), "snapshot_at": snapshot_at,
        "north_star": {"status": "not_measured", "value": None, "eligible_production_cases": 0},
        "recovery": {"eligible_cases": len(exceptions),
                     "closed_with_signed_pdf": sum(row["signed_pdf_delivered"] and row["stale_blocked_minor"] > 0
                                                   for row in exceptions)},
        "stale_approval": {"attempted_cases": len(attempted), "blocked_cases": sum(row["stale_blocked_minor"] > 0
                                                                                  for row in attempted),
                           "attempted_minor": attempted_minor, "blocked_minor": blocked_minor,
                           "coverage": blocked_minor / attempted_minor if attempted_minor else None},
        "normal_release": {"eligible_cases": len(normal), "released_cases": sum(row["release_minor"] > 0 for row in normal)},
        "reconciliation": {"cases": len(reconciliation), "released_minor": sum(row["release_minor"] for row in reconciliation)},
        "inspection": {"confirmed_payments": len(payments), "confirmed_minor": sum(row["inspection_paid_minor"] for row in payments),
                       "delivered_orders": sum(row["inspection_state"] == "delivered" for row in rows),
                       "duplicate_trade_references": len(references) - len(set(references)),
                       "audited_trade_references": len(references)},
        "cases": rows,
    }

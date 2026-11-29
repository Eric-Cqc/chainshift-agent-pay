"""Purchase a bounded reinspection from a local, independent settlement simulator."""

from base64 import b64decode
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from uuid import uuid4

from delegation_contract import DelegationPlan, METHODS, yuan
from demo import DemoError, EXCEPTION, now
from lab_report import LabReportTrust
from payment_notices import NoticeInbox
from primitives import canonical_json_bytes, report_fingerprint, transaction
from service_catalog import (ISSUE_INTERVAL, LEGACY_QUOTE as QUOTE, OFFER_PREFIX, VALIDITY, discover,
                             legacy_available, quote_now, quote_window)


REPORT = {
    "report_id": "SIM-LAB-REPORT-9202", "case_id": EXCEPTION, "batch": "WX7-24B",
    "finding": "复验实物与隔离批次相符，按 QA 更正保留隔离，等待采购处置", "mode": "simulation",
}


class SimulatedLab:
    """Separate merchant store, including a deterministic lost-response rehearsal."""

    supports_absent_retry = True
    agent_id = "SIM-CHAINSHIFT-AGENT"

    def __init__(self, path, *, defer_delivery=False):
        self.path = path
        self.defer_delivery = defer_delivery
        with transaction(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS lab_settlements (order_id TEXT PRIMARY KEY, receipt BLOB NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS lab_grants (order_id TEXT PRIMARY KEY, body BLOB NOT NULL)")
            db.execute("""CREATE TABLE IF NOT EXISTS lab_fulfillment (
                order_id TEXT PRIMARY KEY, body BLOB NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS lab_refunds (
                order_id TEXT NOT NULL, request_id TEXT NOT NULL, body BLOB NOT NULL,
                PRIMARY KEY (order_id, request_id)
            )""")

    def authorize(self, order, quote):
        order_id = order["order_id"]
        created_at = datetime.fromisoformat(order["created_at"])
        plan = DelegationPlan(order_id, quote, created_at)
        request = plan.authorization(self.agent_id)
        terms = {"status": "NORMAL", "external_delegation_id": order_id, "delegation_id": "SIM-DLG-" + order_id,
                 "agreement_no": "SIM-AGR-" + order_id, "remaining_times": 1, "remaining_minor": quote["amount_minor"],
                 "expires_at": order["expires_at"], "quote_fingerprint": report_fingerprint(quote),
                 "authorization_request_sha256": report_fingerprint(request),
                 "grant_query_sha256": report_fingerprint(plan.grant_query(self.agent_id)),
                 "provider_validity_end_time": request["delegation_params"]["validity_end_time"]}
        with transaction(self.path) as db:
            db.execute("INSERT OR IGNORE INTO lab_grants VALUES (?, ?)", (order_id, canonical_json_bytes(terms)))
            stored = json.loads(db.execute("SELECT body FROM lab_grants WHERE order_id=?", (order_id,)).fetchone()[0])
        if any(stored[key] != terms[key] for key in ("authorization_request_sha256", "quote_fingerprint")):
            raise DemoError("GRANT_SCOPE_MISMATCH", "同一委托号不能替换报价或授权范围", 409)
        return {**stored, "mode": "local_contract_rehearsal", "method": METHODS["authorization"]}

    def charge(self, order_id, quote):
        with transaction(self.path) as db:
            existing = db.execute("SELECT receipt FROM lab_settlements WHERE order_id=?", (order_id,)).fetchone()
            if existing:
                saved = json.loads(existing[0])
                if (any(saved[key] != quote[key] for key in ("merchant_id", "amount_minor", "currency"))
                        or (quote != QUOTE and saved.get("quote_id") != quote["quote_id"])):
                    raise DemoError("ORDER_SCOPE_MISMATCH", "原付款单号已绑定另一笔金额或商户", 409)
                return None
            row = db.execute("SELECT body FROM lab_grants WHERE order_id=?", (order_id,)).fetchone()
            grant = json.loads(row[0]) if row else None
            if (not grant or grant["status"] != "NORMAL" or grant["quote_fingerprint"] != report_fingerprint(quote)
                    or datetime.fromisoformat(grant["expires_at"]) <= datetime.now(timezone.utc)):
                raise DemoError("INVALID_PROVIDER_GRANT", "模拟委托失效或报价不一致", 409)
            plan = DelegationPlan(order_id, quote, datetime.now(timezone.utc))
            prepay = {**plan.merchant_prepay("SIM-LAB-TEST"), "prepay_id": "SIM-PREPAY-" + order_id}
            command = plan.pay(self.agent_id, grant, prepay)
            receipt = {"receipt_id": f"RECEIPT-{order_id}", "order_id": order_id,
                       "merchant_id": quote["merchant_id"], "amount_minor": quote["amount_minor"],
                       "currency": quote["currency"], "status": "settled_simulation", "settled_at": now(),
                       "provider_trade_no": "SIM-TRADE-" + order_id, "prepay_id": command["prepay_id"],
                       "delegation_id": command["delegation_id"], "query_method": METHODS["trade_query"],
                       "charge_request_sha256": report_fingerprint(command),
                       "trade_query_sha256": report_fingerprint(plan.trade_query())}
            if quote != QUOTE:
                receipt["quote_id"] = quote["quote_id"]
            db.execute("INSERT INTO lab_settlements VALUES (?, ?)", (order_id, canonical_json_bytes(receipt)))
            grant.update(status="FINISH", remaining_times=0, remaining_minor=0)
            db.execute("UPDATE lab_grants SET body=? WHERE order_id=?", (canonical_json_bytes(grant), order_id))
        # The transaction committed but the caller received no usable payment response.
        return None

    def query(self, order_id):
        with transaction(self.path) as db:
            row = db.execute("SELECT receipt FROM lab_settlements WHERE order_id=?", (order_id,)).fetchone()
            return json.loads(row[0]) if row else None

    def fulfillment(self, receipt, *, first_payment_read):
        order_id = receipt["order_id"]
        trade = receipt.get("provider_trade_no", receipt["receipt_id"])
        with transaction(self.path) as db:
            row = db.execute("SELECT body FROM lab_fulfillment WHERE order_id=?", (order_id,)).fetchone()
            if row:
                return json.loads(row[0])
            if first_payment_read and self.defer_delivery:
                return None
            settled = db.execute("SELECT receipt FROM lab_settlements WHERE order_id=?", (order_id,)).fetchone()
            if not settled or json.loads(settled[0]) != receipt:
                raise DemoError("NO_FULFILLMENT_PAYMENT", "商户未查到与验收一致的付款回执", 409)
            report = REPORT
            if receipt.get("quote_id"):
                report = {**REPORT, "report_id": "SIM-REPORT-" + order_id, "merchant_id": receipt["merchant_id"]}
            delivery = {"fulfillment_id": "SIM-DELIVERY-" + order_id, "linked_trade_no": trade,
                        "order_id": order_id, "merchant_id": receipt["merchant_id"], "report": report,
                        "report_fingerprint": report_fingerprint(report), "delivered_at": now()}
            db.execute("INSERT INTO lab_fulfillment VALUES (?, ?)", (order_id, canonical_json_bytes(delivery)))
            return delivery

    def refund(self, order_id, request_id, amount_minor):
        with transaction(self.path) as db:
            settled_row = db.execute("SELECT receipt FROM lab_settlements WHERE order_id=?", (order_id,)).fetchone()
            if not settled_row:
                raise DemoError("NOT_REFUNDABLE", "商户侧未查到已结算收款，无法退款", 409)
            receipt = json.loads(settled_row[0])
            existing = db.execute(
                "SELECT body FROM lab_refunds WHERE order_id=? AND request_id=?", (order_id, request_id)
            ).fetchone()
            if existing:
                saved = json.loads(existing[0])
                if saved["amount_minor"] != amount_minor:
                    raise DemoError("REFUND_CONFLICT", "同一退款单号不能修改退款金额", 409)
                return saved
            prior = [
                json.loads(r[0])
                for r in db.execute("SELECT body FROM lab_refunds WHERE order_id=?", (order_id,)).fetchall()
            ]
            already = sum(item["amount_minor"] for item in prior)
            if type(amount_minor) is not int or amount_minor <= 0 or amount_minor > receipt["amount_minor"] - already:
                raise DemoError("REFUND_EXCEEDS_PAID", "退款金额超出已实付可退余额", 409)
            record = {
                "refund_id": f"SIM-REFUND-{order_id}-{request_id}",
                "request_id": request_id,
                "order_id": order_id,
                "merchant_id": receipt["merchant_id"],
                "linked_trade_no": receipt["provider_trade_no"],
                "amount_minor": amount_minor,
                "currency": receipt["currency"],
                "status": "REFUND_SUCCESS",
                "method": METHODS["refund"],
                "query_method": METHODS["refund_query"],
                "refunded_at": now(),
            }
            db.execute(
                "INSERT INTO lab_refunds VALUES (?, ?, ?)",
                (order_id, request_id, canonical_json_bytes(record)),
            )
            return record

    def refund(self, order_id, request_id, amount_minor):
        with transaction(self.path) as db:
            settled_row = db.execute("SELECT receipt FROM lab_settlements WHERE order_id=?", (order_id,)).fetchone()
            if not settled_row:
                raise DemoError("ORDER_NOT_REFUNDABLE", "商户未查到已结算的付款单，拒绝退款", 409)
            receipt = json.loads(settled_row[0])
            existing = db.execute(
                "SELECT body FROM lab_refunds WHERE order_id=? AND request_id=?",
                (order_id, request_id),
            ).fetchone()
            if existing:
                saved = json.loads(existing[0])
                if saved["amount_minor"] != amount_minor:
                    raise DemoError("REFUND_CONFLICT", "同一退款单号不能修改退款金额", 409)
                return saved
            refunded_so_far = sum(
                json.loads(r[0])["amount_minor"]
                for r in db.execute("SELECT body FROM lab_refunds WHERE order_id=?", (order_id,)).fetchall()
            )
            if type(amount_minor) is not int or amount_minor <= 0 or amount_minor > receipt["amount_minor"] - refunded_so_far:
                raise DemoError("REFUND_EXCEEDS_BALANCE", "退款金额超出剩余可退余额", 409)
            result = {
                "status": "REFUND_SUCCESS",
                "order_id": order_id,
                "merchant_id": receipt["merchant_id"],
                "provider_trade_no": receipt["provider_trade_no"],
                "request_id": request_id,
                "amount_minor": amount_minor,
                "currency": receipt["currency"],
                "method": METHODS["refund"],
                "refunded_at": now(),
            }
            db.execute("INSERT INTO lab_refunds VALUES (?, ?, ?)", (order_id, request_id, canonical_json_bytes(result)))
            return result


class Inspection:
    def __init__(self, demo, gateway=None, *, report_public_keys=None):
        self.demo = demo
        self.report_trust = LabReportTrust(report_public_keys) if report_public_keys is not None else None
        self.gateway = gateway or SimulatedLab(Path(demo.path).with_name("merchant.sqlite"),
                                               defer_delivery=os.environ.get("CHAINSHIFT_DELAY_REINSPECTION") == "1")
        with transaction(self.demo.path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS inspection_orders (
                case_id TEXT PRIMARY KEY, body BLOB NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS inspection_report_originals (
                case_id TEXT PRIMARY KEY, order_id TEXT UNIQUE NOT NULL, pdf BLOB NOT NULL, proof BLOB NOT NULL
            )""")
        self.notices = NoticeInbox(self.demo.path)

    def _current(self, case):
        view = self.demo.read(case)
        if (case != EXCEPTION or view["payout"]["status"] != "blocked"
                or not any(row["reason_code"] == "STALE_APPROVAL" for row in view["timeline"])):
            raise DemoError("INSPECTION_NOT_NEEDED", "只有经过付款拦截的异常案可申请模拟复检", 409)
        return view

    @staticmethod
    def _load(db, case):
        row = db.execute("SELECT body FROM inspection_orders WHERE case_id=?", (case,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _save(db, case, order):
        db.execute("INSERT INTO inspection_orders VALUES (?, ?) ON CONFLICT(case_id) DO UPDATE SET body=excluded.body",
                   (case, canonical_json_bytes(order)))

    def read(self, case):
        head = self._current(case)
        with transaction(self.demo.path) as db:
            order = self._load(db, case)
            notice = self.notices.summary(db, order["order_id"]) if order else None
            original = db.execute("SELECT 1 FROM inspection_report_originals WHERE case_id=?", (case,)).fetchone()
        discovery = self._discover(head, quote_window(quote_now()))
        if order:
            quote = self._bound_quote(order)
            if notice["count"]:
                order["payment_notice"] = notice
        else:
            quote = QUOTE if self.report_trust is None and legacy_available(discovery) else next(iter(discovery["offers"]), None)
        verification = None
        if order and order.get("status") == "delivered":
            verification = {
                "report_origin": "signed_simulated_lab" if original else "generated_simulation",
                "report_signature_verified_at_acceptance": bool(original),
                "sample_identity": "unverified",
                "sample_custody": "unverified",
                "explanation": "报告中的样本编号是实验室的声明；订单未绑定买方样本，且未核验取样、封样和交接记录。",
            }
        return {"mode": "simulation", "quote": quote, "order": order, "discovery": discovery,
                "report_verification": verification}

    def accept_payment_notice(self, fields, digest):
        with transaction(self.demo.path) as db:
            order = self._load(db, EXCEPTION)
            if (not order or fields["out_trade_no"] != order["order_id"]
                    or order["status"] not in ("payment_unknown", "paid_awaiting_delivery", "delivered")
                    or order["uses"] != 1 or not order.get("provider_contract")):
                raise DemoError("NOTICE_SCOPE_MISMATCH", "通知与已提交的模拟复检订单不符", 422)
            quote = self._bound_quote(order)
            if (fields["prepay_id"] != "SIM-PREPAY-" + order["order_id"]
                    or fields["total_fee"] != yuan(quote["amount_minor"])):
                raise DemoError("NOTICE_SCOPE_MISMATCH", "通知金额或预下单号不匹配", 422)
            if order.get("receipt") and fields["trade_no"] != order["receipt"].get("provider_trade_no"):
                raise DemoError("NOTICE_QUERY_CONFLICT", "通知与已确认的查单结果不一致", 409)
            self.notices.record(db, fields, digest)

    def accept_lab_report(self, case, envelope, *, actor):
        order = self.read(case)["order"]
        if not order or order["status"] not in ("paid_awaiting_delivery", "delivered"):
            raise DemoError("REPORT_AWAITING_PAYMENT", "需先独立查单确认付款", 409)
        quote = self._bound_quote(order)
        key_id = quote.get("report_issuer_key_id")
        if (not key_id or self.report_trust is None
                or self.report_trust.ids.get(quote["merchant_id"]) != key_id):
            raise DemoError("LAB_REPORT_TRUST_UNAVAILABLE", "未配置该订单锁定的实验室验签公钥", 409)
        try:
            pdf = b64decode(envelope.pdf_b64, validate=True)
            proof = self.report_trust.verify(envelope.claims.model_dump(), pdf, envelope.signature_b64)
        except ValueError as exc:
            raise DemoError("INVALID_LAB_REPORT", "报告签名、签发方或 PDF 摘要无效", 422) from exc
        claims = proof["claims"]
        expected = {"case_id": case, "order_id": order["order_id"], "merchant_id": quote["merchant_id"],
                    "linked_trade_no": order["receipt"]["provider_trade_no"], "batch": quote["batch"],
                    "quote_fingerprint": order["quote_fingerprint"]}
        if any(claims[key] != value for key, value in expected.items()) or len(claims["sample_ids"]) > quote["quantity"]:
            raise DemoError("LAB_REPORT_SCOPE_MISMATCH", "报告与已付款订单、批次或原授权范围不符", 422)
        with transaction(self.demo.path) as db:
            current = self._load(db, case)
            if current["order_id"] != order["order_id"] or current.get("receipt") != order["receipt"]:
                raise DemoError("LAB_REPORT_SCOPE_MISMATCH", "订单状态已变更，请重新查单", 409)
            self.notices.require_query_match(db, order["order_id"], current["receipt"])
            if current["status"] == "delivered":
                stored = db.execute("SELECT proof FROM inspection_report_originals WHERE case_id=?", (case,)).fetchone()
                if not stored or json.loads(stored[0]) != proof:
                    raise DemoError("LAB_REPORT_ALREADY_DELIVERED", "原报告已交付，不能以重新提交替换", 409)
            else:
                report = {key: claims[key] for key in ("report_id", "merchant_id", "batch", "case_id", "sample_ids", "finding")}
                report.update(mode="simulation", document_sha256=claims["pdf_sha256"], issuer_key_id=key_id)
                fulfillment = {"fulfillment_id": "SIM-SIGNED-DELIVERY-" + order["order_id"],
                               "order_id": order["order_id"], "merchant_id": quote["merchant_id"],
                               "linked_trade_no": claims["linked_trade_no"], "report_fingerprint": report_fingerprint(report),
                               "delivered_at": now()}
                db.execute("INSERT INTO inspection_report_originals VALUES (?, ?, ?, ?)",
                           (case, order["order_id"], pdf, canonical_json_bytes(proof)))
                current.update(status="delivered", report=report, fulfillment=fulfillment, fulfilled_by=actor)
                self._save(db, case, current)
        return self.read(case)

    def lab_report(self, case):
        self._current(case)
        with transaction(self.demo.path) as db:
            order = self._load(db, case)
            row = db.execute("SELECT pdf, proof FROM inspection_report_originals WHERE case_id=?", (case,)).fetchone()
        if order and order.get("status") == "refunded":
            raise DemoError("LAB_REPORT_REVOKED", "该复检订单已全额退款，报告下载权益已撤销", 409)
        if not order or order["status"] != "delivered" or row is None:
            raise DemoError("LAB_REPORT_NOT_AVAILABLE", "暂未交付可下载的签发原件", 404)
        pdf, raw_proof = row
        proof = json.loads(raw_proof)
        if (sha256(pdf).hexdigest() != order["report"]["document_sha256"]
                or proof["claims"]["pdf_sha256"] != order["report"]["document_sha256"]):
            raise DemoError("INVALID_LAB_REPORT", "已保存的报告无法通过原件核对", 409)
        return pdf, proof

    def _discover(self, head, window):
        return discover(head, window, self.report_trust.ids if self.report_trust else None)

    @staticmethod
    def _bound_quote(order):
        # Pre-catalog orders stored only the fingerprint of the original fixed quote.
        quote = order.get("quote_snapshot", QUOTE)
        if report_fingerprint(quote) != order["quote_fingerprint"]:
            raise DemoError("QUOTE_SNAPSHOT_MISMATCH", "已授权报价与原摘要不符，暂停复检付款", 409)
        return quote

    def _pick_quote(self, head, quote_id, instant):
        start = quote_window(instant)
        if quote_id == QUOTE["quote_id"] and self.report_trust is None and legacy_available(self._discover(head, start)):
            return QUOTE
        if not quote_id.startswith(OFFER_PREFIX):
            raise DemoError("QUOTE_MISMATCH", "找不到该复检报价")
        for offset in range(VALIDITY // ISSUE_INTERVAL):
            issued_at = start - offset * ISSUE_INTERVAL
            if issued_at + VALIDITY <= instant:
                continue
            quote = next((row for row in self._discover(head, issued_at)["offers"] if row["quote_id"] == quote_id), None)
            if quote is not None:
                return quote
        raise DemoError("INSPECTION_QUOTE_EXPIRED", "该报价已失效，请刷新复检服务列表", 409)

    def authorize(self, case, quote_id, amount_minor, *, actor=None):
        head = self._current(case)
        with transaction(self.demo.path) as db:
            if not self._current_in_transaction(db, case, head):
                raise DemoError("STALE_INSPECTION_AUTHORIZATION", "证据已更新，请刷新复检服务列表", 409)
            existing = self._load(db, case)
            if existing:
                quote = self._bound_quote(existing)
                if quote_id != quote["quote_id"] or amount_minor != quote["amount_minor"]:
                    raise DemoError("INSPECTION_QUOTE_LOCKED", "已有复检授权，不能更换报价、商户或金额", 409)
            else:
                created_at = quote_now()
                quote = self._pick_quote(head, quote_id, created_at)
                if amount_minor != quote["amount_minor"]:
                    raise DemoError("QUOTE_MISMATCH", "授权必须绑定同一复检报价、收款方和金额")
                order_id = "SIM-LAB-" + uuid4().hex
                plan = DelegationPlan(order_id, quote, created_at)
                expires_at = plan.local_expires_at
                if quote.get("expires_at"):
                    expires_at = min(expires_at, datetime.fromisoformat(quote["expires_at"]))
                self._save(db, case, {
                    "order_id": order_id, "quote_fingerprint": report_fingerprint(quote), "quote_snapshot": quote,
                    "case_revision": head["revision"], "evidence_fingerprint": head["evidence_fingerprint"],
                    "attestations_fingerprint": head["attestations_fingerprint"],
                    "max_uses": 1, "uses": 0, "expires_at": expires_at.isoformat(),
                    "created_at": created_at.isoformat(),
                    "authorized_by": actor,
                    "status": "authorized", "receipt": None, "report": None,
                })
        self._ensure_grant(case)
        return self.read(case)

    def _ensure_grant(self, case, *, recovering=False):
        with transaction(self.demo.path) as db:
            order = self._load(db, case)
            expected = "payment_unknown" if recovering else "authorized"
            if not order or order.get("provider_contract") or order["status"] != expected:
                return
            if "created_at" not in order:
                order["created_at"] = (datetime.fromisoformat(order["expires_at"]) - timedelta(minutes=10)).isoformat()
            order["provider_contract"] = self.gateway.authorize(order, self._bound_quote(order))
            self._save(db, case, order)

    @staticmethod
    def _valid_authorization(order, head):
        return (datetime.fromisoformat(order["expires_at"]) > datetime.now(timezone.utc)
                and order["case_revision"] == head["revision"]
                and order["evidence_fingerprint"] == head["evidence_fingerprint"]
                and order["attestations_fingerprint"] == head["attestations_fingerprint"])

    def _current_in_transaction(self, db, case, snapshot):
        # Compare against the journal while holding its write lock, not merely
        # against the view obtained before entering the transaction.
        row = self.demo.journal._head(db, case)
        if row is None:
            return False
        decision = json.loads(row[3])
        return (row[0] == snapshot["revision"]
                and row[1] == snapshot["evidence_fingerprint"]
                and decision.get("attestations_fingerprint") == snapshot["attestations_fingerprint"])

    def execute(self, case, *, actor=None):
        head = self._current(case)
        self._ensure_grant(case)
        with transaction(self.demo.path) as db:
            order = self._load(db, case)
            if not order:
                raise DemoError("AUTHORIZATION_REQUIRED", "需要买方授权复检订单", 403)
            should_charge = order["status"] == "authorized"
            if should_charge:
                quote = self._bound_quote(order)
                if (not self._current_in_transaction(db, case, head)
                        or not self._valid_authorization(order, head) or order["uses"] != 0):
                    raise DemoError("STALE_INSPECTION_AUTHORIZATION", "复检授权与当前证据或有效期不符", 409)
                order.update(uses=1, status="payment_unknown", executed_by=actor)
                self._save(db, case, order)
        if should_charge:
            self.gateway.charge(order["order_id"], quote)
        return self.read(case)

    def reconcile(self, case, *, actor=None):
        head = self._current(case)
        view = self.read(case)
        order = view["order"]
        if not order or order["status"] not in ("payment_unknown", "paid_awaiting_delivery", "delivered"):
            raise DemoError("PAYMENT_NOT_SUBMITTED", "复检订单还没有提交模拟支付", 409)
        if order["status"] == "delivered":
            return view
        quote = self._bound_quote(order)
        receipt = self.gateway.query(order["order_id"])
        if (receipt is None and order["status"] == "payment_unknown" and order["uses"] == 1
                and getattr(self.gateway, "supports_absent_retry", False) and self._valid_authorization(order, head)):
            # The simulation merchant deduplicates by order_id. Reuse the original
            # request only when no accepted notification claims funds already moved.
            self._ensure_grant(case, recovering=True)
            with transaction(self.demo.path) as db:
                current = self._load(db, case)
                if (current["status"] == "payment_unknown"
                        and self._current_in_transaction(db, case, head)
                        and self._valid_authorization(current, head)
                        and not self.notices.summary(db, order["order_id"])["count"]):
                    self.gateway.charge(order["order_id"], quote)
            receipt = self.gateway.query(order["order_id"])
        if receipt is None:
            return view
        trade_fields = ("merchant_id", "currency", "amount_minor")
        if (receipt.get("status") != "settled_simulation" or receipt.get("order_id") != order["order_id"]
                or any(receipt.get(key) != quote[key] for key in trade_fields)
                or (quote != QUOTE and receipt.get("quote_id") != quote["quote_id"])
                or (order.get("receipt") and order["receipt"] != receipt)
                or (order.get("provider_contract") and (
                    receipt.get("delegation_id") != order["provider_contract"]["delegation_id"]
                    or receipt.get("prepay_id") != "SIM-PREPAY-" + order["order_id"]
                    or not receipt.get("provider_trade_no")))):
            raise DemoError("RECEIPT_MISMATCH", "回执与复检商户、金额、订单或委托不符")
        first_payment_read = order["status"] == "payment_unknown"
        with transaction(self.demo.path) as db:
            current = self._load(db, case)
            self.notices.require_query_match(db, order["order_id"], receipt)
            if current["status"] == "payment_unknown":
                current.update(status="paid_awaiting_delivery", receipt=receipt, reconciled_by=actor)
                self._save(db, case, current)
        if quote.get("report_issuer_key_id"):
            return self.read(case)
        fulfillment = self.gateway.fulfillment(receipt, first_payment_read=first_payment_read)
        if fulfillment is None:
            return self.read(case)
        report = fulfillment.get("report")
        if (not fulfillment.get("fulfillment_id") or fulfillment.get("order_id") != order["order_id"]
                or fulfillment.get("merchant_id") != quote["merchant_id"]
                or fulfillment.get("linked_trade_no") != receipt.get("provider_trade_no", receipt["receipt_id"])
                or not isinstance(report, dict) or report.get("case_id") != case or report.get("batch") != quote["batch"]
                or (quote != QUOTE and report.get("merchant_id") != quote["merchant_id"])
                or fulfillment.get("report_fingerprint") != report_fingerprint(report)):
            raise DemoError("FULFILLMENT_MISMATCH", "履约回执与复检案件、批次、商户、交易或报告不符")
        with transaction(self.demo.path) as db:
            current = self._load(db, case)
            self.notices.require_query_match(db, order["order_id"], receipt)
            if current["status"] != "delivered":
                current.update(status="delivered", report=report, fulfillment=fulfillment, fulfilled_by=actor)
                self._save(db, case, current)
        return self.read(case)

    def refund(self, case, request_id, amount_minor, *, actor=None):
        self._current(case)
        already_recorded = False
        with transaction(self.demo.path) as db:
            order = self._load(db, case)
            if not order or not order.get("receipt") or order["status"] not in ("paid_awaiting_delivery", "delivered", "refunded"):
                raise DemoError("NOT_REFUNDABLE", "仅已查单确认付款的复检订单可退款", 409)
            quote = self._bound_quote(order)
            refunds = list(order.get("refunds") or [])
            existing = next((r for r in refunds if r["request_id"] == request_id), None)
            if existing is not None:
                if existing["amount_minor"] != amount_minor:
                    raise DemoError("REFUND_CONFLICT", "同一退款单号金额不一致", 409)
                already_recorded = True
            else:
                if order["status"] == "refunded":
                    raise DemoError("ALREADY_REFUNDED", "该复检订单已全额退款", 409)
                refunded_so_far = int(order.get("refunded_amount_minor") or 0)
                if type(amount_minor) is not int or amount_minor <= 0 or amount_minor > quote["amount_minor"] - refunded_so_far:
                    raise DemoError("REFUND_EXCEEDS_PAID", "退款金额超出可退余额", 409)
                plan = DelegationPlan(order["order_id"], quote, datetime.fromisoformat(order["created_at"]))
                refund_payload = plan.refund(request_id, amount_minor)
        if already_recorded:
            return self.read(case)
        receipt = self.gateway.refund(order["order_id"], request_id, amount_minor)
        with transaction(self.demo.path) as db:
            current = self._load(db, case)
            refunds = list(current.get("refunds") or [])
            if not any(r["request_id"] == request_id for r in refunds):
                refunds.append({**receipt, "request_sha256": report_fingerprint(refund_payload), "refunded_by": actor})
            total_refunded = sum(r["amount_minor"] for r in refunds)
            current["refunds"] = refunds
            current["refunded_amount_minor"] = total_refunded
            if total_refunded >= quote["amount_minor"]:
                current["status"] = "refunded"
                current["entitlement_revoked"] = True
            self._save(db, case, current)
        return self.read(case)
